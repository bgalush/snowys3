package server_test

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
)

func TestServerRejectsPreV1AndFutureSQLiteSchemasBeforeStampingLayoutVersion(t *testing.T) {
	t.Parallel()

	assertNoVersionMarkers := func(t *testing.T, dirs layout.Dirs) {
		t.Helper()
		for _, dir := range []string{dirs.DataDir, dirs.DBDir, dirs.CASDir, dirs.BucketsDir} {
			marker := filepath.Join(dir, layout.VersionMarkerFile)
			if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("layout version marker unexpectedly exists at %s (err=%v)", marker, err)
			}
		}
	}

	t.Run("legacy 0.x DB with pre-v1 migration history fails fast without stamping markers", func(t *testing.T) {
		t.Parallel()

		dataDir := t.TempDir()
		dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		if err := os.MkdirAll(dirs.DBDir, 0o700); err != nil {
			t.Fatalf("mkdir db dir: %v", err)
		}

		// Create a legacy 0.x SQLite DB (tables + old migration name + user_version=0, no .snowy-layout-version).
		conn, err := sql.Open("sqlite", dirs.DBPath())
		if err != nil {
			t.Fatalf("sql.Open legacy db: %v", err)
		}
		legacySQL := `
			PRAGMA user_version = 0;
			CREATE TABLE migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, migration TEXT NOT NULL, batch INTEGER NOT NULL);
			INSERT INTO migrations (migration, batch) VALUES ('0001_01_01_000000_create_framework_tables', 1);
			CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
			CREATE TABLE buckets (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
		`
		if _, err := conn.Exec(legacySQL); err != nil {
			_ = conn.Close()
			t.Fatalf("seed legacy db: %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("close legacy db: %v", err)
		}

		_, err = server.New(context.Background(), server.Config{
			Dev:             true,
			Storage:         snowycfg.StorageConfig{DataDir: dataDir},
			Security:        snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
			Maintenance:     snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true},
			Telemetry:       snowycfg.TelemetryConfig{LogWriter: io.Discard},
			BootstrapStderr: io.Discard,
		})
		if !errors.Is(err, bootstrap.ErrUnsupportedSchemaVersion) {
			t.Fatalf("server.New(legacy 0.x DB) err = %v, want bootstrap.ErrUnsupportedSchemaVersion", err)
		}
		if strings.Contains(err.Error(), "table already exists") {
			t.Fatalf("error should fail fast with schema guard, not migration failure: %v", err)
		}
		assertNoVersionMarkers(t, dirs)

		// Direct bootstrap.New must also reject it before stamping markers.
		_, err = bootstrap.New(bootstrap.Config{
			Dev:       true,
			Storage:   snowycfg.StorageConfig{DataDir: dataDir},
			Security:  snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
			Telemetry: snowycfg.TelemetryConfig{LogWriter: io.Discard},
		})
		if !errors.Is(err, bootstrap.ErrUnsupportedSchemaVersion) {
			t.Fatalf("bootstrap.New(legacy 0.x DB) err = %v, want bootstrap.ErrUnsupportedSchemaVersion", err)
		}
		assertNoVersionMarkers(t, dirs)
	})

	t.Run("populated DB missing migrations table fails fast without stamping markers", func(t *testing.T) {
		t.Parallel()

		dataDir := t.TempDir()
		dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		if err := os.MkdirAll(dirs.DBDir, 0o700); err != nil {
			t.Fatalf("mkdir db dir: %v", err)
		}

		conn, err := sql.Open("sqlite", dirs.DBPath())
		if err != nil {
			t.Fatalf("sql.Open foreign db: %v", err)
		}
		if _, err := conn.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);`); err != nil {
			_ = conn.Close()
			t.Fatalf("seed foreign db: %v", err)
		}
		_ = conn.Close()

		_, err = server.New(context.Background(), server.Config{
			Dev:             true,
			Storage:         snowycfg.StorageConfig{DataDir: dataDir},
			Security:        snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
			Maintenance:     snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true},
			Telemetry:       snowycfg.TelemetryConfig{LogWriter: io.Discard},
			BootstrapStderr: io.Discard,
		})
		if !errors.Is(err, bootstrap.ErrUnsupportedSchemaVersion) {
			t.Fatalf("server.New(missing migrations) err = %v, want bootstrap.ErrUnsupportedSchemaVersion", err)
		}
		assertNoVersionMarkers(t, dirs)
	})

	t.Run("future v2 DB fails fast without stamping markers", func(t *testing.T) {
		t.Parallel()

		dataDir := t.TempDir()
		dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
		if err != nil {
			t.Fatalf("layout.Resolve: %v", err)
		}
		if err := os.MkdirAll(dirs.DBDir, 0o700); err != nil {
			t.Fatalf("mkdir db dir: %v", err)
		}

		testutil.SeedSQLiteDB(t, dirs.DBPath())
		conn, err := sql.Open("sqlite", dirs.DBPath())
		if err != nil {
			t.Fatalf("sql.Open future db: %v", err)
		}
		if _, err := conn.Exec("PRAGMA user_version = 2"); err != nil {
			_ = conn.Close()
			t.Fatalf("set user_version=2: %v", err)
		}
		_ = conn.Close()

		_, err = server.New(context.Background(), server.Config{
			Dev:             true,
			Storage:         snowycfg.StorageConfig{DataDir: dataDir},
			Security:        snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
			Maintenance:     snowycfg.MaintenanceConfig{DisableBackgroundWorkers: true, DisableShutdownBackup: true},
			Telemetry:       snowycfg.TelemetryConfig{LogWriter: io.Discard},
			BootstrapStderr: io.Discard,
		})
		if !errors.Is(err, bootstrap.ErrUnsupportedSchemaVersion) {
			t.Fatalf("server.New(future v2 DB) err = %v, want bootstrap.ErrUnsupportedSchemaVersion", err)
		}
		assertNoVersionMarkers(t, dirs)
	})
}

func TestCleanShutdownDrainsNotificationsBeforeShutdownBackup(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	expectedBackupDir := filepath.Join(dataDir, "backups")

	var delivered atomic.Int64
	var backupSeenDuringDelivery atomic.Bool
	allowHTTP := true
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Simulate a slightly slow receiver so the notification is still in-flight
		// when shutdown starts, verifying Notifications.Close completes cleanly
		// under the shutdown timeout BEFORE runShutdownBackup runs.
		time.Sleep(150 * time.Millisecond)
		if entries, err := os.ReadDir(expectedBackupDir); err == nil {
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "snowy-") {
					backupSeenDuringDelivery.Store(true)
				}
			}
		}
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	srv, err := server.New(context.Background(), server.Config{
		Dev: false,
		Storage: snowycfg.StorageConfig{
			DataDir: dataDir,
		},
		HTTP: snowycfg.HTTPConfig{
			ShutdownTimeout:       3 * time.Second,
			ShutdownBackupTimeout: 5 * time.Second,
		},
		Security: snowycfg.SecurityConfig{
			HashingRounds:          hash.MinRounds,
			BootstrapAdminUsername: "admin",
			BootstrapAdminPassword: "super-secret-password",
		},
		Audit: snowycfg.AuditConfig{
			Level: "off",
		},
		Maintenance: snowycfg.MaintenanceConfig{
			DisableBackgroundWorkers: true,
			DisableShutdownBackup:    false,
		},
		Telemetry: snowycfg.TelemetryConfig{
			LogWriter:           io.Discard,
			WebhookAllowHTTP:    &allowHTTP,
			WebhookAllowedCIDRs: []string{"127.0.0.0/8", "::1/128"},
		},
		BootstrapStderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	// Insert a webhook target directly so the notification dispatcher resolves and delivers to receiver.
	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)
	if svc == nil || svc.WriterGate == nil {
		_ = srv.Close()
		t.Fatal("missing services or WriterGate")
	}
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `
			INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at)
			VALUES ('drain-target', ?, '', '', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, receiver.URL+"/notify")
		return execErr
	}); err != nil {
		_ = srv.Close()
		t.Fatalf("insert webhook target: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		t.Fatalf("net.Listen: %v", err)
	}

	serveCtx, cancelServe := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.ServeListener(serveCtx, ln)
	}()

	// Wait for server to accept HTTP requests.
	client := &http.Client{Timeout: 5 * time.Second}
	readyDeadline := time.Now().Add(5 * time.Second)
	for {
		resp, reqErr := client.Get("http://" + ln.Addr().String() + "/snowy/readyz")
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(readyDeadline) {
			cancelServe()
			t.Fatalf("server did not become ready (serveErr=%v)", <-serveDone)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Enqueue a bucket event notification right before initiating clean shutdown.
	notifJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID:         "r1",
			TargetName: "drain-target",
			Events:     []string{"s3:ObjectCreated:*"},
		}},
	})
	if err != nil {
		cancelServe()
		t.Fatalf("EncodeNotificationConfigJSON: %v (serveErr=%v)", err, <-serveDone)
	}
	objSize := int64(42)
	srv.Notifications.Emit(storage.Bucket{
		Name:               "photos",
		NotificationConfig: notifJSON,
	}, notifications.Event{
		EventName:  "s3:ObjectCreated:Put",
		Bucket:     "photos",
		ObjectKey:  "sunset.jpg",
		ObjectSize: &objSize,
		ObjectETag: "deadbeef",
		EventTime:  time.Now().UTC(),
		RequestID:  "req-shutdown-drain",
	})

	cancelServe()
	if err := <-serveDone; err != nil {
		t.Fatalf("ServeListener clean shutdown err = %v", err)
	}

	if got := delivered.Load(); got != 1 {
		t.Fatalf("delivered notifications = %d, want 1", got)
	}
	if backupSeenDuringDelivery.Load() {
		t.Fatal("shutdown backup file appeared before webhook notification delivery finished; notifications must drain before runShutdownBackup")
	}

	// Confirm the shutdown backup was also created cleanly after draining notifications.
	entries, err := os.ReadDir(srv.Dirs.BackupDir)
	if err != nil {
		t.Fatalf("ReadDir(BackupDir): %v", err)
	}
	var backupCount int
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snowy-") && strings.HasSuffix(e.Name(), ".sqlite") {
			backupCount++
		}
	}
	if backupCount == 0 {
		t.Fatalf("expected shutdown SQLite backup in %s, got none", srv.Dirs.BackupDir)
	}
}
