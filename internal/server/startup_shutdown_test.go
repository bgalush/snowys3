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
	"github.com/bgalush/snowys3/tests"
)

func assertNoVersionMarkers(t *testing.T, dirs layout.Dirs) {
	t.Helper()
	for _, dir := range []string{dirs.DataDir, dirs.DBDir, dirs.CASDir, dirs.BucketsDir} {
		marker := filepath.Join(dir, layout.VersionMarkerFile)
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("layout version marker unexpectedly exists at %s (err=%v)", marker, err)
		}
	}
}

func execSQLiteFile(t *testing.T, dbPath, query string) {
	t.Helper()
	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Exec(query); err != nil {
		t.Fatalf("sqlite exec: %v", err)
	}
}

func seedSQLiteAndAssertRejected(t *testing.T, seed func(t *testing.T, dbPath string), checkBootstrapNew bool) {
	t.Helper()
	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := os.MkdirAll(dirs.DBDir, 0o700); err != nil {
		t.Fatalf("mkdir db dir: %v", err)
	}
	seed(t, dirs.DBPath())

	_, err = tests.TryNewServer(t,
		tests.WithDev(true),
		tests.WithDataDir(dataDir),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.Maintenance.DisableBackgroundWorkers = true
		}),
	)
	if !errors.Is(err, bootstrap.ErrUnsupportedSchemaVersion) {
		t.Fatalf("server.New err = %v, want bootstrap.ErrUnsupportedSchemaVersion", err)
	}
	if strings.Contains(err.Error(), "table already exists") {
		t.Fatalf("expected fast schema guard error, got migration failure: %v", err)
	}
	assertNoVersionMarkers(t, dirs)

	if checkBootstrapNew {
		_, err = bootstrap.New(bootstrap.Config{
			Dev:       true,
			Storage:   snowycfg.StorageConfig{DataDir: dataDir},
			Security:  snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
			Telemetry: snowycfg.TelemetryConfig{LogWriter: io.Discard},
		})
		if !errors.Is(err, bootstrap.ErrUnsupportedSchemaVersion) {
			t.Fatalf("bootstrap.New err = %v, want bootstrap.ErrUnsupportedSchemaVersion", err)
		}
		assertNoVersionMarkers(t, dirs)
	}
}

func TestServerRejectsPreV1AndFutureSQLiteSchemasBeforeStampingLayoutVersion(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name              string
		seed              func(t *testing.T, dbPath string)
		checkBootstrapNew bool
	}{
		{
			name:              "legacy 0.x DB with pre-v1 migration history",
			checkBootstrapNew: true,
			seed: func(t *testing.T, dbPath string) {
				execSQLiteFile(t, dbPath, `
					PRAGMA user_version = 0;
					CREATE TABLE migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, migration TEXT NOT NULL, batch INTEGER NOT NULL);
					INSERT INTO migrations (migration, batch) VALUES ('0001_01_01_000000_create_framework_tables', 1);
					CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
					CREATE TABLE buckets (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
				`)
			},
		},
		{
			name: "populated DB missing migrations table",
			seed: func(t *testing.T, dbPath string) {
				execSQLiteFile(t, dbPath, `CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);`)
			},
		},
		{
			name: "future v2 DB",
			seed: func(t *testing.T, dbPath string) {
				testutil.SeedSQLiteDB(t, dbPath)
				execSQLiteFile(t, dbPath, `PRAGMA user_version = 2;`)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			seedSQLiteAndAssertRejected(t, tc.seed, tc.checkBootstrapNew)
		})
	}
}

func startDrainTestServer(t *testing.T, dataDir, receiverURL string) (*server.Server, context.CancelFunc, <-chan error) {
	t.Helper()
	allowHTTP := true
	// Raw server.New with DisableShutdownBackup=false so shutdown backup executes after drain.
	srv, err := server.New(context.Background(), server.Config{
		Dev: false,
		Storage: snowycfg.StorageConfig{
			DataDir:       dataDir,
			SQLiteSyncOff: true,
			TemplateDB:    testutil.MustTemplateDBBytes(t),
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
		Audit: snowycfg.AuditConfig{Level: "off"},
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

	appCtx := srv.App.Context(context.Background())
	svc := services.From(appCtx)
	if err := svc.WriterGate.Write(appCtx, func(txCtx context.Context) error {
		_, execErr := db.Exec(txCtx, `
			INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at)
			VALUES ('drain-target', ?, '', '', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`, receiverURL+"/notify")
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
	go func() { serveDone <- srv.ServeListener(serveCtx, ln) }()

	client := &http.Client{Timeout: 5 * time.Second}
	waitForCondition(t, 5*time.Second, "drain test server readyz", func() bool {
		resp, reqErr := client.Get("http://" + ln.Addr().String() + "/snowy/readyz")
		if reqErr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	return srv, cancelServe, serveDone
}

func countShutdownBackups(t *testing.T, backupDir string) int {
	t.Helper()
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatalf("ReadDir(BackupDir): %v", err)
	}
	var count int
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snowy-") && strings.HasSuffix(e.Name(), ".sqlite") {
			count++
		}
	}
	return count
}

func TestCleanShutdownDrainsNotificationsBeforeShutdownBackup(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	expectedBackupDir := filepath.Join(dataDir, "backups")

	var delivered atomic.Int64
	var backupSeenDuringDelivery atomic.Bool
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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

	srv, cancelServe, serveDone := startDrainTestServer(t, dataDir, receiver.URL)

	notifJSON, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{
		Rules: []storage.NotificationRule{{ID: "r1", TargetName: "drain-target", Events: []string{"s3:ObjectCreated:*"}}},
	})
	if err != nil {
		cancelServe()
		t.Fatalf("EncodeNotificationConfigJSON: %v (serveErr=%v)", err, <-serveDone)
	}
	objSize := int64(42)
	srv.Notifications.Emit(
		storage.Bucket{Name: "photos", NotificationConfig: notifJSON},
		notifications.Event{
			EventName: "s3:ObjectCreated:Put", Bucket: "photos", ObjectKey: "sunset.jpg",
			ObjectSize: &objSize, ObjectETag: "deadbeef", EventTime: time.Now().UTC(), RequestID: "req-shutdown-drain",
		},
	)

	cancelServe()
	if err := <-serveDone; err != nil {
		t.Fatalf("ServeListener clean shutdown err = %v", err)
	}
	if delivered.Load() != 1 {
		t.Fatalf("delivered notifications = %d, want 1", delivered.Load())
	}
	if backupSeenDuringDelivery.Load() {
		t.Fatal("shutdown backup file appeared before webhook notification delivery finished")
	}
	if countShutdownBackups(t, srv.Dirs.BackupDir) == 0 {
		t.Fatalf("expected shutdown SQLite backup in %s, got none", srv.Dirs.BackupDir)
	}
}
