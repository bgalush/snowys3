package bootstrap_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.laravel.com/crypt"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/services"
)

func TestRelativeDataDirAvoidsDoubleJoinAndUsesDBSubdir(t *testing.T) {
	workDir := t.TempDir()
	t.Chdir(workDir)

	app, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: "./data"},
		Dev:     true,
	})
	if err != nil {
		t.Fatalf("bootstrap.New relative ./data: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	if err := bootstrap.Migrate(context.Background(), app); err != nil {
		t.Fatalf("bootstrap.Migrate: %v", err)
	}

	wantDB := filepath.Join(workDir, "data", "db", "snowy.sqlite")
	if _, err := os.Stat(wantDB); err != nil {
		t.Fatalf("expected SQLite file at %s: %v", wantDB, err)
	}

	doubleJoined := filepath.Join(workDir, "data", "data", "snowy.sqlite")
	if _, err := os.Stat(doubleJoined); !os.IsNotExist(err) {
		t.Fatalf("unexpected double-joined path exists: %s", doubleJoined)
	}

	svc := services.From(app.Context(context.Background()))
	if svc.Dirs.DBPath() != wantDB {
		t.Fatalf("svc.Dirs.DBPath() = %q, want %q", svc.Dirs.DBPath(), wantDB)
	}
	if svc.WriterGate == nil {
		t.Fatal("expected non-nil WriterGate on services")
	}
	if svc.HasPersistentSecretKey {
		t.Fatal("expected HasPersistentSecretKey = false when SecretKey omitted")
	}
}

func TestSplitVolumeDBDirAndSecretKeyValidation(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dbDir := filepath.Join(base, "nvme-db")

	if _, err := bootstrap.New(bootstrap.Config{
		Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "data")},
		Security: snowycfg.SecurityConfig{SecretKey: "too-short"},
	}); err == nil {
		t.Fatal("expected error for short raw SecretKey")
	}

	if _, err := bootstrap.New(bootstrap.Config{
		Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "data")},
		Security: snowycfg.SecurityConfig{SecretKey: "base64:not-valid-base64!!!"},
	}); err == nil {
		t.Fatal("expected error for invalid base64 SecretKey")
	}

	validKey := crypt.GenerateKey(crypt.AES256CBC)
	vectorsDir := filepath.Join(base, "nvme-vectors")
	app, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{
			DataDir:       filepath.Join(base, "data"),
			DBDir:         dbDir,
			VectorsDir:    vectorsDir,
			SQLiteSyncOff: true,
		},
		Security: snowycfg.SecurityConfig{SecretKey: validKey},
	})
	if err != nil {
		t.Fatalf("bootstrap.New split volume: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	if err := bootstrap.Migrate(context.Background(), app); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dbDir, "snowy.sqlite")); err != nil {
		t.Fatalf("expected SQLite file in split DBDir: %v", err)
	}

	svc := services.From(app.Context(context.Background()))
	if !svc.HasPersistentSecretKey {
		t.Fatal("expected HasPersistentSecretKey = true")
	}
	if svc.Dirs.VectorsDir != vectorsDir {
		t.Fatalf("svc.Dirs.VectorsDir = %q, want %q", svc.Dirs.VectorsDir, vectorsDir)
	}
	if _, err := os.Stat(vectorsDir); !os.IsNotExist(err) {
		t.Fatalf("expected lazy VectorsDir %s not to be created before first persistent vector index, stat err=%v", vectorsDir, err)
	}

	// Also accept a 64-char hex key and hex:-prefixed key cleanly, while rejecting arbitrary passphrases.
	appHex, err := bootstrap.New(bootstrap.Config{
		Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "data-hex")},
		Security: snowycfg.SecurityConfig{SecretKey: strings.Repeat("a", 64)},
	})
	if err != nil {
		t.Fatalf("bootstrap.New hex key: %v", err)
	}
	_ = appHex.Close()

	appHexPrefixed, err := bootstrap.New(bootstrap.Config{
		Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "data-hex-prefixed")},
		Security: snowycfg.SecurityConfig{SecretKey: "hex:" + strings.Repeat("b", 64)},
	})
	if err != nil {
		t.Fatalf("bootstrap.New hex: key: %v", err)
	}
	_ = appHexPrefixed.Close()

	if _, err := bootstrap.New(bootstrap.Config{
		Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "data-bad-passphrase")},
		Security: snowycfg.SecurityConfig{SecretKey: "this-is-a-long-non-hex-passphrase-that-should-be-rejected"},
	}); err == nil {
		t.Fatal("expected error for arbitrary non-hex passphrase SecretKey")
	}
}

func TestProductionTrustHostsAndTrustedProxies(t *testing.T) {
	t.Parallel()
	app, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		HTTP: snowycfg.HTTPConfig{
			ListenAddr: "127.0.0.1:9000",
			PublicURL:  "https://s3.example.test",
		},
		Dev: false,
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	// 1. Untrusted Host in production -> 400 Bad Request.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://evil.example/snowy", nil)
	req.RemoteAddr = "203.0.113.5:50000"
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("untrusted Host status = %d, want 400", rec.Code)
	}

	// 2. Trusted PublicURL host -> 200 OK.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://s3.example.test/snowy", nil)
	req.RemoteAddr = "203.0.113.5:50000"
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PublicURL Host status = %d, want 200", rec.Code)
	}

	// 3. Untrusted remote peer spoofing X-Forwarded-Host: evil.example is stripped and ignored.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy", nil)
	req.RemoteAddr = "203.0.113.5:50000"
	req.Header.Set("X-Forwarded-Host", "evil.example")
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("spoofed X-Forwarded-Host from untrusted peer should be ignored, got status %d", rec.Code)
	}

	// 4. Trusted loopback proxy forwarding X-Forwarded-Host: s3.example.test is honored and passes TrustHosts.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Forwarded-Host", "s3.example.test")
	req.Header.Set("X-Forwarded-Proto", "https")
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted proxy X-Forwarded-Host status = %d, want 200", rec.Code)
	}

	// 5. Trusted loopback proxy forwarding an untrusted X-Forwarded-Host is rejected by TrustHosts.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/snowy", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("X-Forwarded-Host", "evil.example")
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("trusted proxy with untrusted X-Forwarded-Host status = %d, want 400", rec.Code)
	}
}

func TestAllowedHostsAndPublicURLS3DomainOverlap(t *testing.T) {
	t.Parallel()
	// Overlapping public-url subdomain under s3-domain is rejected.
	if _, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		HTTP: snowycfg.HTTPConfig{
			PublicURL: "https://console.s3.example.test",
			S3Domain:  "s3.example.test",
		},
	}); err == nil {
		t.Fatal("expected error when PublicURL is a subdomain of S3Domain")
	}

	// Explicit AllowedHosts permits LAN hostnames on wildcard :9000 listener in production.
	app, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		HTTP: snowycfg.HTTPConfig{
			ListenAddr:   ":9000",
			PublicURL:    "https://s3.example.test",
			S3Domain:     "s3.example.test",
			AllowedHosts: []string{"nas.local", "192.168.1.50"},
		},
		Dev: false,
	})
	if err != nil {
		t.Fatalf("bootstrap.New with AllowedHosts and apex PublicURL: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	for _, host := range []string{"nas.local:9000", "192.168.1.50:9000", "s3.example.test"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/snowy", nil)
		app.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("Host %q status = %d, want 200", host, rec.Code)
		}
	}

	if runtime.GOOS != "windows" {
		dbFile := filepath.Join(app.Config().App.BasePath, "db", "snowy.sqlite")
		info, err := os.Stat(dbFile)
		if err != nil {
			t.Fatalf("stat snowy.sqlite: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("snowy.sqlite perm = %o, want 0600", info.Mode().Perm())
		}
	}
}

func TestDefaultHashingRoundsPreservesProductionCost(t *testing.T) {
	t.Parallel()

	prodApp, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		Dev:     false,
	})
	if err != nil {
		t.Fatalf("bootstrap.New(default rounds): %v", err)
	}
	t.Cleanup(func() { _ = prodApp.Close() })

	if got := prodApp.Config().Hashing.Rounds; got != 12 {
		t.Fatalf("default Hashing.Rounds = %d, want 12", got)
	}
	hashed, err := hash.Make(prodApp.Context(context.Background()), "production-secret-pass")
	if err != nil {
		t.Fatalf("hash.Make(default rounds): %v", err)
	}
	if !strings.HasPrefix(hashed, "$2y$12$") {
		t.Fatalf("default hash prefix = %q, want $2y$12$...", hashed)
	}
	if !hash.Check("production-secret-pass", hashed) {
		t.Fatal("hash.Check failed for default-cost hash")
	}

	fastApp, err := bootstrap.New(bootstrap.Config{
		Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
		Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds},
		Dev:      false,
	})
	if err != nil {
		t.Fatalf("bootstrap.New(MinRounds): %v", err)
	}
	t.Cleanup(func() { _ = fastApp.Close() })

	if got := fastApp.Config().Hashing.Rounds; got != hash.MinRounds {
		t.Fatalf("override Hashing.Rounds = %d, want %d", got, hash.MinRounds)
	}
	fastHashed, err := hash.Make(fastApp.Context(context.Background()), "test-secret-pass")
	if err != nil {
		t.Fatalf("hash.Make(MinRounds): %v", err)
	}
	if !strings.HasPrefix(fastHashed, "$2y$04$") {
		t.Fatalf("MinRounds hash prefix = %q, want $2y$04$...", fastHashed)
	}
	if !hash.Check("test-secret-pass", fastHashed) {
		t.Fatal("hash.Check failed for MinRounds hash")
	}

	for _, badRounds := range []int{-1, hash.MinRounds - 1, hash.MaxRounds + 1} {
		if _, err := bootstrap.New(bootstrap.Config{
			Storage:  snowycfg.StorageConfig{DataDir: t.TempDir()},
			Security: snowycfg.SecurityConfig{HashingRounds: badRounds},
			Dev:      false,
		}); err == nil {
			t.Fatalf("bootstrap.New(HashingRounds=%d) succeeded, want error", badRounds)
		}
	}
}

func TestNewFailsFastOnServicesBuildError(t *testing.T) {
	t.Parallel()

	t.Run("backups manager constructor error propagates through bootstrap.New", func(t *testing.T) {
		t.Parallel()
		_, err := bootstrap.New(bootstrap.Config{
			Storage:     snowycfg.StorageConfig{DataDir: t.TempDir()},
			Maintenance: snowycfg.MaintenanceConfig{BackupRetention: -1},
			Dev:         true,
		})
		if err == nil || !strings.Contains(err.Error(), "init backups manager") {
			t.Fatalf("bootstrap.New(BackupRetention=-1) err = %v, want init backups manager error", err)
		}
	})

	t.Run("watcher constructor error propagates through bootstrap.New", func(t *testing.T) {
		t.Parallel()
		_, err := bootstrap.New(bootstrap.Config{
			Storage:     snowycfg.StorageConfig{DataDir: t.TempDir()},
			Maintenance: snowycfg.MaintenanceConfig{WatchSpec: watch.Spec{Enabled: true}}, // enabled without All or Buckets
			Dev:         true,
		})
		if err == nil || !strings.Contains(err.Error(), "init filetree watcher") {
			t.Fatalf("bootstrap.New(invalid WatchSpec) err = %v, want init filetree watcher error", err)
		}
	})
}
