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
	if _, err := os.Stat(filepath.Join(workDir, "data", "data", "snowy.sqlite")); !os.IsNotExist(err) {
		t.Fatalf("unexpected double-joined path exists")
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

	for _, badKey := range []string{
		"too-short",
		"base64:not-valid-base64!!!",
		"this-is-a-long-non-hex-passphrase-that-should-be-rejected",
	} {
		if _, err := bootstrap.New(bootstrap.Config{
			Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "bad-"+badKey[:4])},
			Security: snowycfg.SecurityConfig{SecretKey: badKey},
		}); err == nil {
			t.Fatalf("expected error for invalid SecretKey %q", badKey)
		}
	}

	vectorsDir := filepath.Join(base, "nvme-vectors")
	app, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{
			DataDir:       filepath.Join(base, "data"),
			DBDir:         dbDir,
			VectorsDir:    vectorsDir,
			SQLiteSyncOff: true,
		},
		Security: snowycfg.SecurityConfig{SecretKey: crypt.GenerateKey(crypt.AES256CBC)},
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
	if !svc.HasPersistentSecretKey || svc.Dirs.VectorsDir != vectorsDir {
		t.Fatalf("unexpected services state: HasPersistentSecretKey=%v VectorsDir=%q", svc.HasPersistentSecretKey, svc.Dirs.VectorsDir)
	}
	if _, err := os.Stat(vectorsDir); !os.IsNotExist(err) {
		t.Fatalf("expected lazy VectorsDir %s not to be created before first persistent vector index, stat err=%v", vectorsDir, err)
	}

	// Accept raw 64-char hex and hex:-prefixed keys.
	for i, key := range []string{strings.Repeat("a", 64), "hex:" + strings.Repeat("b", 64)} {
		appHex, err := bootstrap.New(bootstrap.Config{
			Storage:  snowycfg.StorageConfig{DataDir: filepath.Join(base, "data-hex", string(rune('a'+i)))},
			Security: snowycfg.SecurityConfig{SecretKey: key},
		})
		if err != nil {
			t.Fatalf("bootstrap.New hex key %d: %v", i, err)
		}
		_ = appHex.Close()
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

	cases := []struct {
		name       string
		url        string
		remoteAddr string
		xfh        string
		xfp        string
		wantCode   int
	}{
		{"untrusted host", "http://evil.example/snowy", "203.0.113.5:50000", "", "", http.StatusBadRequest},
		{"trusted public URL host", "https://s3.example.test/snowy", "203.0.113.5:50000", "", "", http.StatusOK},
		{"spoofed XFH from untrusted peer ignored", "http://127.0.0.1:9000/snowy", "203.0.113.5:50000", "evil.example", "", http.StatusOK},
		{"trusted proxy valid XFH", "http://127.0.0.1:9000/snowy", "127.0.0.1:50000", "s3.example.test", "https", http.StatusOK},
		{"trusted proxy untrusted XFH", "http://127.0.0.1:9000/snowy", "127.0.0.1:50000", "evil.example", "", http.StatusBadRequest},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		req.RemoteAddr = tc.remoteAddr
		if tc.xfh != "" {
			req.Header.Set("X-Forwarded-Host", tc.xfh)
		}
		if tc.xfp != "" {
			req.Header.Set("X-Forwarded-Proto", tc.xfp)
		}
		app.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Errorf("%s: status = %d, want %d", tc.name, rec.Code, tc.wantCode)
		}
	}
}

func TestAllowedHostsAndPublicURLS3DomainOverlap(t *testing.T) {
	t.Parallel()
	if _, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		HTTP: snowycfg.HTTPConfig{
			PublicURL: "https://console.s3.example.test",
			S3Domain:  "s3.example.test",
		},
	}); err == nil {
		t.Fatal("expected error when PublicURL is a subdomain of S3Domain")
	}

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
		info, err := os.Stat(filepath.Join(app.Config().App.BasePath, "db", "snowy.sqlite"))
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
