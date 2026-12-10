package services_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/watch"
	"github.com/bgalush/snowys3/services"
)

func TestNewWithOptionsFailsFastOnComponentInitErrors(t *testing.T) {
	t.Parallel()

	t.Run("cas backend error propagates instead of nil backend", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		blocker := filepath.Join(root, "cas-blocker")
		if err := os.WriteFile(blocker, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		_, err := services.NewWithOptions(services.Options{
			Dirs: layout.Dirs{
				DataDir: root,
				CASDir:  blocker,
			},
		})(nil, nil)
		if err == nil || !strings.Contains(err.Error(), "init cas backend") {
			t.Fatalf("expected cas backend init error, got %v", err)
		}
	})

	t.Run("backups manager error propagates instead of nil manager", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		_, err := services.NewWithOptions(services.Options{
			Dirs: layout.Dirs{
				DataDir:   root,
				BackupDir: filepath.Join(root, "backups"),
			},
			Maintenance: snowycfg.MaintenanceConfig{BackupRetention: -1},
		})(nil, nil)
		if err == nil || !strings.Contains(err.Error(), "init backups manager") {
			t.Fatalf("expected backups manager init error, got %v", err)
		}
	})

	t.Run("watcher error propagates when watch is enabled without required dirs", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		_, err := services.NewWithOptions(services.Options{
			Dirs: layout.Dirs{
				DataDir: root,
				// BucketsDir intentionally empty so watch.New fails.
			},
			Maintenance: snowycfg.MaintenanceConfig{WatchSpec: watch.Spec{Enabled: true, All: true}},
		})(nil, nil)
		if err == nil || !strings.Contains(err.Error(), "init filetree watcher") {
			t.Fatalf("expected watcher init error, got %v", err)
		}
	})

	t.Run("invalid persistent secret key returns error instead of panicking", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		_, err := services.NewWithOptions(services.Options{
			Dirs: layout.Dirs{
				DataDir: root,
			},
			HasPersistentSecretKey: true,
			Security:               snowycfg.SecurityConfig{SecretKey: "not-a-valid-key"},
		})(nil, nil)
		if err == nil || !strings.Contains(err.Error(), "initialize SSE key ring") {
			t.Fatalf("expected SSE key ring init error, got %v", err)
		}
	})

	t.Run("optional unconfigured components remain nil without error", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		svc, err := services.NewWithOptions(services.Options{
			Dirs: layout.Dirs{
				DataDir: root,
				// CASDir, BucketsDir, BackupDir empty; WatchSpec disabled.
			},
		})(nil, nil)
		if err != nil {
			t.Fatalf("expected nil error for unconfigured optional components, got %v", err)
		}
		if svc.CAS != nil || svc.Filetree != nil || svc.Backups != nil || svc.Watcher != nil {
			t.Fatalf("expected unconfigured optional components to stay nil, got CAS=%v FT=%v Backups=%v Watcher=%v",
				svc.CAS != nil, svc.Filetree != nil, svc.Backups != nil, svc.Watcher != nil)
		}
		if svc.Memory == nil || svc.Store == nil {
			t.Fatalf("expected Memory and Store initialized")
		}
	})
}
