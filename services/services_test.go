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

	cases := []struct {
		name    string
		build   func(t *testing.T, root string) services.Options
		wantErr string
	}{
		{
			name: "cas backend error propagates instead of nil backend",
			build: func(t *testing.T, root string) services.Options {
				blocker := filepath.Join(root, "cas-blocker")
				if err := os.WriteFile(blocker, []byte("not-a-dir"), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				return services.Options{Dirs: layout.Dirs{DataDir: root, CASDir: blocker}}
			},
			wantErr: "init cas backend",
		},
		{
			name: "backups manager error propagates instead of nil manager",
			build: func(_ *testing.T, root string) services.Options {
				return services.Options{
					Dirs:        layout.Dirs{DataDir: root, BackupDir: filepath.Join(root, "backups")},
					Maintenance: snowycfg.MaintenanceConfig{BackupRetention: -1},
				}
			},
			wantErr: "init backups manager",
		},
		{
			name: "watcher error propagates when watch is enabled without required dirs",
			build: func(_ *testing.T, root string) services.Options {
				return services.Options{
					Dirs:        layout.Dirs{DataDir: root},
					Maintenance: snowycfg.MaintenanceConfig{WatchSpec: watch.Spec{Enabled: true, All: true}},
				}
			},
			wantErr: "init filetree watcher",
		},
		{
			name: "invalid persistent secret key returns error instead of panicking",
			build: func(_ *testing.T, root string) services.Options {
				return services.Options{
					Dirs:                   layout.Dirs{DataDir: root},
					HasPersistentSecretKey: true,
					Security:               snowycfg.SecurityConfig{SecretKey: "not-a-valid-key"},
				}
			},
			wantErr: "initialize SSE key ring",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := services.NewWithOptions(tc.build(t, t.TempDir()))(nil, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestNewWithOptionsLeavesUnconfiguredOptionalComponentsNil(t *testing.T) {
	t.Parallel()
	svc, err := services.NewWithOptions(services.Options{
		Dirs: layout.Dirs{DataDir: t.TempDir()},
	})(nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if svc.CAS != nil || svc.Filetree != nil || svc.Backups != nil || svc.Watcher != nil {
		t.Fatalf("expected optional components nil, got CAS=%v FT=%v Backups=%v Watcher=%v",
			svc.CAS != nil, svc.Filetree != nil, svc.Backups != nil, svc.Watcher != nil)
	}
	if svc.Memory == nil || svc.Store == nil {
		t.Fatal("expected Memory and Store initialized")
	}
}
