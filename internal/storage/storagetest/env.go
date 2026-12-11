// Package storagetest provides shared test environments, ergonomic action
// helpers, and unified rapid property-based state machines for SnowyS3 storage
// backends. It intentionally imports only storage interfaces and shared test
// utilities to stay strictly acyclic.
package storagetest

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

// DBEnv holds a pre-migrated SQLite environment, resolved storage layout,
// serialized WriterGate, and QuotaManager shared across storage tests.
type DBEnv struct {
	t      *testing.T
	App    *laravel.App
	Client *laraveltest.Client // populated when WithVirtualClock is set
	Ctx    context.Context
	Dirs   layout.Dirs
	Gate   *sqlitex.WriterGate
	Quota  *quota.Manager
	Keys   *sse.KeyRing // populated when WithKeyRing or WithEphemeralKeyRing is set
}

// Context returns the current active context (reflecting virtual clock travel
// when Client is configured).
func (e *DBEnv) Context() context.Context {
	if e.Client != nil {
		return e.Client.Context()
	}
	return e.Ctx
}

// Travel advances the virtual clock by d and refreshes e.Ctx.
func (e *DBEnv) Travel(d time.Duration) {
	e.t.Helper()
	if e.Client == nil {
		e.t.Fatal("storagetest.DBEnv.Travel requires WithVirtualClock()")
	}
	e.Client.Travel(d)
	e.Ctx = e.Client.Context()
}

// TravelTo moves the virtual clock to ts (UTC) and refreshes e.Ctx.
func (e *DBEnv) TravelTo(ts time.Time) {
	e.t.Helper()
	if e.Client == nil {
		e.t.Fatal("storagetest.DBEnv.TravelTo requires WithVirtualClock()")
	}
	e.Client.TravelTo(ts.UTC())
	e.Ctx = e.Client.Context()
}

type envOptions struct {
	dataDir        string
	splitVolumes   bool
	virtualClock   bool
	clockStart     time.Time
	quotaCfg       *quota.Config
	keyRing        *sse.KeyRing
	ephemeralKeys  bool
	skipEnsureDirs bool
}

// EnvOption configures NewDBEnv.
type EnvOption func(*envOptions)

// WithDataDir reuses a caller-supplied root directory instead of t.TempDir().
func WithDataDir(dir string) EnvOption {
	return func(o *envOptions) { o.dataDir = dir }
}

// WithSplitVolumes places DB, CAS, and Buckets on separate directories under the root.
func WithSplitVolumes() EnvOption {
	return func(o *envOptions) { o.splitVolumes = true }
}

// WithVirtualClock initializes a laraveltest.Client for deterministic time travel.
// If start is provided and non-zero, the virtual clock starts at start.UTC().
func WithVirtualClock(start ...time.Time) EnvOption {
	return func(o *envOptions) {
		o.virtualClock = true
		if len(start) > 0 && !start[0].IsZero() {
			o.clockStart = start[0].UTC()
		}
	}
}

// WithQuotaConfig applies custom quota limits; unset directory fields inherit
// from the resolved layout.
func WithQuotaConfig(cfg quota.Config) EnvOption {
	return func(o *envOptions) {
		c := cfg
		o.quotaCfg = &c
	}
}

// WithKeyRing attaches an explicit SSE KeyRing to DBEnv.Keys.
func WithKeyRing(kr *sse.KeyRing) EnvOption {
	return func(o *envOptions) { o.keyRing = kr }
}

// WithEphemeralKeyRing creates a fresh ephemeral SSE KeyRing on DBEnv.Keys.
func WithEphemeralKeyRing() EnvOption {
	return func(o *envOptions) { o.ephemeralKeys = true }
}

// NewDBEnv constructs an isolated, pre-migrated SQLite + layout test environment
// using the cached SQLite template (never running per-test migrations).
func NewDBEnv(t *testing.T, opts ...EnvOption) *DBEnv {
	t.Helper()

	var cfg envOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	dirs := resolveEnvDirs(t, cfg)
	app, client, ctx := openEnvApp(t, dirs, cfg)
	qm := newEnvQuota(dirs, cfg.quotaCfg)
	kr := resolveEnvKeyRing(t, cfg)

	return &DBEnv{
		t:      t,
		App:    app,
		Client: client,
		Ctx:    ctx,
		Dirs:   dirs,
		Gate:   sqlitex.NewWriterGate(),
		Quota:  qm,
		Keys:   kr,
	}
}

func resolveEnvDirs(t *testing.T, cfg envOptions) layout.Dirs {
	t.Helper()
	base := cfg.dataDir
	if base == "" {
		base = t.TempDir()
	}
	lOpts := layout.Options{DataDir: base}
	if cfg.splitVolumes {
		lOpts = layout.Options{
			DataDir:    filepath.Join(base, "data"),
			DBDir:      filepath.Join(base, "db-vol"),
			CASDir:     filepath.Join(base, "cas-vol"),
			BucketsDir: filepath.Join(base, "buckets-vol"),
		}
	}
	dirs, err := layout.Resolve(lOpts)
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if !cfg.skipEnsureDirs {
		if err := dirs.Ensure(); err != nil {
			t.Fatalf("dirs.Ensure: %v", err)
		}
	}
	return dirs
}

func openEnvApp(t *testing.T, dirs layout.Dirs, cfg envOptions) (*laravel.App, *laraveltest.Client, context.Context) {
	t.Helper()
	if !cfg.virtualClock {
		app, ctx := testutil.OpenMigratedApp(t, dirs.DataDir, dirs.DBPath())
		return app, nil, ctx
	}

	testutil.SeedSQLiteDB(t, dirs.DBPath())
	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = testutil.SQLiteURL(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	client := laraveltest.New(t, laravel.Options{
		Env:     config.NewEnv(nil),
		Config:  lcfg,
		Drivers: []db.Driver{sqlite.Driver},
	})
	if !cfg.clockStart.IsZero() {
		client.TravelTo(cfg.clockStart)
	}
	return nil, client, client.Context()
}

func newEnvQuota(dirs layout.Dirs, custom *quota.Config) *quota.Manager {
	qCfg := quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	}
	if custom != nil {
		qCfg = *custom
		if qCfg.DBDir == "" {
			qCfg.DBDir = dirs.DBDir
		}
		if qCfg.CASDir == "" {
			qCfg.CASDir = dirs.CASDir
		}
		if qCfg.BucketsDir == "" {
			qCfg.BucketsDir = dirs.BucketsDir
		}
	}
	return quota.NewManager(qCfg)
}

func resolveEnvKeyRing(t *testing.T, cfg envOptions) *sse.KeyRing {
	t.Helper()
	if cfg.keyRing != nil {
		return cfg.keyRing
	}
	if !cfg.ephemeralKeys {
		return nil
	}
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("sse.NewEphemeralKeyRing: %v", err)
	}
	return kr
}

// ResetSQLiteTables deletes all rows from the given tables in order.
// Intended for rapid state-machine iterations reusing a single migrated DB.
func ResetSQLiteTables(t Fataler, ctx context.Context, tables ...string) {
	t.Helper()
	for _, tbl := range tables {
		if _, err := db.Exec(ctx, "DELETE FROM "+tbl); err != nil {
			t.Fatalf("DELETE FROM %s: %v", tbl, err)
		}
	}
}
