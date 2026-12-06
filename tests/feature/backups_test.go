package feature_test

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/database/factories"
	backupshandler "github.com/bgalush/snowys3/handlers/backups"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/middleware"
	"github.com/bgalush/snowys3/models"
)

func newBackupsTestClient(t testing.TB, customizeCfg func(*backups.Config)) (*laraveltest.Client, *backups.Manager, layout.Dirs) {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	mgrCfg := backups.Config{
		Dirs:      dirs,
		Retention: 0,
		DevMode:   true,
	}
	if customizeCfg != nil {
		customizeCfg(&mgrCfg)
	}
	mgr, err := backups.New(mgrCfg)
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}

	opts := bootstrap.OptionsForTesting(dataDir)
	baseAPI := opts.Routes.API
	opts.Routes.API = func(route *routing.Router, cfg *config.Config) {
		if baseAPI != nil {
			baseAPI(route, cfg)
		}
		hasBackups := false
		for _, rt := range route.Routes() {
			if rt.URI == "/snowy/api/v1/backups" {
				hasBackups = true
				break
			}
		}
		if !hasBackups {
			route.Middleware(auth.Via(middleware.BearerUser)).Group(func(route *routing.Router) {
				route.Get("/backups", backupshandler.Index)
				route.Post("/backups", backupshandler.Store)
				route.Get("/backups/{backup}", backupshandler.Show)
				route.Delete("/backups/{backup}", backupshandler.Destroy)
			})
		}
	}

	baseMW := opts.Middleware
	opts.Middleware = func(m *laravel.Middleware, cfg *config.Config) {
		if baseMW != nil {
			baseMW(m, cfg)
		}
		m.API.Append(web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
			return next(r.WithContext(backups.WithManager(r.Context(), mgr)))
		}))
	}

	// Use an isolated file-backed SQLite database without RefreshDatabase's enclosing
	// transaction so SQLite VACUUM INTO executes cleanly against real committed tables.
	dbPath := filepath.ToSlash(dirs.DBPath())
	client := laraveltest.New(t, opts, laraveltest.Env(map[string]string{
		"APP_ENV":           "testing",
		"APP_DEBUG":         "true",
		"APP_KEY":           crypt.GenerateKey(crypt.AES256CBC),
		"BCRYPT_ROUNDS":     "4",
		"CACHE_STORE":       "memory",
		"DATABASE_URL":      "sqlite://" + dbPath,
		"MAIL_MAILER":       "log",
		"OTEL_SDK_DISABLED": "true",
		"QUEUE_CONNECTION":  "sync",
		"SESSION_DRIVER":    "memory",
		"WORKFLOW_STORE":    "memory",
	}))
	client.Command("migrate --force").AssertSuccessful()
	return client, mgr, dirs
}

func TestBackupsAPIAdminOnlyRBACAndCRUDLifecycle(t *testing.T) {
	client, _, _ := newBackupsTestClient(t, nil)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "backup-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "backup-auditor" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "backup-member" })

	// Create a real bucket so we can verify downloaded snapshots contain live rows.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "snapshot-check",
	}).AssertCreated()

	// Unauthenticated requests receive 401 across all backup endpoints.
	client.GetJSON("/snowy/api/v1/backups").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/backups", nil).AssertUnauthorized()
	client.Get("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertUnauthorized()

	// Members and auditors receive 403 Forbidden across all backup endpoints (including via Bearer tokens).
	memberTok := client.ActingAs(&member).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "member-cli",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	for _, actor := range []*models.User{&member, &auditor} {
		client.ActingAs(actor).GetJSON("/snowy/api/v1/backups").AssertForbidden()
		client.ActingAs(actor).PostJSON("/snowy/api/v1/backups", nil).AssertForbidden()
		client.ActingAs(actor).Get("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertForbidden()
		client.ActingAs(actor).DeleteJSON("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertForbidden()
	}
	client.WithToken(memberTok.Token).GetJSON("/snowy/api/v1/backups").AssertForbidden()
	client.WithToken(memberTok.Token).PostJSON("/snowy/api/v1/backups", nil).AssertForbidden()

	// Empty list returns 200 [].
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/backups").
		AssertOK().
		AssertJSONCount("", 0)

	// Admin Bearer token creates first backup snapshot.
	adminTok := client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "admin-cli",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	first := client.WithToken(adminTok.Token).PostJSON("/snowy/api/v1/backups", nil).
		AssertCreated().
		JSON[backups.BackupInfo]()
	if !backups.ValidFilename(first.Name) || first.Size <= 0 {
		t.Fatalf("unexpected first backup info: %+v", first)
	}

	// Advance application clock and create second backup; GET /backups sorts newest-first.
	client.Travel(2 * time.Hour)
	second := client.WithToken(adminTok.Token).PostJSON("/snowy/api/v1/backups", nil).
		AssertCreated().
		JSON[backups.BackupInfo]()
	if !second.CreatedAt.After(first.CreatedAt) {
		t.Fatalf("expected second backup (%v) after first (%v)", second.CreatedAt, first.CreatedAt)
	}

	listed := client.WithToken(adminTok.Token).GetJSON("/snowy/api/v1/backups").
		AssertOK().
		AssertJSONCount("", 2).
		JSON[[]backups.BackupInfo]()
	if listed[0].Name != second.Name || listed[1].Name != first.Name {
		t.Fatalf("unexpected backup sort order: got [%s, %s], want [%s, %s]", listed[0].Name, listed[1].Name, second.Name, first.Name)
	}

	// Streaming download returns SQLite headers and a valid standalone SQLite database.
	dl := client.WithToken(adminTok.Token).Get("/snowy/api/v1/backups/"+second.Name).
		AssertOK().
		AssertHeader("Content-Type", "application/vnd.sqlite3").
		AssertHeader("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, second.Name)).
		AssertHeader("Content-Length", strconv.FormatInt(second.Size, 10))
	if int64(len(dl.Body)) != second.Size {
		t.Fatalf("downloaded byte length = %d, want %d", len(dl.Body), second.Size)
	}

	dlPath := filepath.Join(t.TempDir(), "downloaded.sqlite")
	if err := os.WriteFile(dlPath, []byte(dl.Body), 0o600); err != nil {
		t.Fatalf("write downloaded snapshot: %v", err)
	}
	dlDB, err := sql.Open("sqlite", dlPath)
	if err != nil {
		t.Fatalf("open downloaded sqlite: %v", err)
	}
	defer func() { _ = dlDB.Close() }()

	var integrity string
	if err := dlDB.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("downloaded snapshot integrity_check = (%q, %v), want ok", integrity, err)
	}
	var bktCount int
	if err := dlDB.QueryRow("SELECT COUNT(*) FROM buckets WHERE name = 'snapshot-check'").Scan(&bktCount); err != nil || bktCount != 1 {
		t.Fatalf("downloaded snapshot bucket count = (%d, %v), want 1", bktCount, err)
	}

	// Invalid filenames (including traversal attempts) fail with 400; missing valid names return 404.
	for _, invalid := range []string{"not-a-backup.sqlite", "snowy-20261206T120000Z.sqlite.tmp", "..%2Fsecret.sqlite"} {
		client.WithToken(adminTok.Token).Get("/snowy/api/v1/backups/" + invalid).AssertStatus(http.StatusBadRequest)
		client.WithToken(adminTok.Token).DeleteJSON("/snowy/api/v1/backups/" + invalid).AssertStatus(http.StatusBadRequest)
	}
	client.WithToken(adminTok.Token).Get("/snowy/api/v1/backups/snowy-20250101T000000Z.sqlite").AssertNotFound()
	client.WithToken(adminTok.Token).DeleteJSON("/snowy/api/v1/backups/snowy-20250101T000000Z.sqlite").AssertNotFound()

	// Delete removes the backup cleanly and returns 204 No Content.
	client.WithToken(adminTok.Token).DeleteJSON("/snowy/api/v1/backups/" + first.Name).AssertNoContent()
	client.WithToken(adminTok.Token).Get("/snowy/api/v1/backups/" + first.Name).AssertNotFound()
	client.WithToken(adminTok.Token).GetJSON("/snowy/api/v1/backups").
		AssertOK().
		AssertJSONCount("", 1).
		AssertJSONPath("0.name", second.Name)
}

func TestBackupsAPIInsufficientStorageReturns507(t *testing.T) {
	client, _, _ := newBackupsTestClient(t, func(cfg *backups.Config) {
		cfg.DiskMinFreeBytes = 1 << 30 // 1 GiB
		cfg.FreeSpaceFunc = func(string) (int64, error) {
			return 256 << 20, nil // 256 MiB <= floor
		}
	})

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "floor-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil).
		AssertStatus(http.StatusInsufficientStorage)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/backups").
		AssertOK().
		AssertJSONCount("", 0)
}

func TestCreateSQLiteBackupJobAndRetentionWithTravel(t *testing.T) {
	client, mgr, _ := newBackupsTestClient(t, func(cfg *backups.Config) {
		cfg.Retention = 2
	})

	// Run the job with the default context (no-op before BackupManager is wired on Services,
	// or creates an initial snapshot at T+0 once Services wires BackupManager).
	if err := (jobs.CreateSQLiteBackup{}).Handle(client.Context()); err != nil {
		t.Fatalf("CreateSQLiteBackup default context failed: %v", err)
	}

	// Run scheduled backup job 3 times separated by 24h via client.Travel and verify retention=2.
	runJob := func() error {
		return (jobs.CreateSQLiteBackup{}).Handle(backups.WithManager(client.Context(), mgr))
	}

	client.Travel(1 * time.Hour)
	if err := runJob(); err != nil {
		t.Fatalf("scheduled backup #1: %v", err)
	}
	client.Travel(24 * time.Hour)
	if err := runJob(); err != nil {
		t.Fatalf("scheduled backup #2: %v", err)
	}
	client.Travel(24 * time.Hour)
	if err := runJob(); err != nil {
		t.Fatalf("scheduled backup #3: %v", err)
	}

	snaps, err := mgr.List(client.Context())
	if err != nil {
		t.Fatalf("mgr.List: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("expected 2 retained snapshots after 3 scheduled runs, got %d: %+v", len(snaps), snaps)
	}
	if !snaps[0].CreatedAt.After(snaps[1].CreatedAt) {
		t.Fatalf("expected newest-first order after retention pruning: %+v", snaps)
	}
}
