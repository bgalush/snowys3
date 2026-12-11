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

	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/backups"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func newBackupsTestClient(t testing.TB, customizeCfg func(*backups.Config)) (*laraveltest.Client, *backups.Manager) {
	t.Helper()

	client := tests.New(t)
	svc := services.From(client.Context())
	mgrCfg := backups.Config{Dirs: svc.Dirs, Retention: 0, DevMode: true}
	if customizeCfg != nil {
		customizeCfg(&mgrCfg)
	}
	mgr, err := backups.New(mgrCfg)
	if err != nil {
		t.Fatalf("backups.New: %v", err)
	}
	svc.Backups = mgr
	return client, mgr
}

func TestBackupsAPIAdminOnlyRBACAndCRUDLifecycle(t *testing.T) {
	t.Parallel()

	client, _ := newBackupsTestClient(t, nil)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "backup-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "backup-auditor" })
	member := client.Create(factories.User, func(u *models.User) { u.Username = "backup-member" })

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "snapshot-check"}).AssertCreated()

	// Unauthenticated requests receive 401 across all backup endpoints.
	client.GetJSON("/snowy/api/v1/backups").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/backups", nil).AssertUnauthorized()
	client.Get("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertUnauthorized()

	// Members and auditors receive 403 Forbidden across all backup endpoints (including via Bearer tokens).
	memberTok := client.ActingAs(&member).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "member-cli"}).
		AssertCreated().JSON[actions.CreateTokenResult]()
	for _, actor := range []*models.User{&member, &auditor} {
		client.ActingAs(actor).GetJSON("/snowy/api/v1/backups").AssertForbidden()
		client.ActingAs(actor).PostJSON("/snowy/api/v1/backups", nil).AssertForbidden()
		client.ActingAs(actor).Get("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertForbidden()
		client.ActingAs(actor).DeleteJSON("/snowy/api/v1/backups/snowy-20261206T120000Z.sqlite").AssertForbidden()
	}
	client.WithToken(memberTok.Token).GetJSON("/snowy/api/v1/backups").AssertForbidden()
	client.WithToken(memberTok.Token).PostJSON("/snowy/api/v1/backups", nil).AssertForbidden()

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/backups").AssertOK().AssertJSONCount("items", 0)

	// Admin Bearer token creates two snapshots separated by 2h; GET /backups sorts newest-first.
	adminTok := client.ActingAs(&admin).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "admin-cli"}).
		AssertCreated().JSON[actions.CreateTokenResult]()

	first := client.WithToken(adminTok.Token).PostJSON("/snowy/api/v1/backups", nil).AssertCreated().JSON[backups.BackupInfo]()
	if !backups.ValidFilename(first.Name) || first.Size <= 0 {
		t.Fatalf("unexpected first backup info: %+v", first)
	}

	client.Travel(2 * time.Hour)
	second := client.WithToken(adminTok.Token).PostJSON("/snowy/api/v1/backups", nil).AssertCreated().JSON[backups.BackupInfo]()
	if !second.CreatedAt.After(first.CreatedAt) {
		t.Fatalf("expected second backup (%v) after first (%v)", second.CreatedAt, first.CreatedAt)
	}

	listed := client.WithToken(adminTok.Token).GetJSON("/snowy/api/v1/backups").
		AssertOK().AssertJSONCount("items", 2).JSON[actions.Page[backups.BackupInfo]]().Items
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

	// Invalid filenames fail with 400; missing valid names return 404.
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
		AssertOK().AssertJSONCount("items", 1).AssertJSONPath("items.0.name", second.Name)
}

func TestBackupsAPIInsufficientStorageReturns507(t *testing.T) {
	t.Parallel()

	client, _ := newBackupsTestClient(t, func(cfg *backups.Config) {
		cfg.DiskMinFreeBytes = 1 << 30 // 1 GiB
		cfg.FreeSpaceFunc = func(string) (int64, error) { return 256 << 20, nil }
	})

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "floor-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil).AssertStatus(http.StatusInsufficientStorage)
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/backups").AssertOK().AssertJSONCount("items", 0)
}

func TestCreateSQLiteBackupJobAndRetentionWithTravel(t *testing.T) {
	t.Parallel()

	client, mgr := newBackupsTestClient(t, func(cfg *backups.Config) {
		cfg.Retention = 2
	})

	// Run scheduled backup job 3 times separated by 24h via client.Travel and verify retention=2.
	for i, step := range []time.Duration{time.Hour, 24 * time.Hour, 24 * time.Hour} {
		client.Travel(step)
		if err := (jobs.CreateSQLiteBackup{}).Handle(client.Context()); err != nil {
			t.Fatalf("scheduled backup #%d: %v", i+1, err)
		}
	}

	snaps, err := mgr.List(client.Context())
	if err != nil {
		t.Fatalf("mgr.List: %v", err)
	}
	if len(snaps) != 2 || !snaps[0].CreatedAt.After(snaps[1].CreatedAt) {
		t.Fatalf("expected 2 newest-first retained snapshots, got %+v", snaps)
	}
}
