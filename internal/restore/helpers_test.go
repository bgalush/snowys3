package restore_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	laravel "go.laravel.com"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/internal/backups"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/services"
)

func setupMigratedStore(t *testing.T, dirs layout.Dirs) (*laravel.App, context.Context, *storage.Store) {
	t.Helper()
	app, err := bootstrap.New(bootstrap.Config{
		Dev: true,
		Storage: snowycfg.StorageConfig{
			DataDir:       dirs.DataDir,
			DBDir:         dirs.DBDir,
			CASDir:        dirs.CASDir,
			BucketsDir:    dirs.BucketsDir,
			BackupDir:     dirs.BackupDir,
			VectorsDir:    dirs.VectorsDir,
			SQLiteSyncOff: true,
			TemplateDB:    testutil.MustTemplateDBBytes(t),
		},
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	ctx := app.Context(context.Background())
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		_ = app.Close()
		t.Fatal("expected services.Store from bootstrapped app")
	}
	return app, ctx, svc.Store
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func md5Hex(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

type restoreFixture struct {
	t      *testing.T
	dirs   layout.Dirs
	app    *laravel.App
	ctx    context.Context
	store  *storage.Store
	closed bool
}

func newRestoreFixture(t *testing.T, opts ...layout.Options) *restoreFixture {
	t.Helper()
	opt := layout.Options{DataDir: t.TempDir()}
	if len(opts) > 0 {
		opt = opts[0]
		if opt.DataDir == "" {
			opt.DataDir = t.TempDir()
		}
	}
	dirs, err := layout.Resolve(opt)
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	app, ctx, store := setupMigratedStore(t, dirs)
	f := &restoreFixture{t: t, dirs: dirs, app: app, ctx: ctx, store: store}
	t.Cleanup(func() {
		if !f.closed {
			_ = f.app.Close()
		}
	})
	return f
}

func (f *restoreFixture) mustCreateBucket(name string, st storage.StorageType) storage.Bucket {
	f.t.Helper()
	b, err := f.store.CreateBucket(f.ctx, storage.CreateBucketInput{Name: name, StorageType: st})
	if err != nil {
		f.t.Fatalf("CreateBucket(%s): %v", name, err)
	}
	return b
}

func (f *restoreFixture) mustPut(bucket, key string, data []byte) storage.Object {
	f.t.Helper()
	obj, err := f.store.PutObject(f.ctx, storage.PutObjectInput{
		Bucket:        bucket,
		Key:           key,
		ContentLength: int64(len(data)),
		Body:          bytes.NewReader(data),
	})
	if err != nil {
		f.t.Fatalf("PutObject(%s/%s): %v", bucket, key, err)
	}
	return obj
}

func (f *restoreFixture) mustStartMultipart(bucket, key string, parts ...[]byte) string {
	f.t.Helper()
	up, err := f.store.CreateMultipartUpload(f.ctx, storage.CreateMultipartUploadInput{Bucket: bucket, Key: key})
	if err != nil {
		f.t.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}
	for i, p := range parts {
		if _, err := f.store.UploadPart(f.ctx, storage.UploadPartInput{
			Bucket:        bucket,
			Key:           key,
			UploadID:      up.UploadID,
			PartNumber:    i + 1,
			ContentLength: int64(len(p)),
			Body:          bytes.NewReader(p),
		}); err != nil {
			f.t.Fatalf("UploadPart(%s/%s p%d): %v", bucket, key, i+1, err)
		}
	}
	return up.UploadID
}

func (f *restoreFixture) mustSnapshot() string {
	f.t.Helper()
	mgr, err := backups.New(backups.Config{Dirs: f.dirs, DevMode: true})
	if err != nil {
		f.t.Fatalf("backups.New: %v", err)
	}
	snap, err := mgr.Create(f.ctx)
	if err != nil {
		f.t.Fatalf("mgr.Create: %v", err)
	}
	return filepath.Join(f.dirs.BackupDir, snap.Name)
}

func (f *restoreFixture) mustClose() {
	f.t.Helper()
	if f.closed {
		return
	}
	f.closed = true
	if err := f.app.Close(); err != nil {
		f.t.Fatalf("app.Close: %v", err)
	}
}

func (f *restoreFixture) mustSnapshotAndClose() string {
	f.t.Helper()
	snapPath := f.mustSnapshot()
	f.mustClose()
	return snapPath
}

func (f *restoreFixture) mustReadLiveDB() []byte {
	f.t.Helper()
	raw, err := os.ReadFile(f.dirs.DBPath())
	if err != nil {
		f.t.Fatalf("read live db: %v", err)
	}
	return raw
}

func (f *restoreFixture) assertLiveDBUnchanged(before []byte) {
	f.t.Helper()
	after := f.mustReadLiveDB()
	if !bytes.Equal(before, after) {
		f.t.Fatal("live snowy.sqlite was modified unexpectedly")
	}
}

func (f *restoreFixture) assertNoStagedTempFiles(ignoreName string, extraDirs ...string) {
	f.t.Helper()
	dirs := append([]string{f.dirs.DBDir}, extraDirs...)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			f.t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, e := range entries {
			if e.Name() != ignoreName && strings.Contains(e.Name(), ".restore.") {
				f.t.Fatalf("leftover staged temp file %q in %s", e.Name(), dir)
			}
		}
	}
}

func cloneAndTamperSnapshot(t *testing.T, baseSnapPath, name, sqlStmt string, args ...any) string {
	t.Helper()
	raw, err := os.ReadFile(baseSnapPath)
	if err != nil {
		t.Fatalf("read base snapshot: %v", err)
	}
	dst := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		t.Fatalf("write cloned snapshot %s: %v", name, err)
	}
	conn, err := sql.Open("sqlite", dst)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", name, err)
	}
	if _, err := conn.Exec(sqlStmt, args...); err != nil {
		_ = conn.Close()
		t.Fatalf("tamper %s: %v", name, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close tampered %s: %v", name, err)
	}
	return dst
}

func assertRowCount(t *testing.T, conn *sql.DB, query string, want int, args ...any) {
	t.Helper()
	var got int
	if err := conn.QueryRow(query, args...).Scan(&got); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	if got != want {
		t.Fatalf("query %q = %d, want %d", query, got, want)
	}
}
