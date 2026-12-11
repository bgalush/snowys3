package cas_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"go.laravel.com/db"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

var casResetTables = []string{
	"object_segments",
	"object_parts",
	"multipart_part_segments",
	"multipart_parts",
	"multipart_uploads",
	"objects",
	"blobs",
	"buckets",
}

func resetCASRapidIteration(t *rapid.T, env *storagetest.DBEnv, minPartSize int64) (*quota.Manager, *cas.Backend) {
	t.Helper()
	storagetest.ResetSQLiteTables(t, env.Ctx, casResetTables...)
	for _, dir := range []string{env.Dirs.CASBlobsDir(), env.Dirs.CASStagingDir()} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatalf("RemoveAll(%s): %v", dir, err)
		}
		if err := os.MkdirAll(dir, layout.DirMode); err != nil {
			t.Fatalf("MkdirAll(%s): %v", dir, err)
		}
	}
	qm := quota.NewManager(quota.Config{
		DBDir:      env.Dirs.DBDir,
		CASDir:     env.Dirs.CASDir,
		BucketsDir: env.Dirs.BucketsDir,
	})
	be, err := cas.New(cas.Config{
		Dirs:                 env.Dirs,
		Gate:                 env.Gate,
		Quota:                qm,
		DevMode:              true,
		MinMultipartPartSize: minPartSize,
	})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	return qm, be
}

func checkCASStagingEmpty(t *rapid.T, dirs layout.Dirs) {
	t.Helper()
	entries, err := os.ReadDir(dirs.CASStagingDir())
	if err != nil {
		t.Fatalf("ReadDir(staging): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("leaked staging files: %d", len(entries))
	}
}

func walkCASDiskBlobs(t *rapid.T, blobsDir string) map[string]struct{} {
	t.Helper()
	diskBlobs := make(map[string]struct{})
	err := filepath.WalkDir(blobsDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		if runtime.GOOS != "windows" {
			info, infoErr := d.Info()
			if infoErr != nil {
				return infoErr
			}
			if info.Mode().Perm() != 0o400 {
				return fmt.Errorf("blob %s mode = %o, want 0400", path, info.Mode().Perm())
			}
		}
		rel, relErr := filepath.Rel(blobsDir, path)
		if relErr != nil {
			return relErr
		}
		diskBlobs[filepath.ToSlash(rel)] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("walk cas/blobs: %v", err)
	}
	return diskBlobs
}

func checkCASBlobsExactParity(t *rapid.T, ctx context.Context, dirs layout.Dirs) {
	t.Helper()
	diskBlobs := walkCASDiskBlobs(t, dirs.CASBlobsDir())

	type dbBlobRow struct {
		ID         int64  `db:"id"`
		StorageKey string `db:"storage_key"`
	}
	dbRows, err := db.Select[dbBlobRow](ctx, "SELECT id, storage_key FROM blobs")
	if err != nil {
		t.Fatalf("select blobs: %v", err)
	}
	dbByKey := make(map[string]int64, len(dbRows))
	dbByID := make(map[int64]string, len(dbRows))
	for _, r := range dbRows {
		dbByKey[r.StorageKey] = r.ID
		dbByID[r.ID] = r.StorageKey
		if _, onDisk := diskBlobs[r.StorageKey]; !onDisk {
			t.Fatalf("blobs row id=%d storage_key=%s missing on disk", r.ID, r.StorageKey)
		}
	}
	for k := range diskBlobs {
		if _, inDB := dbByKey[k]; !inDB {
			t.Fatalf("orphan disk blob %s has no SQLite blobs row", k)
		}
	}

	refIDs, err := db.Select[int64](ctx, `
		SELECT blob_id FROM object_segments
		UNION
		SELECT blob_id FROM multipart_part_segments
		UNION
		SELECT blob_id FROM multipart_parts WHERE blob_id IS NOT NULL
	`)
	if err != nil {
		t.Fatalf("select referenced blob_ids: %v", err)
	}
	refSet := make(map[int64]struct{}, len(refIDs))
	for _, id := range refIDs {
		refSet[id] = struct{}{}
	}
	for id, sk := range dbByID {
		if _, ok := refSet[id]; !ok {
			t.Fatalf("unreferenced leaked blob id=%d storage_key=%s", id, sk)
		}
	}
}

func checkCASVersioningSQLite(t *rapid.T, ctx context.Context, be *cas.Backend, bucket string) {
	t.Helper()
	bkt, err := be.GetBucket(ctx, bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	dupLatest, err := db.SelectOne[int](ctx, `
		SELECT COUNT(*) FROM (
			SELECT key FROM objects WHERE bucket_id = ? AND is_latest = 1 GROUP BY key HAVING COUNT(*) > 1
		)
	`, bkt.ID)
	if err != nil || dupLatest != 0 {
		t.Fatalf("duplicate is_latest=1 rows: %d (err=%v)", dupLatest, err)
	}
	unreferenced, err := db.SelectOne[int](ctx, `
		SELECT COUNT(*) FROM blobs b
		WHERE NOT EXISTS (SELECT 1 FROM object_segments os WHERE os.blob_id = b.id)
	`)
	if err != nil || unreferenced != 0 {
		t.Fatalf("unreferenced CAS blobs in SQLite: %d (err=%v)", unreferenced, err)
	}
}

func TestCasBackendStateMachine(t *testing.T) {
	t.Parallel()
	env := storagetest.NewDBEnv(t)
	storagetest.RunCoreStateMachine(t, storagetest.CoreHooks{
		Kind: storage.StorageCAS,
		NewInstance: func(rt *rapid.T, _ int) storagetest.CoreInstance {
			qm, be := resetCASRapidIteration(rt, env, storagetest.RapidMinMultipartPartSize)
			return storagetest.CoreInstance{
				Ctx:     env.Ctx,
				Backend: be,
				Quota:   qm,
				CheckFast: func(rt *rapid.T, _ *storagetest.CoreModel) {
					checkCASStagingEmpty(rt, env.Dirs)
				},
				CheckFull: func(rt *rapid.T, _ *storagetest.CoreModel) {
					checkCASBlobsExactParity(rt, env.Ctx, env.Dirs)
				},
			}
		},
	})
}

func TestCASVersioningStateMachineRapid(t *testing.T) {
	t.Parallel()
	env := storagetest.NewDBEnv(t)
	storagetest.RunVersioningStateMachine(t, storagetest.VersioningHooks{
		Kind: storage.StorageCAS,
		NewInstance: func(rt *rapid.T, _ int) storagetest.VersioningInstance {
			_, be := resetCASRapidIteration(rt, env, 0)
			return storagetest.VersioningInstance{
				Ctx:     env.Ctx,
				Backend: be,
				Config:  storage.NewStore(be, nil, nil),
				Bucket:  "ver-prop",
				CheckFull: func(rt *rapid.T, model *storagetest.VersioningModel) {
					checkCASVersioningSQLite(rt, env.Ctx, be, model.Bucket)
				},
			}
		},
	})
}

func TestCASObjectLockRapidProperties(t *testing.T) {
	t.Parallel()
	storagetest.RunObjectLockStateMachine(t, storagetest.ObjectLockHooks{
		Kind:         storage.StorageCAS,
		BucketPrefix: "cas-lock-prop",
		NewInstance: func(rt *rapid.T, env *storagetest.DBEnv, _ int) storagetest.ObjectLockInstance {
			qm := quota.NewManager(quota.Config{
				DBDir:      env.Dirs.DBDir,
				CASDir:     env.Dirs.CASDir,
				BucketsDir: env.Dirs.BucketsDir,
			})
			be, err := cas.New(cas.Config{
				Dirs:    env.Dirs,
				Gate:    env.Gate,
				Quota:   qm,
				DevMode: true,
			})
			if err != nil {
				rt.Fatalf("cas.New: %v", err)
			}
			return storagetest.ObjectLockInstance{
				Backend: be,
				Config:  storage.NewStore(be, nil, nil),
				Lock:    be,
			}
		},
	})
}
