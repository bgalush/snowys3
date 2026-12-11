package filetree

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/db"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

var filetreeResetTables = []string{
	"object_parts",
	"multipart_parts",
	"multipart_uploads",
	"objects",
	"buckets",
}

func hasFiletreePathConflict(objects map[string]storagetest.CoreObject, candidate string) bool {
	if _, exists := objects[candidate]; exists {
		return false
	}
	prefix := candidate + "/"
	for k := range objects {
		if strings.HasPrefix(k, prefix) || strings.HasPrefix(candidate, k+"/") {
			return true
		}
	}
	return false
}

func walkFiletreeBucket(t *rapid.T, bName, bucketDir string) (map[string][]byte, map[string]int64) {
	t.Helper()
	diskFiles := make(map[string][]byte)
	stagingFiles := make(map[string]int64)

	err := filepath.WalkDir(bucketDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || p == bucketDir {
			return walkErr
		}
		rel, err := filepath.Rel(bucketDir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == stagingDirName || strings.HasPrefix(relSlash, stagingDirName+"/") {
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			stagingFiles[relSlash] = info.Size()
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected symlink %s/%s", bName, relSlash)
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		diskFiles[relSlash] = data
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", bucketDir, err)
	}
	return diskFiles, stagingFiles
}

func checkFiletreeBucketParity(t *rapid.T, ctx context.Context, dirs layout.Dirs, fb *FiletreeBackend, bName string, model *storagetest.CoreModel) {
	t.Helper()
	bucketDir := filepath.Join(dirs.BucketsDir, bName)
	diskFiles, stagingFiles := walkFiletreeBucket(t, bName, bucketDir)

	bObjs := model.Buckets[bName].Objects
	if len(diskFiles) != len(bObjs) {
		t.Fatalf("bucket %s disk file count = %d, model object count = %d", bName, len(diskFiles), len(bObjs))
	}
	for k, mObj := range bObjs {
		dBytes, ok := diskFiles[k]
		if !ok || !bytes.Equal(dBytes, mObj.Data) {
			t.Fatalf("disk mismatch for %s/%q (present=%v)", bName, k, ok)
		}
	}

	checkFiletreeSQLiteRows(t, ctx, fb, bName, diskFiles)
	checkFiletreeStagingFiles(t, bName, stagingFiles, model.Uploads)
}

func checkFiletreeSQLiteRows(t *rapid.T, ctx context.Context, fb *FiletreeBackend, bName string, diskFiles map[string][]byte) {
	t.Helper()
	b, err := fb.GetBucket(ctx, bName)
	if err != nil {
		t.Fatalf("GetBucket(%s): %v", bName, err)
	}
	type sqlObj struct {
		Key  string `db:"key"`
		Size int64  `db:"size"`
	}
	rows, err := db.Select[sqlObj](ctx, "SELECT key, size FROM objects WHERE bucket_id = ?", b.ID)
	if err != nil {
		t.Fatalf("select sqlite objects(%s): %v", bName, err)
	}
	if len(rows) != len(diskFiles) {
		t.Fatalf("bucket %s sqlite objects count = %d, disk count = %d", bName, len(rows), len(diskFiles))
	}
	for _, r := range rows {
		dBytes, ok := diskFiles[r.Key]
		if !ok || int64(len(dBytes)) != r.Size {
			t.Fatalf("sqlite/disk mismatch for %s/%q (sqlite=%d, disk=%d, ok=%v)", bName, r.Key, r.Size, len(dBytes), ok)
		}
	}
}

func checkFiletreeStagingFiles(t *rapid.T, bName string, stagingFiles map[string]int64, uploads map[string]*storagetest.CoreUpload) {
	t.Helper()
	expected := make(map[string]int64)
	for uid, up := range uploads {
		if up.Bucket != bName {
			continue
		}
		for pn, p := range up.Parts {
			rel := fmt.Sprintf("%s/mp-%s/%d.part", stagingDirName, uid, pn)
			expected[rel] = int64(len(p.Data))
		}
	}
	if !maps.Equal(stagingFiles, expected) {
		t.Fatalf("bucket %s staging files = %v, want %v", bName, stagingFiles, expected)
	}
}

func TestFiletreeBackendStateMachine(t *testing.T) {
	t.Parallel()
	env := storagetest.NewDBEnv(t)
	fb, err := New(Config{
		Dirs:                 env.Dirs,
		Gate:                 env.Gate,
		Quota:                env.Quota,
		DevMode:              true,
		MinMultipartPartSize: storagetest.RapidMinMultipartPartSize,
	})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}

	storagetest.RunCoreStateMachine(t, storagetest.CoreHooks{
		Kind:               storage.StorageFiletree,
		CopyRecomputesETag: true,
		HasPathConflict:    hasFiletreePathConflict,
		Keys: []string{
			"alpha.txt",
			"empty.bin",
			"dir",
			"dir/one.txt",
			"dir/sub/two.bin",
			"dir0/sibling.txt",
			"2026-12-06T03:00:00Z/event:1.json",
		},
		ListPrefixes: []string{"", "dir/", "d"},
		NewInstance: func(rt *rapid.T, iter int) storagetest.CoreInstance {
			storagetest.ResetSQLiteTables(rt, env.Ctx, filetreeResetTables...)
			if err := os.RemoveAll(env.Dirs.BucketsDir); err != nil {
				rt.Fatalf("clean buckets dir: %v", err)
			}
			if err := os.MkdirAll(env.Dirs.BucketsDir, layout.DirMode); err != nil {
				rt.Fatalf("recreate buckets dir: %v", err)
			}
			return storagetest.CoreInstance{
				Ctx:     env.Ctx,
				Backend: fb,
				Quota:   env.Quota,
				Buckets: []storage.CreateBucketInput{
					{Name: fmt.Sprintf("rapid-ft-a-%d", iter), StorageType: storage.StorageFiletree},
					{Name: fmt.Sprintf("rapid-ft-b-%d", iter), StorageType: storage.StorageFiletree},
				},
				CheckFull: func(rt *rapid.T, model *storagetest.CoreModel) {
					for _, bName := range slices.Sorted(maps.Keys(model.Buckets)) {
						checkFiletreeBucketParity(rt, env.Ctx, env.Dirs, fb, bName, model)
					}
				},
			}
		},
	})
}
