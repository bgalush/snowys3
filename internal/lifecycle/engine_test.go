package lifecycle_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/internal/vectors"
)

type engineHarness struct {
	client *laraveltest.Client
	store  *storage.Store
	gate   *sqlitex.WriterGate
}

func newEngineHarness(t *testing.T, start time.Time) *engineHarness {
	t.Helper()

	base := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: base})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	testutil.SeedSQLiteDB(t, dirs.DBPath())

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = testutil.SQLiteURL(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	client := laraveltest.New(t, laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	client.TravelTo(start.UTC())

	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	casB, err := cas.New(cas.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	memB := memory.New(gate, qm)

	return &engineHarness{
		client: client,
		store:  storage.NewStore(casB, ftB, memB),
		gate:   gate,
	}
}

func (h *engineHarness) ctx() context.Context {
	return h.client.Context()
}

func (h *engineHarness) mustPutLifecycle(t *testing.T, bucket string, cfg lifecycle.Configuration) {
	t.Helper()
	raw, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := h.store.PutBucketLifecycle(h.ctx(), bucket, raw); err != nil {
		t.Fatalf("PutBucketLifecycle(%s): %v", bucket, err)
	}
}

func (h *engineHarness) mustPutObject(t *testing.T, bucket, key string, body []byte, tags map[string]string) storage.Object {
	t.Helper()
	obj, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
		Bucket:        bucket,
		Key:           key,
		ContentLength: int64(len(body)),
		Body:          bytes.NewReader(body),
		Tags:          tags,
	})
	if err != nil {
		t.Fatalf("PutObject(%s/%s): %v", bucket, key, err)
	}
	return obj
}

func TestEngineCurrentExpirationDaysAndDateAllBackends(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "exp-unver-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Upload old object at Day 0 and fresh object at Day 4.
			h.mustPutObject(t, bucket, "logs/old.log", []byte("0123456789"), nil) // 10 bytes
			h.mustPutObject(t, bucket, "date/item.txt", []byte("12345"), nil)     // 5 bytes

			h.client.Travel(4 * 24 * time.Hour)                            // Day 4
			h.mustPutObject(t, bucket, "logs/new.log", []byte("abc"), nil) // 3 bytes

			expDate := time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC) // Day 9
			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "expire-logs-5d",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Prefix: "logs/"},
						Expiration: &lifecycle.Expiration{Days: intPtr(5)},
					},
					{
						ID:         "expire-date-june10",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Prefix: "date/"},
						Expiration: &lifecycle.Expiration{Date: timePtr(expDate)},
					},
				},
			})

			eng := &lifecycle.Engine{Store: h.store}

			// At Day 4: neither rule should expire anything yet.
			res0, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day4): %v", err)
			}
			if res0.RulesEvaluated != 2 || res0.TotalActions() != 0 || res0.BytesReclaimed != 0 {
				t.Fatalf("day4 result = %+v, want 2 rules evaluated and 0 actions", res0)
			}

			// Travel to Day 5: logs/old.log (5d old) expires permanently; logs/new.log (1d old) and date/item.txt stay.
			h.client.Travel(1 * 24 * time.Hour) // Day 5
			res5, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day5): %v", err)
			}
			if res5.ExpiredObjects != 1 || res5.BytesReclaimed != 10 || res5.TotalActions() != 1 {
				t.Fatalf("day5 result = %+v, want 1 expired object, 10 bytes reclaimed", res5)
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "logs/old.log"}); !errors.Is(err, storage.ErrNoSuchKey) {
				t.Fatalf("logs/old.log HeadObject err = %v, want ErrNoSuchKey", err)
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "logs/new.log"}); err != nil {
				t.Fatalf("logs/new.log should still exist: %v", err)
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "date/item.txt"}); err != nil {
				t.Fatalf("date/item.txt should still exist before June 10: %v", err)
			}

			// Travel to June 10 00:00:00Z (Day 9): logs/new.log (5d old) AND date/item.txt (at Date) expire.
			h.client.TravelTo(expDate)
			res9, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day9): %v", err)
			}
			if res9.ExpiredObjects != 2 || res9.BytesReclaimed != 8 || res9.TotalActions() != 2 {
				t.Fatalf("day9 result = %+v, want 2 expired objects, 8 bytes reclaimed", res9)
			}

			bkt, err := h.store.GetBucket(h.ctx(), bucket)
			if err != nil {
				t.Fatalf("GetBucket: %v", err)
			}
			if bkt.ObjectCount != 0 || bkt.LogicalBytes != 0 {
				t.Fatalf("bucket counters after full expiration = (count=%d, bytes=%d), want (0, 0)", bkt.ObjectCount, bkt.LogicalBytes)
			}
		})
	}
}

func TestEngineVersionedExpirationInsertsDeleteMarker(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("enabled-"+string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "exp-ver-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			v1 := h.mustPutObject(t, bucket, "doc.txt", []byte("version-one"), nil) // 11 bytes

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "expire-current-3d",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{},
						Expiration: &lifecycle.Expiration{Days: intPtr(3)},
					},
				},
			})

			h.client.Travel(4 * 24 * time.Hour)
			eng := &lifecycle.Engine{Store: h.store}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket: %v", err)
			}
			// On Enabled bucket, current expiration inserts a delete marker (0 bytes reclaimed).
			if res.ExpiredObjects != 1 || res.BytesReclaimed != 0 || res.ExpiredDeleteMarkers != 0 || res.ExpiredNoncurrentVersions != 0 {
				t.Fatalf("result = %+v, want ExpiredObjects=1 BytesReclaimed=0", res)
			}

			// Current read returns 404 DeleteMarkerError, while v1 is still readable as noncurrent!
			_, err = h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt"})
			var dmErr *storage.DeleteMarkerError
			if !errors.As(err, &dmErr) || !errors.Is(err, storage.ErrNoSuchKey) {
				t.Fatalf("HeadObject(current) err = %v, want DeleteMarkerError/ErrNoSuchKey", err)
			}
			oldHead, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: v1.VersionID})
			if err != nil {
				t.Fatalf("HeadObject(v1): %v", err)
			}
			if oldHead.IsLatest || oldHead.NoncurrentSince == nil {
				t.Fatalf("v1 after expiration = (isLatest=%v noncurrentSince=%v), want (false, non-nil)", oldHead.IsLatest, oldHead.NoncurrentSince)
			}

			// Re-running must NOT insert a second delete marker!
			res2, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(second): %v", err)
			}
			if res2.TotalActions() != 0 {
				t.Fatalf("second run inserted extra action: %+v", res2)
			}
			vers, err := h.store.ListObjectVersions(h.ctx(), storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions: %v", err)
			}
			if len(vers.DeleteMarkers) != 1 || len(vers.Versions) != 1 {
				t.Fatalf("ListObjectVersions = (%d markers, %d versions), want (1, 1)", len(vers.DeleteMarkers), len(vers.Versions))
			}
		})

		t.Run("suspended-"+string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "exp-susp-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning(enabled): %v", err)
			}
			// Key A has a versioned object; Key B will be uploaded while suspended (version_id="null").
			h.mustPutObject(t, bucket, "a.txt", []byte("12345"), nil) // 5 bytes, real version ID
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningSuspended); err != nil {
				t.Fatalf("SetBucketVersioning(suspended): %v", err)
			}
			h.mustPutObject(t, bucket, "b.txt", []byte("1234567"), nil) // 7 bytes, version_id="null"

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "expire-2d",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{},
						Expiration: &lifecycle.Expiration{Days: intPtr(2)},
					},
				},
			})

			h.client.Travel(3 * 24 * time.Hour)
			eng := &lifecycle.Engine{Store: h.store}

			dryRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{DryRun: true})
			if err != nil {
				t.Fatalf("DryRun: %v", err)
			}
			liveRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("LiveRun: %v", err)
			}
			// a.txt demoted (0 bytes reclaimed), b.txt "null" replaced by "null" delete marker (7 bytes reclaimed).
			if liveRes.ExpiredObjects != 2 || liveRes.BytesReclaimed != 7 {
				t.Fatalf("liveRes = %+v, want ExpiredObjects=2 BytesReclaimed=7", liveRes)
			}
			if dryRes.ExpiredObjects != liveRes.ExpiredObjects || dryRes.BytesReclaimed != liveRes.BytesReclaimed {
				t.Fatalf("dryRes %+v != liveRes %+v", dryRes, liveRes)
			}
		})
	}
}

func TestEngineExpiredObjectDeleteMarker(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "eodm-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			// Key 1: object + delete marker (has noncurrent version -> marker MUST be kept initially).
			h.mustPutObject(t, bucket, "logs/has-history.txt", []byte("hist"), nil)
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{Bucket: bucket, Key: "logs/has-history.txt"}); err != nil {
				t.Fatalf("DeleteObject(has-history): %v", err)
			}

			// Key 2: orphaned delete marker (zero noncurrent versions -> MUST be removed immediately).
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{Bucket: bucket, Key: "logs/orphan.txt"}); err != nil {
				t.Fatalf("DeleteObject(orphan): %v", err)
			}

			// Key 3: orphaned delete marker under different prefix -> MUST be preserved.
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{Bucket: bucket, Key: "other/orphan.txt"}); err != nil {
				t.Fatalf("DeleteObject(other/orphan): %v", err)
			}

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "cleanup-logs",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{Prefix: "logs/"},
						Expiration: &lifecycle.Expiration{
							ExpiredObjectDeleteMarker: boolPtr(true),
						},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
							NoncurrentDays: 5,
						},
					},
				},
			})

			eng := &lifecycle.Engine{Store: h.store}

			// Day 0: only logs/orphan.txt is removed; logs/has-history.txt still has a 0-day-old noncurrent version.
			res0, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day0): %v", err)
			}
			if res0.ExpiredDeleteMarkers != 1 || res0.ExpiredNoncurrentVersions != 0 || res0.BytesReclaimed != 0 {
				t.Fatalf("day0 result = %+v, want ExpiredDeleteMarkers=1", res0)
			}

			// Day 6: logs/has-history.txt noncurrent version expires in Phase 1 AND its newly orphaned delete marker
			// is cleaned up in Phase 2 of the SAME pass!
			h.client.Travel(6 * 24 * time.Hour)
			res6, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day6): %v", err)
			}
			if res6.ExpiredNoncurrentVersions != 1 || res6.ExpiredDeleteMarkers != 1 || res6.BytesReclaimed != 4 {
				t.Fatalf("day6 result = %+v, want ExpiredNoncurrentVersions=1 ExpiredDeleteMarkers=1 BytesReclaimed=4", res6)
			}

			// Only other/orphan.txt remains.
			vers, err := h.store.ListObjectVersions(h.ctx(), storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions: %v", err)
			}
			if len(vers.Versions) != 0 || len(vers.DeleteMarkers) != 1 || vers.DeleteMarkers[0].Key != "other/orphan.txt" {
				t.Fatalf("remaining versions=%+v markers=%+v, want only other/orphan.txt marker", vers.Versions, vers.DeleteMarkers)
			}
		})
	}
}

func TestEngineNoncurrentVersionExpirationAndRetention(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "nc-ret-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			// Create 5 versions + a noncurrent delete marker on "doc.txt":
			// v1 (noncurrent at Day 1, 10 bytes)
			// dm1 (noncurrent delete marker at Day 2, 0 bytes)
			// v2 (noncurrent at Day 3, 20 bytes)
			// v3 (noncurrent at Day 10, 30 bytes) -> newest noncurrent #2 (retained by NewerNoncurrentVersions=2)
			// v4 (noncurrent at Day 11, 40 bytes) -> newest noncurrent #1 (retained by NewerNoncurrentVersions=2)
			// v5 (current at Day 11, 50 bytes)
			v1 := h.mustPutObject(t, bucket, "doc.txt", bytes.Repeat([]byte("1"), 10), nil)

			h.client.Travel(1 * 24 * time.Hour) // Day 1: demotes v1
			dm1, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{Bucket: bucket, Key: "doc.txt"})
			if err != nil {
				t.Fatalf("DeleteObject dm1: %v", err)
			}

			h.client.Travel(1 * 24 * time.Hour) // Day 2: demotes dm1
			v2 := h.mustPutObject(t, bucket, "doc.txt", bytes.Repeat([]byte("2"), 20), nil)

			h.client.Travel(1 * 24 * time.Hour) // Day 3: demotes v2
			v3 := h.mustPutObject(t, bucket, "doc.txt", bytes.Repeat([]byte("3"), 30), nil)

			h.client.Travel(7 * 24 * time.Hour) // Day 10: demotes v3
			v4 := h.mustPutObject(t, bucket, "doc.txt", bytes.Repeat([]byte("4"), 40), nil)

			h.client.Travel(1 * 24 * time.Hour) // Day 11: demotes v4
			v5 := h.mustPutObject(t, bucket, "doc.txt", bytes.Repeat([]byte("5"), 50), nil)

			// Also test tag-filtered NoncurrentVersionExpiration on "tagged.txt":
			// t1 (tag=temp, noncurrent at Day 11) and t2 (tag=keep, noncurrent at Day 11) and t3 (current).
			t1 := h.mustPutObject(t, bucket, "tagged.txt", bytes.Repeat([]byte("a"), 15), map[string]string{"tier": "temp"})
			t2 := h.mustPutObject(t, bucket, "tagged.txt", bytes.Repeat([]byte("b"), 25), map[string]string{"tier": "keep"})
			t3 := h.mustPutObject(t, bucket, "tagged.txt", bytes.Repeat([]byte("c"), 35), map[string]string{"tier": "temp"})

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "nc-doc-keep-2",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{Prefix: "doc.txt"},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
							NoncurrentDays:          7,
							NewerNoncurrentVersions: intPtr(2),
						},
					},
					{
						ID:     "nc-tagged-temp",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{
							Prefix: "tagged.txt",
							Tags:   []lifecycle.Tag{{Key: "tier", Value: "temp"}},
						},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
							NoncurrentDays: 7,
						},
					},
				},
			})

			// Travel to Day 30 (19 days after Day 11):
			// On doc.txt: all 5 noncurrent rows are > 7d old, NewerNoncurrentVersions=2 keeps v4 & v3,
			// expiring v2 (20B), dm1 (0B), v1 (10B) -> 3 noncurrent rows, 30 bytes!
			// On tagged.txt: t1 (temp, 15B) expires; t2 (keep) untouched; t3 (current) untouched!
			h.client.Travel(19 * 24 * time.Hour) // Day 30

			eng := &lifecycle.Engine{Store: h.store}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket: %v", err)
			}
			if res.ExpiredNoncurrentVersions != 4 || res.BytesReclaimed != 45 {
				t.Fatalf("result = %+v, want ExpiredNoncurrentVersions=4 BytesReclaimed=45", res)
			}

			// Verify surviving versions of doc.txt: v5 (latest), v4, v3; gone: v2, dm1, v1.
			for _, kept := range []string{v5.VersionID, v4.VersionID, v3.VersionID} {
				if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: kept}); err != nil {
					t.Fatalf("doc.txt version %q should be retained: %v", kept, err)
				}
			}
			for _, gone := range []string{v2.VersionID, dm1.VersionID, v1.VersionID} {
				if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: gone}); !errors.Is(err, storage.ErrNoSuchVersion) {
					t.Fatalf("doc.txt version %q err = %v, want ErrNoSuchVersion", gone, err)
				}
			}

			// Verify surviving versions of tagged.txt: t3, t2; gone: t1.
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "tagged.txt", VersionID: t1.VersionID}); !errors.Is(err, storage.ErrNoSuchVersion) {
				t.Fatalf("tagged.txt t1 err = %v, want ErrNoSuchVersion", err)
			}
			for _, kept := range []string{t3.VersionID, t2.VersionID} {
				if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "tagged.txt", VersionID: kept}); err != nil {
					t.Fatalf("tagged.txt version %q should be retained: %v", kept, err)
				}
			}
		})
	}
}

func TestEngineAbortIncompleteMultipartUploadAllBackends(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "mpu-abort-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Create 5 uploads under tmp/ (3 old at Day 0, 2 fresh at Day 9) and 1 under keep/ at Day 0.
			createWithPart := func(key string, size int) storage.MultipartUpload {
				up, err := h.store.CreateMultipartUpload(h.ctx(), storage.CreateMultipartUploadInput{
					Bucket: bucket,
					Key:    key,
				})
				if err != nil {
					t.Fatalf("CreateMultipartUpload(%s): %v", key, err)
				}
				if _, err := h.store.UploadPart(h.ctx(), storage.UploadPartInput{
					Bucket:        bucket,
					Key:           key,
					UploadID:      up.UploadID,
					PartNumber:    1,
					ContentLength: int64(size),
					Body:          bytes.NewReader(bytes.Repeat([]byte("x"), size)),
				}); err != nil {
					t.Fatalf("UploadPart(%s): %v", key, err)
				}
				return up
			}

			createWithPart("tmp/a", 100)
			createWithPart("tmp/b", 200)
			createWithPart("tmp/c", 300)
			keepUp := createWithPart("keep/old", 400)

			// Day 9: initiate 2 fresh uploads under tmp/ (will be only 2d old at Day 11).
			h.client.Travel(9 * 24 * time.Hour)
			fresh1 := createWithPart("tmp/d", 50)
			fresh2 := createWithPart("tmp/e", 60)

			// Use DaysAfterInitiation = 10 (> default 7-day multipart TTL!) to verify IncludeExpired works with date.Travel.
			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "abort-tmp-10d",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{Prefix: "tmp/"},
						AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{
							DaysAfterInitiation: 10,
						},
					},
				},
			})

			// Day 11: tmp/a, tmp/b, tmp/c are 11d old -> aborted (600 bytes reclaimed).
			// tmp/d, tmp/e are 2d old -> preserved. keep/old does not match prefix -> preserved.
			h.client.Travel(2 * 24 * time.Hour)

			eng := &lifecycle.Engine{
				Store:     h.store,
				BatchSize: 2, // force multi-page multipart pagination
			}
			dryRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{DryRun: true})
			if err != nil {
				t.Fatalf("DryRun: %v", err)
			}
			if dryRes.AbortedMultiparts != 3 || dryRes.BytesReclaimed != 600 {
				t.Fatalf("dryRes = %+v, want AbortedMultiparts=3 BytesReclaimed=600", dryRes)
			}

			liveRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("LiveRun: %v", err)
			}
			if liveRes.AbortedMultiparts != 3 || liveRes.BytesReclaimed != 600 {
				t.Fatalf("liveRes = %+v, want AbortedMultiparts=3 BytesReclaimed=600", liveRes)
			}

			// Verify remaining uploads.
			rem, err := h.store.ListMultipartUploads(h.ctx(), storage.ListMultipartUploadsInput{
				Bucket:         bucket,
				IncludeExpired: true,
			})
			if err != nil {
				t.Fatalf("ListMultipartUploads: %v", err)
			}
			gotIDs := make(map[string]bool, len(rem.Uploads))
			for _, u := range rem.Uploads {
				gotIDs[u.UploadID] = true
			}
			if len(gotIDs) != 3 || !gotIDs[keepUp.UploadID] || !gotIDs[fresh1.UploadID] || !gotIDs[fresh2.UploadID] {
				t.Fatalf("remaining uploads = %+v, want keep/old, tmp/d, tmp/e", rem.Uploads)
			}
		})
	}
}

func TestEngineFiltersDisabledRulesAndMultiRuleDedup(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "filters-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// Objects testing prefix, single tag, multi-tag And, strict size bounds, and disabled rules.
			h.mustPutObject(t, bucket, "data/match.bin", bytes.Repeat([]byte("a"), 50), map[string]string{"env": "dev", "ttl": "short"})
			h.mustPutObject(t, bucket, "data/too-small.bin", bytes.Repeat([]byte("b"), 10), map[string]string{"env": "dev", "ttl": "short"})
			h.mustPutObject(t, bucket, "data/too-large.bin", bytes.Repeat([]byte("c"), 100), map[string]string{"env": "dev", "ttl": "short"})
			h.mustPutObject(t, bucket, "data/wrong-tag.bin", bytes.Repeat([]byte("d"), 50), map[string]string{"env": "prod", "ttl": "short"})
			h.mustPutObject(t, bucket, "disabled/keep.bin", bytes.Repeat([]byte("e"), 50), nil)

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						// Matches data/match.bin (prefix + 2 tags + strict 10 < size < 100).
						ID:     "and-filter-1",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{
							Prefix: "data/",
							Tags: []lifecycle.Tag{
								{Key: "env", Value: "dev"},
								{Key: "ttl", Value: "short"},
							},
							ObjectSizeGreaterThan: int64Ptr(10),
							ObjectSizeLessThan:    int64Ptr(100),
						},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
					{
						// Overlapping enabled rule matching data/match.bin by single tag -> must dedup!
						ID:     "overlap-single-tag",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{
							Tags: []lifecycle.Tag{{Key: "env", Value: "dev"}},
							// Strict > 10 excludes too-small.bin, strict < 100 excludes too-large.bin.
							ObjectSizeGreaterThan: int64Ptr(10),
							ObjectSizeLessThan:    int64Ptr(100),
						},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
					{
						// Disabled rule matching disabled/ -> must be ignored!
						ID:         "disabled-rule",
						Status:     lifecycle.StatusDisabled,
						Filter:     lifecycle.Filter{Prefix: "disabled/"},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			})

			h.client.Travel(2 * 24 * time.Hour)
			eng := &lifecycle.Engine{Store: h.store}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket: %v", err)
			}
			// RulesEvaluated counts ONLY enabled rules (2). Only data/match.bin expires, counted ONCE!
			if res.RulesEvaluated != 2 || res.ExpiredObjects != 1 || res.BytesReclaimed != 50 {
				t.Fatalf("result = %+v, want RulesEvaluated=2 ExpiredObjects=1 BytesReclaimed=50", res)
			}

			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "data/match.bin"}); !errors.Is(err, storage.ErrNoSuchKey) {
				t.Fatalf("data/match.bin should be deleted, err=%v", err)
			}
			for _, kept := range []string{"data/too-small.bin", "data/too-large.bin", "data/wrong-tag.bin", "disabled/keep.bin"} {
				if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: kept}); err != nil {
					t.Fatalf("%s should be preserved: %v", kept, err)
				}
			}
		})
	}

	// Verify multi-rule deduplication on versioned bucket (no double delete markers, no double noncurrent deletes).
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-dedup-"+string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "vdedup-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			h.mustPutObject(t, bucket, "dup.txt", []byte("old-12"), nil) // 6B -> becomes noncurrent
			h.mustPutObject(t, bucket, "dup.txt", []byte("cur-123"), nil)

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:                          "r1",
						Status:                      lifecycle.StatusEnabled,
						Filter:                      lifecycle.Filter{},
						Expiration:                  &lifecycle.Expiration{Days: intPtr(1)},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1},
					},
					{
						ID:                          "r2",
						Status:                      lifecycle.StatusEnabled,
						Filter:                      lifecycle.Filter{Prefix: "dup"},
						Expiration:                  &lifecycle.Expiration{Days: intPtr(1)},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1},
					},
				},
			})

			h.client.Travel(2 * 24 * time.Hour)
			eng := &lifecycle.Engine{Store: h.store}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket: %v", err)
			}
			if res.ExpiredNoncurrentVersions != 1 || res.ExpiredObjects != 1 || res.BytesReclaimed != 6 {
				t.Fatalf("result = %+v, want ExpiredNoncurrentVersions=1 ExpiredObjects=1 BytesReclaimed=6", res)
			}
			vers, err := h.store.ListObjectVersions(h.ctx(), storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions: %v", err)
			}
			if len(vers.DeleteMarkers) != 1 || len(vers.Versions) != 1 {
				t.Fatalf("ListObjectVersions = (%d markers, %d versions), want (1, 1)", len(vers.DeleteMarkers), len(vers.Versions))
			}
		})
	}
}

func TestEngineDryRunMatchesLiveRunExactly(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run("versioned-"+string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "dryrun-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning: %v", err)
			}

			// 1. Key with current + noncurrent version.
			h.mustPutObject(t, bucket, "cur/a", []byte("11111"), nil)   // 5B noncurrent
			h.mustPutObject(t, bucket, "cur/a", []byte("2222222"), nil) // 7B current

			// 2. Key with noncurrent version under delete marker (both expire in one pass!).
			h.mustPutObject(t, bucket, "dm/b", []byte("333333333"), nil) // 9B noncurrent
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{Bucket: bucket, Key: "dm/b"}); err != nil {
				t.Fatalf("DeleteObject(dm/b): %v", err)
			}

			// 3. Multipart upload with 12B staged.
			up, err := h.store.CreateMultipartUpload(h.ctx(), storage.CreateMultipartUploadInput{Bucket: bucket, Key: "mpu/c"})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			if _, err := h.store.UploadPart(h.ctx(), storage.UploadPartInput{
				Bucket:        bucket,
				Key:           "mpu/c",
				UploadID:      up.UploadID,
				PartNumber:    1,
				ContentLength: 12,
				Body:          bytes.NewReader(bytes.Repeat([]byte("m"), 12)),
			}); err != nil {
				t.Fatalf("UploadPart: %v", err)
			}

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:                          "cur-and-nc",
						Status:                      lifecycle.StatusEnabled,
						Filter:                      lifecycle.Filter{Prefix: "cur/"},
						Expiration:                  &lifecycle.Expiration{Days: intPtr(2)},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 2},
					},
					{
						ID:                          "dm-and-nc",
						Status:                      lifecycle.StatusEnabled,
						Filter:                      lifecycle.Filter{Prefix: "dm/"},
						Expiration:                  &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 2},
					},
					{
						ID:                             "abort-mpu",
						Status:                         lifecycle.StatusEnabled,
						Filter:                         lifecycle.Filter{Prefix: "mpu/"},
						AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 2},
					},
				},
			})

			h.client.Travel(3 * 24 * time.Hour)
			eng := &lifecycle.Engine{Store: h.store}

			beforeBkt, err := h.store.GetBucket(h.ctx(), bucket)
			if err != nil {
				t.Fatalf("GetBucket(before): %v", err)
			}
			beforeVers, err := h.store.ListObjectVersions(h.ctx(), storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions(before): %v", err)
			}

			dryRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{DryRun: true})
			if err != nil {
				t.Fatalf("DryRun: %v", err)
			}
			if !dryRes.DryRun {
				t.Fatalf("dryRes.DryRun = false, want true")
			}

			// Verify ZERO mutations after DryRun.
			afterDryBkt, err := h.store.GetBucket(h.ctx(), bucket)
			if err != nil {
				t.Fatalf("GetBucket(after dry): %v", err)
			}
			afterDryVers, err := h.store.ListObjectVersions(h.ctx(), storage.ListObjectVersionsInput{Bucket: bucket})
			if err != nil {
				t.Fatalf("ListObjectVersions(after dry): %v", err)
			}
			afterDryMPU, err := h.store.ListMultipartUploads(h.ctx(), storage.ListMultipartUploadsInput{Bucket: bucket, IncludeExpired: true})
			if err != nil {
				t.Fatalf("ListMultipartUploads(after dry): %v", err)
			}
			if afterDryBkt.ObjectCount != beforeBkt.ObjectCount ||
				afterDryBkt.LogicalBytes != beforeBkt.LogicalBytes ||
				len(afterDryVers.Versions) != len(beforeVers.Versions) ||
				len(afterDryVers.DeleteMarkers) != len(beforeVers.DeleteMarkers) ||
				len(afterDryMPU.Uploads) != 1 {
				t.Fatalf("DryRun mutated storage state")
			}

			// Now execute live run and assert exact parity with DryRun!
			liveRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{DryRun: false})
			if err != nil {
				t.Fatalf("LiveRun: %v", err)
			}
			if liveRes.DryRun {
				t.Fatalf("liveRes.DryRun = true, want false")
			}
			if dryRes.RulesEvaluated != liveRes.RulesEvaluated ||
				dryRes.ExpiredObjects != liveRes.ExpiredObjects ||
				dryRes.ExpiredDeleteMarkers != liveRes.ExpiredDeleteMarkers ||
				dryRes.ExpiredNoncurrentVersions != liveRes.ExpiredNoncurrentVersions ||
				dryRes.AbortedMultiparts != liveRes.AbortedMultiparts ||
				dryRes.BytesReclaimed != liveRes.BytesReclaimed {
				t.Fatalf("DryRun %+v != LiveRun %+v", dryRes, liveRes)
			}
			// Expected: cur/a (1 current expired -> 0B, 1 noncurrent -> 5B), dm/b (1 noncurrent -> 9B, 1 delete marker -> 0B), mpu/c (1 aborted -> 12B).
			if liveRes.ExpiredObjects != 1 || liveRes.ExpiredDeleteMarkers != 1 || liveRes.ExpiredNoncurrentVersions != 2 || liveRes.AbortedMultiparts != 1 || liveRes.BytesReclaimed != 26 {
				t.Fatalf("liveRes = %+v, want (obj=1, dm=1, nc=2, mpu=1, bytes=26)", liveRes)
			}
		})
	}
}

func TestEngineBoundedPaginationMaxActionsAndRunAll(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	h := newEngineHarness(t, t0)

	// Missing bucket returns storage.ErrNoSuchBucket.
	eng := &lifecycle.Engine{Store: h.store}
	if _, err := eng.RunBucket(h.ctx(), "does-not-exist", lifecycle.RunOptions{}); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("RunBucket(missing) err = %v, want ErrNoSuchBucket", err)
	}

	// Create 3 buckets (cas, filetree, memory) with lifecycle + 1 bucket without lifecycle + 1 bucket with disabled-only rules.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		bucket := "paged-" + string(kind)
		if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
			Name:        bucket,
			StorageType: kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bucket, err)
		}
		for i := range 11 {
			h.mustPutObject(t, bucket, fmt.Sprintf("item-%02d.txt", i), []byte("1234"), nil) // 4B each
		}
		h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
			Rules: []lifecycle.Rule{
				{
					ID:         "expire-all-1d",
					Status:     lifecycle.StatusEnabled,
					Filter:     lifecycle.Filter{},
					Expiration: &lifecycle.Expiration{Days: intPtr(1)},
				},
			},
		})
	}

	// Bucket without lifecycle config.
	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: "no-lc", StorageType: storage.StorageCAS}); err != nil {
		t.Fatalf("CreateBucket(no-lc): %v", err)
	}
	h.mustPutObject(t, "no-lc", "keep.txt", []byte("stay"), nil)

	// Bucket with disabled-only lifecycle rule.
	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: "disabled-only", StorageType: storage.StorageMemory}); err != nil {
		t.Fatalf("CreateBucket(disabled-only): %v", err)
	}
	h.mustPutObject(t, "disabled-only", "keep.txt", []byte("stay"), nil)
	h.mustPutLifecycle(t, "disabled-only", lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:         "off",
				Status:     lifecycle.StatusDisabled,
				Filter:     lifecycle.Filter{},
				Expiration: &lifecycle.Expiration{Days: intPtr(1)},
			},
		},
	})

	// Test explicit Engine.Now injection (2 days ahead) + BatchSize=2 + MaxActionsPerBucket=3 on paged-cas first.
	nowPlus2d := t0.Add(2 * 24 * time.Hour)
	cappedEng := &lifecycle.Engine{
		Store:               h.store,
		Now:                 func() time.Time { return nowPlus2d },
		BatchSize:           2,
		MaxActionsPerBucket: 3,
	}
	partRes, err := cappedEng.RunBucket(h.ctx(), "paged-cas", lifecycle.RunOptions{})
	if err != nil {
		t.Fatalf("RunBucket(capped): %v", err)
	}
	if partRes.ExpiredObjects != 3 || partRes.BytesReclaimed != 12 {
		t.Fatalf("capped result = %+v, want ExpiredObjects=3 BytesReclaimed=12", partRes)
	}

	// Bucket with no lifecycle returns zero-count, nil error.
	noLCRes, err := cappedEng.RunBucket(h.ctx(), "no-lc", lifecycle.RunOptions{})
	if err != nil {
		t.Fatalf("RunBucket(no-lc): %v", err)
	}
	if noLCRes.RulesEvaluated != 0 || noLCRes.TotalActions() != 0 {
		t.Fatalf("no-lc result = %+v, want zero", noLCRes)
	}

	// Add a bucket with corrupt lifecycle_json directly in SQLite to verify RunAll isolates per-bucket errors.
	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: "a-corrupt-lc", StorageType: storage.StorageCAS}); err != nil {
		t.Fatalf("CreateBucket(a-corrupt-lc): %v", err)
	}
	if err := h.gate.Write(h.ctx(), func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = ? WHERE name = ?", `{"rules":[]}`, "a-corrupt-lc")
		return err
	}); err != nil {
		t.Fatalf("inject corrupt lifecycle_json: %v", err)
	}

	// RunAll with BatchSize=2 across all buckets: a-corrupt-lc errors (sorts first!),
	// yet all remaining buckets (disabled-only, paged-cas [8 left], paged-filetree [11], paged-memory [11]) still complete!
	batchEng := &lifecycle.Engine{
		Store:     h.store,
		Now:       func() time.Time { return nowPlus2d },
		BatchSize: 2,
	}
	results, runAllErr := batchEng.RunAll(h.ctx(), lifecycle.RunOptions{})
	if runAllErr == nil || !strings.Contains(runAllErr.Error(), "a-corrupt-lc") {
		t.Fatalf("RunAll err = %v, want error mentioning a-corrupt-lc", runAllErr)
	}

	byBucket := make(map[string]lifecycle.BucketRunResult, len(results))
	for _, r := range results {
		byBucket[r.Bucket] = r
	}
	if _, hasNoLC := byBucket["no-lc"]; hasNoLC {
		t.Fatalf("RunAll should skip bucket without lifecycle config")
	}
	if r := byBucket["disabled-only"]; r.RulesEvaluated != 0 || r.TotalActions() != 0 {
		t.Fatalf("disabled-only result = %+v, want 0 rules evaluated & 0 actions", r)
	}
	if r := byBucket["paged-cas"]; r.ExpiredObjects != 8 || r.BytesReclaimed != 32 {
		t.Fatalf("paged-cas remaining result = %+v, want 8 expired, 32 bytes", r)
	}
	if r := byBucket["paged-filetree"]; r.ExpiredObjects != 11 || r.BytesReclaimed != 44 {
		t.Fatalf("paged-filetree result = %+v, want 11 expired, 44 bytes", r)
	}
	if r := byBucket["paged-memory"]; r.ExpiredObjects != 11 || r.BytesReclaimed != 44 {
		t.Fatalf("paged-memory result = %+v, want 11 expired, 44 bytes", r)
	}

	// Objects in no-lc and disabled-only must still exist.
	for _, b := range []string{"no-lc", "disabled-only"} {
		if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: b, Key: "keep.txt"}); err != nil {
			t.Fatalf("%s/keep.txt should still exist: %v", b, err)
		}
	}
}

type interceptingLifecycleStore struct {
	*storage.Store
	onAfterPage func(ctx context.Context) error
	fired       bool
}

func (s *interceptingLifecycleStore) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	out, err := s.Store.ListLifecycleObjectPage(ctx, in)
	if err != nil {
		return out, err
	}
	if !s.fired && s.onAfterPage != nil {
		s.fired = true
		if hookErr := s.onAfterPage(ctx); hookErr != nil {
			return out, hookErr
		}
	}
	return out, nil
}

func TestEngineCurrentExpirationSkipsConcurrentlyOverwrittenObject(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name      string
		kind      storage.StorageType
		versioned bool
	}{
		{name: "cas-versioned", kind: storage.StorageCAS, versioned: true},
		{name: "filetree-unversioned", kind: storage.StorageFiletree, versioned: false},
		{name: "memory-versioned", kind: storage.StorageMemory, versioned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "race-" + tc.name
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        bucket,
				StorageType: tc.kind,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}
			if tc.versioned {
				if err := h.store.SetBucketVersioning(h.ctx(), bucket, storage.VersioningEnabled); err != nil {
					t.Fatalf("SetBucketVersioning: %v", err)
				}
			}

			h.mustPutObject(t, bucket, "hot.txt", []byte("stale-payload"), nil)
			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "expire-1d",
						Status:     lifecycle.StatusEnabled,
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			})

			// Advance past expiration threshold.
			h.client.Travel(2 * 24 * time.Hour)

			wrapper := &interceptingLifecycleStore{
				Store: h.store,
				onAfterPage: func(ctx context.Context) error {
					_, err := h.store.PutObject(ctx, storage.PutObjectInput{
						Bucket:        bucket,
						Key:           "hot.txt",
						ContentLength: int64(len("fresh-payload")),
						Body:          bytes.NewReader([]byte("fresh-payload")),
					})
					return err
				},
			}

			eng := &lifecycle.Engine{Store: wrapper}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket: %v", err)
			}
			if res.ExpiredObjects != 0 || res.BytesReclaimed != 0 {
				t.Fatalf("RunBucket result = %+v, want ExpiredObjects=0 BytesReclaimed=0 after concurrent overwrite", res)
			}

			// Verify the freshly overwritten object is still live and readable.
			getOut, err := h.store.GetObject(h.ctx(), storage.GetObjectInput{Bucket: bucket, Key: "hot.txt"})
			if err != nil {
				t.Fatalf("GetObject hot.txt after sweep: %v", err)
			}
			defer func() { _ = getOut.Body.Close() }()
			gotBody, err := io.ReadAll(getOut.Body)
			if err != nil {
				t.Fatalf("ReadAll hot.txt: %v", err)
			}
			if string(gotBody) != "fresh-payload" {
				t.Fatalf("hot.txt body = %q, want %q", string(gotBody), "fresh-payload")
			}
		})
	}
}

func TestEngineNoncurrentExpirationSkipsLockedVersionsAndExpiresAfterUnlock(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "lock-lc-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:              bucket,
				StorageType:       kind,
				ObjectLockEnabled: true,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			// v1: COMPLIANCE retention until Day 10
			v1, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 10,
				Body:          bytes.NewReader([]byte("0123456789")),
				Retention: &storage.ObjectRetention{
					Mode:            storage.RetentionModeCompliance,
					RetainUntilDate: t0.Add(10 * 24 * time.Hour),
				},
			})
			if err != nil {
				t.Fatalf("PutObject v1: %v", err)
			}

			// v2: GOVERNANCE retention until Day 10
			v2, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 8,
				Body:          bytes.NewReader([]byte("gov-lock")),
				Retention: &storage.ObjectRetention{
					Mode:            storage.RetentionModeGovernance,
					RetainUntilDate: t0.Add(10 * 24 * time.Hour),
				},
			})
			if err != nil {
				t.Fatalf("PutObject v2: %v", err)
			}

			// v3: LegalHold ON (no retention)
			v3, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 6,
				Body:          bytes.NewReader([]byte("lh-obj")),
				LegalHold:     storage.LegalHoldOn,
			})
			if err != nil {
				t.Fatalf("PutObject v3: %v", err)
			}

			// v4: Unlocked noncurrent version (should expire at Day 3)
			v4, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "doc.txt",
				ContentLength: 5,
				Body:          bytes.NewReader([]byte("plain")),
			})
			if err != nil {
				t.Fatalf("PutObject v4: %v", err)
			}

			// Delete current at Day 0 -> inserts delete marker, making v1..v4 all noncurrent.
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "doc.txt",
			}); err != nil {
				t.Fatalf("DeleteObject (insert delete marker): %v", err)
			}

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "expire-noncurrent-and-dm",
						Status: lifecycle.StatusEnabled,
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
							NoncurrentDays: 3,
						},
						Expiration: &lifecycle.Expiration{
							ExpiredObjectDeleteMarker: boolPtr(true),
						},
					},
				},
			})

			eng := &lifecycle.Engine{Store: h.store}

			// Advance to Day 5: v1..v4 all exceed NoncurrentDays=3, but v1/v2/v3 are locked.
			h.client.Travel(5 * 24 * time.Hour)

			// DryRun reports SkippedLockedVersions=3 and ExpiredNoncurrentVersions=1, delete marker preserved.
			dryRes, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{DryRun: true})
			if err != nil {
				t.Fatalf("RunBucket(day5 dry-run): %v", err)
			}
			if dryRes.SkippedLockedVersions != 3 || dryRes.ExpiredNoncurrentVersions != 1 || dryRes.ExpiredDeleteMarkers != 0 || dryRes.BytesReclaimed != 5 {
				t.Fatalf("day5 dry-run = %+v, want SkippedLockedVersions=3 ExpiredNoncurrentVersions=1 ExpiredDeleteMarkers=0 BytesReclaimed=5", dryRes)
			}

			// Live run at Day 5: deletes v4 only; v1, v2, v3 and delete marker remain.
			liveRes5, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day5 live): %v", err)
			}
			if liveRes5.SkippedLockedVersions != 3 || liveRes5.ExpiredNoncurrentVersions != 1 || liveRes5.ExpiredDeleteMarkers != 0 || liveRes5.BytesReclaimed != 5 {
				t.Fatalf("day5 live = %+v, want SkippedLockedVersions=3 ExpiredNoncurrentVersions=1 ExpiredDeleteMarkers=0 BytesReclaimed=5", liveRes5)
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: v4.VersionID}); !errors.Is(err, storage.ErrNoSuchVersion) {
				t.Fatalf("v4 HeadObject err = %v, want ErrNoSuchVersion", err)
			}
			for _, keepVID := range []string{v1.VersionID, v2.VersionID, v3.VersionID} {
				if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: keepVID}); err != nil {
					t.Fatalf("locked version %s should still exist: %v", keepVID, err)
				}
			}

			// Advance to Day 11: COMPLIANCE (v1) and GOVERNANCE (v2) retention expired; LegalHold (v3) still ON.
			h.client.Travel(6 * 24 * time.Hour)
			liveRes11, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(day11 live): %v", err)
			}
			if liveRes11.SkippedLockedVersions != 1 || liveRes11.ExpiredNoncurrentVersions != 2 || liveRes11.ExpiredDeleteMarkers != 0 || liveRes11.BytesReclaimed != 18 {
				t.Fatalf("day11 live = %+v, want SkippedLockedVersions=1 ExpiredNoncurrentVersions=2 ExpiredDeleteMarkers=0 BytesReclaimed=18", liveRes11)
			}
			for _, goneVID := range []string{v1.VersionID, v2.VersionID} {
				if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: goneVID}); !errors.Is(err, storage.ErrNoSuchVersion) {
					t.Fatalf("expired version %s err = %v, want ErrNoSuchVersion", goneVID, err)
				}
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "doc.txt", VersionID: v3.VersionID}); err != nil {
				t.Fatalf("legal-hold version v3 should still exist: %v", err)
			}

			// Lift LegalHold on v3 -> next sweep expires v3 AND removes the now-orphaned delete marker!
			if err := h.store.PutObjectLegalHold(h.ctx(), storage.PutObjectLegalHoldInput{
				Bucket:    bucket,
				Key:       "doc.txt",
				VersionID: v3.VersionID,
				Status:    storage.LegalHoldOff,
			}); err != nil {
				t.Fatalf("PutObjectLegalHold(OFF): %v", err)
			}
			liveResFinal, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(final): %v", err)
			}
			if liveResFinal.SkippedLockedVersions != 0 || liveResFinal.ExpiredNoncurrentVersions != 1 || liveResFinal.ExpiredDeleteMarkers != 1 || liveResFinal.BytesReclaimed != 6 {
				t.Fatalf("final live = %+v, want SkippedLockedVersions=0 ExpiredNoncurrentVersions=1 ExpiredDeleteMarkers=1 BytesReclaimed=6", liveResFinal)
			}
		})
	}
}

func TestEngineNoncurrentExpirationHandlesConcurrentLockRace(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "lock-race-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:              bucket,
				StorageType:       kind,
				ObjectLockEnabled: true,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			v1 := h.mustPutObject(t, bucket, "race.txt", []byte("v1-data"), nil)
			_ = h.mustPutObject(t, bucket, "race.txt", []byte("v2-data"), nil)

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "expire-nc-1d",
						Status: lifecycle.StatusEnabled,
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
							NoncurrentDays: 1,
						},
					},
				},
			})

			h.client.Travel(2 * 24 * time.Hour)

			// Lock v1 AFTER ListLifecycleObjectPage scans it as unlocked, right before DeleteObject runs.
			wrapper := &interceptingLifecycleStore{
				Store: h.store,
				onAfterPage: func(ctx context.Context) error {
					return h.store.PutObjectLegalHold(ctx, storage.PutObjectLegalHoldInput{
						Bucket:    bucket,
						Key:       "race.txt",
						VersionID: v1.VersionID,
						Status:    storage.LegalHoldOn,
					})
				},
			}

			eng := &lifecycle.Engine{Store: wrapper}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket(race): %v", err)
			}
			if res.SkippedLockedVersions != 1 || res.ExpiredNoncurrentVersions != 0 || res.BytesReclaimed != 0 {
				t.Fatalf("race result = %+v, want SkippedLockedVersions=1 ExpiredNoncurrentVersions=0", res)
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "race.txt", VersionID: v1.VersionID}); err != nil {
				t.Fatalf("concurrently locked v1 should still exist: %v", err)
			}
		})
	}
}

func TestEngineCurrentExpirationOnLockedBucketInsertsDeleteMarker(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newEngineHarness(t, t0)
			bucket := "lock-cur-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:              bucket,
				StorageType:       kind,
				ObjectLockEnabled: true,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			v1, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "cur.txt",
				ContentLength: 4,
				Body:          bytes.NewReader([]byte("worm")),
				Retention: &storage.ObjectRetention{
					Mode:            storage.RetentionModeCompliance,
					RetainUntilDate: t0.Add(30 * 24 * time.Hour),
				},
				LegalHold: storage.LegalHoldOn,
			})
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}

			h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "expire-cur-1d",
						Status:     lifecycle.StatusEnabled,
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			})

			h.client.Travel(2 * 24 * time.Hour)
			eng := &lifecycle.Engine{Store: h.store}
			res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{})
			if err != nil {
				t.Fatalf("RunBucket: %v", err)
			}
			if res.ExpiredObjects != 1 || res.BytesReclaimed != 0 || res.SkippedLockedVersions != 0 {
				t.Fatalf("result = %+v, want ExpiredObjects=1 BytesReclaimed=0 SkippedLockedVersions=0", res)
			}
			// Latest read returns DeleteMarkerError, while locked v1 remains intact.
			var dmErr *storage.DeleteMarkerError
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "cur.txt"}); !errors.As(err, &dmErr) {
				t.Fatalf("HeadObject latest err = %v, want DeleteMarkerError", err)
			}
			if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "cur.txt", VersionID: v1.VersionID}); err != nil {
				t.Fatalf("locked v1 should still be readable by VersionID: %v", err)
			}
		})
	}
}

func TestEngineVectorCleanupPermanentVsNonPermanent(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	h := newEngineHarness(t, t0)

	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	vecMgr, err := vectors.NewManager(vectors.Config{
		VectorsDBPath:    dirs.VectorsDBPath(),
		EnsureVectorsDir: dirs.EnsureVectorsDir,
	})
	if err != nil {
		t.Fatalf("vectors.NewManager: %v", err)
	}
	t.Cleanup(func() { _ = vecMgr.Close(context.Background()) })

	cleaner := vectors.NewCleaner(vectors.CleanerConfig{Manager: vecMgr})
	t.Cleanup(func() { _ = cleaner.Close(context.Background()) })

	// 1. Unversioned CAS bucket: dry-run preserves vectors, live permanent expiration removes them.
	unverBkt, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
		Name:        "vec-unver",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket(vec-unver): %v", err)
	}
	h.mustPutObject(t, unverBkt.Name, "expire/doc.txt", []byte("body"), nil)
	h.mustPutObject(t, unverBkt.Name, "keep/doc.txt", []byte("body"), nil)

	unverRef := vectors.BucketRef{ID: unverBkt.ID, Name: unverBkt.Name, StorageType: unverBkt.StorageType}
	if _, err := vecMgr.CreateIndex(h.ctx(), unverRef, vectors.CreateIndexInput{
		Name:           "default",
		Dimension:      2,
		DistanceMetric: vectors.MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex(vec-unver): %v", err)
	}
	if _, err := vecMgr.PutVectors(h.ctx(), unverRef, "default", []vectors.VectorInput{
		{Key: "exp-chunk", Vector: []float32{1, 0}, ObjectKey: "expire/doc.txt"},
		{Key: "keep-chunk", Vector: []float32{0, 1}, ObjectKey: "keep/doc.txt"},
	}); err != nil {
		t.Fatalf("PutVectors(vec-unver): %v", err)
	}

	h.mustPutLifecycle(t, unverBkt.Name, lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:         "expire-prefix",
				Status:     lifecycle.StatusEnabled,
				Filter:     lifecycle.Filter{Prefix: "expire/"},
				Expiration: &lifecycle.Expiration{Days: intPtr(1)},
			},
		},
	})

	// 2. Versioned CAS bucket: current expiration (delete marker) preserves vectors;
	// noncurrent version expiration permanently removes ONLY the expired version's vector.
	verBkt, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
		Name:        "vec-ver",
		StorageType: storage.StorageCAS,
	})
	if err != nil {
		t.Fatalf("CreateBucket(vec-ver): %v", err)
	}
	if err := h.store.SetBucketVersioning(h.ctx(), verBkt.Name, storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}
	v1 := h.mustPutObject(t, verBkt.Name, "report.pdf", []byte("v1"), nil)
	v2 := h.mustPutObject(t, verBkt.Name, "report.pdf", []byte("v2"), nil)

	verRef := vectors.BucketRef{ID: verBkt.ID, Name: verBkt.Name, StorageType: verBkt.StorageType}
	if _, err := vecMgr.CreateIndex(h.ctx(), verRef, vectors.CreateIndexInput{
		Name:           "default",
		Dimension:      2,
		DistanceMetric: vectors.MetricCosine,
	}); err != nil {
		t.Fatalf("CreateIndex(vec-ver): %v", err)
	}
	if _, err := vecMgr.PutVectors(h.ctx(), verRef, "default", []vectors.VectorInput{
		{Key: "report-v1", Vector: []float32{1, 0}, ObjectKey: "report.pdf", VersionID: v1.VersionID},
		{Key: "report-v2", Vector: []float32{0, 1}, ObjectKey: "report.pdf", VersionID: v2.VersionID},
	}); err != nil {
		t.Fatalf("PutVectors(vec-ver): %v", err)
	}

	h.mustPutLifecycle(t, verBkt.Name, lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:                          "expire-all",
				Status:                      lifecycle.StatusEnabled,
				Expiration:                  &lifecycle.Expiration{Days: intPtr(1)},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1},
			},
		},
	})

	h.client.Travel(2 * 24 * time.Hour)

	eng := &lifecycle.Engine{
		Store:         h.store,
		VectorCleaner: cleaner,
	}

	// Dry-run must NOT enqueue vector deletions.
	dryRes, err := eng.RunBucket(h.ctx(), unverBkt.Name, lifecycle.RunOptions{DryRun: true})
	if err != nil || dryRes.ExpiredObjects != 1 {
		t.Fatalf("dry-run RunBucket(vec-unver) = (%+v, %v), want ExpiredObjects=1", dryRes, err)
	}
	dryItems, err := vecMgr.ListItems(h.ctx(), unverRef, "default", vectors.ListItemsInput{})
	if err != nil {
		t.Fatalf("ListItems after dry-run: %v", err)
	}
	if len(dryItems.Items) != 2 {
		t.Fatalf("expected 2 vectors intact after dry-run, got %d", len(dryItems.Items))
	}
	// Run live passes on both buckets.
	liveUnver, err := eng.RunBucket(h.ctx(), unverBkt.Name, lifecycle.RunOptions{})
	if err != nil || liveUnver.ExpiredObjects != 1 {
		t.Fatalf("live RunBucket(vec-unver) = (%+v, %v), want ExpiredObjects=1", liveUnver, err)
	}
	liveVer, err := eng.RunBucket(h.ctx(), verBkt.Name, lifecycle.RunOptions{})
	if err != nil || liveVer.ExpiredNoncurrentVersions != 1 || liveVer.ExpiredObjects != 1 {
		t.Fatalf("live RunBucket(vec-ver) = (%+v, %v), want ExpiredNoncurrentVersions=1 ExpiredObjects=1", liveVer, err)
	}

	// Drain cleaner synchronously so all queued async deletions complete.
	if err := cleaner.Close(context.Background()); err != nil {
		t.Fatalf("cleaner.Close: %v", err)
	}

	unverItems, err := vecMgr.ListItems(h.ctx(), unverRef, "default", vectors.ListItemsInput{})
	if err != nil {
		t.Fatalf("ListItems(vec-unver): %v", err)
	}
	if len(unverItems.Items) != 1 || unverItems.Items[0].Key != "keep-chunk" {
		t.Fatalf("vec-unver items after lifecycle = %+v, want only keep-chunk", unverItems.Items)
	}

	// On versioned bucket: v1 was permanently expired -> removed; v2 only got a delete marker -> preserved!
	verItems, err := vecMgr.ListItems(h.ctx(), verRef, "default", vectors.ListItemsInput{})
	if err != nil {
		t.Fatalf("ListItems(vec-ver): %v", err)
	}
	if len(verItems.Items) != 1 || verItems.Items[0].Key != "report-v2" {
		t.Fatalf("vec-ver items after lifecycle = %+v, want only report-v2 (delete marker must preserve v2 vector)", verItems.Items)
	}
}
