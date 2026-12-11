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
)

type engineHarness struct {
	client *laraveltest.Client
	store  *storage.Store
	gate   *sqlitex.WriterGate
}

func newEngineHarness(t *testing.T, start time.Time) *engineHarness {
	t.Helper()

	dirs, err := layout.Resolve(layout.Options{DataDir: t.TempDir()})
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
	qm := quota.NewManager(quota.Config{DBDir: dirs.DBDir, CASDir: dirs.CASDir, BucketsDir: dirs.BucketsDir})
	casB, err := cas.New(cas.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	return &engineHarness{
		client: client,
		store:  storage.NewStore(casB, ftB, memory.New(gate, qm)),
		gate:   gate,
	}
}

func (h *engineHarness) ctx() context.Context { return h.client.Context() }

func (h *engineHarness) mustCreateBucket(t *testing.T, name string, kind storage.StorageType, opts ...func(*storage.CreateBucketInput)) {
	t.Helper()
	in := storage.CreateBucketInput{Name: name, StorageType: kind}
	for _, opt := range opts {
		opt(&in)
	}
	if _, err := h.store.CreateBucket(h.ctx(), in); err != nil {
		t.Fatalf("CreateBucket(%s): %v", name, err)
	}
}

func (h *engineHarness) mustSetVersioning(t *testing.T, bucket string, status storage.VersioningStatus) {
	t.Helper()
	if err := h.store.SetBucketVersioning(h.ctx(), bucket, status); err != nil {
		t.Fatalf("SetBucketVersioning(%s, %s): %v", bucket, status, err)
	}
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

func (h *engineHarness) mustDeleteObject(t *testing.T, bucket, key string) storage.DeleteObjectOutput {
	t.Helper()
	out, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{Bucket: bucket, Key: key})
	if err != nil {
		t.Fatalf("DeleteObject(%s/%s): %v", bucket, key, err)
	}
	return out
}

func (h *engineHarness) mustCreateMultipartWithPart(t *testing.T, bucket, key string, size int) storage.MultipartUpload {
	t.Helper()
	up, err := h.store.CreateMultipartUpload(h.ctx(), storage.CreateMultipartUploadInput{Bucket: bucket, Key: key})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(%s/%s): %v", bucket, key, err)
	}
	if _, err := h.store.UploadPart(h.ctx(), storage.UploadPartInput{
		Bucket:        bucket,
		Key:           key,
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: int64(size),
		Body:          bytes.NewReader(bytes.Repeat([]byte("x"), size)),
	}); err != nil {
		t.Fatalf("UploadPart(%s/%s): %v", bucket, key, err)
	}
	return up
}

func (h *engineHarness) mustRun(t *testing.T, eng *lifecycle.Engine, bucket string, dryRun bool) lifecycle.BucketRunResult {
	t.Helper()
	res, err := eng.RunBucket(h.ctx(), bucket, lifecycle.RunOptions{DryRun: dryRun})
	if err != nil {
		t.Fatalf("RunBucket(%s, dryRun=%v): %v", bucket, dryRun, err)
	}
	return res
}

func (h *engineHarness) assertObjectExists(t *testing.T, bucket, key, versionID string) storage.Object {
	t.Helper()
	obj, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: key, VersionID: versionID})
	if err != nil {
		t.Fatalf("HeadObject(%s/%s@%s) should exist: %v", bucket, key, versionID, err)
	}
	return obj
}

func (h *engineHarness) assertObjectMissing(t *testing.T, bucket, key, versionID string, wantErr error) {
	t.Helper()
	if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: key, VersionID: versionID}); !errors.Is(err, wantErr) {
		t.Fatalf("HeadObject(%s/%s@%s) err = %v, want %v", bucket, key, versionID, err, wantErr)
	}
}

func (h *engineHarness) assertVersionCounts(t *testing.T, bucket string, wantMarkers, wantVersions int) {
	t.Helper()
	vers, err := h.store.ListObjectVersions(h.ctx(), storage.ListObjectVersionsInput{Bucket: bucket})
	if err != nil {
		t.Fatalf("ListObjectVersions(%s): %v", bucket, err)
	}
	if len(vers.DeleteMarkers) != wantMarkers || len(vers.Versions) != wantVersions {
		t.Fatalf("ListObjectVersions(%s) = (%d markers, %d versions), want (%d, %d)",
			bucket, len(vers.DeleteMarkers), len(vers.Versions), wantMarkers, wantVersions)
	}
}

func TestEngineVersionedExpirationEnabledInsertsDeleteMarker(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	h.mustCreateBucket(t, "exp-ver", storage.StorageCAS)
	h.mustSetVersioning(t, "exp-ver", storage.VersioningEnabled)

	v1 := h.mustPutObject(t, "exp-ver", "doc.txt", []byte("version-one"), nil)
	h.mustPutLifecycle(t, "exp-ver", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{ID: "expire-3d", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(3)}}},
	})

	h.client.Travel(4 * 24 * time.Hour)
	eng := &lifecycle.Engine{Store: h.store}
	res := h.mustRun(t, eng, "exp-ver", false)
	if res.ExpiredObjects != 1 || res.BytesReclaimed != 0 || res.ExpiredDeleteMarkers != 0 || res.ExpiredNoncurrentVersions != 0 {
		t.Fatalf("result = %+v, want ExpiredObjects=1 BytesReclaimed=0", res)
	}

	// Current read returns DeleteMarkerError; v1 stays readable as noncurrent.
	_, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: "exp-ver", Key: "doc.txt"})
	var dmErr *storage.DeleteMarkerError
	if !errors.As(err, &dmErr) || !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("HeadObject(current) err = %v, want DeleteMarkerError", err)
	}
	oldHead := h.assertObjectExists(t, "exp-ver", "doc.txt", v1.VersionID)
	if oldHead.IsLatest || oldHead.NoncurrentSince == nil {
		t.Fatalf("v1 after expiration = (isLatest=%v noncurrentSince=%v), want (false, non-nil)", oldHead.IsLatest, oldHead.NoncurrentSince)
	}

	// Re-running is idempotent (no duplicate delete marker).
	if res2 := h.mustRun(t, eng, "exp-ver", false); res2.TotalActions() != 0 {
		t.Fatalf("second run inserted extra action: %+v", res2)
	}
	h.assertVersionCounts(t, "exp-ver", 1, 1)
}

func TestEngineVersionedExpirationSuspendedReclaimsNullVersion(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	h.mustCreateBucket(t, "exp-susp", storage.StorageCAS)
	h.mustSetVersioning(t, "exp-susp", storage.VersioningEnabled)
	h.mustPutObject(t, "exp-susp", "a.txt", []byte("12345"), nil) // real version ID -> 0B reclaimed
	h.mustSetVersioning(t, "exp-susp", storage.VersioningSuspended)
	h.mustPutObject(t, "exp-susp", "b.txt", []byte("1234567"), nil) // version_id="null" -> 7B reclaimed

	h.mustPutLifecycle(t, "exp-susp", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{ID: "expire-2d", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(2)}}},
	})

	h.client.Travel(3 * 24 * time.Hour)
	eng := &lifecycle.Engine{Store: h.store}
	dryRes := h.mustRun(t, eng, "exp-susp", true)
	liveRes := h.mustRun(t, eng, "exp-susp", false)
	if liveRes.ExpiredObjects != 2 || liveRes.BytesReclaimed != 7 {
		t.Fatalf("liveRes = %+v, want ExpiredObjects=2 BytesReclaimed=7", liveRes)
	}
	if dryRes.ExpiredObjects != liveRes.ExpiredObjects || dryRes.BytesReclaimed != liveRes.BytesReclaimed {
		t.Fatalf("dryRes %+v != liveRes %+v", dryRes, liveRes)
	}
}

func TestEngineExpiredObjectDeleteMarker(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	h.mustCreateBucket(t, "eodm", storage.StorageCAS)
	h.mustSetVersioning(t, "eodm", storage.VersioningEnabled)

	h.mustPutObject(t, "eodm", "logs/has-history.txt", []byte("hist"), nil)
	h.mustDeleteObject(t, "eodm", "logs/has-history.txt")
	h.mustDeleteObject(t, "eodm", "logs/orphan.txt")
	h.mustDeleteObject(t, "eodm", "other/orphan.txt")

	h.mustPutLifecycle(t, "eodm", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{
			ID:                          "cleanup-logs",
			Status:                      lifecycle.StatusEnabled,
			Filter:                      lifecycle.Filter{Prefix: "logs/"},
			Expiration:                  &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
			NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 5},
		}},
	})

	eng := &lifecycle.Engine{Store: h.store}
	// Day 0: only logs/orphan.txt is removed.
	if res0 := h.mustRun(t, eng, "eodm", false); res0.ExpiredDeleteMarkers != 1 || res0.ExpiredNoncurrentVersions != 0 {
		t.Fatalf("day0 result = %+v, want ExpiredDeleteMarkers=1", res0)
	}

	// Day 6: Phase 1 expires noncurrent version AND Phase 2 removes its newly orphaned delete marker in one pass.
	h.client.Travel(6 * 24 * time.Hour)
	if res6 := h.mustRun(t, eng, "eodm", false); res6.ExpiredNoncurrentVersions != 1 || res6.ExpiredDeleteMarkers != 1 || res6.BytesReclaimed != 4 {
		t.Fatalf("day6 result = %+v, want nc=1 dm=1 bytes=4", res6)
	}
	h.assertVersionCounts(t, "eodm", 1, 0)
}

func TestEngineNoncurrentVersionExpirationAndRetention(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	h.mustCreateBucket(t, "nc-ret", storage.StorageCAS)
	h.mustSetVersioning(t, "nc-ret", storage.VersioningEnabled)

	// Interleaved noncurrent delete marker + 5 versions on doc.txt.
	v1 := h.mustPutObject(t, "nc-ret", "doc.txt", bytes.Repeat([]byte("1"), 10), nil)
	h.client.Travel(1 * 24 * time.Hour)
	dm1 := h.mustDeleteObject(t, "nc-ret", "doc.txt")
	h.client.Travel(1 * 24 * time.Hour)
	v2 := h.mustPutObject(t, "nc-ret", "doc.txt", bytes.Repeat([]byte("2"), 20), nil)
	h.client.Travel(1 * 24 * time.Hour)
	v3 := h.mustPutObject(t, "nc-ret", "doc.txt", bytes.Repeat([]byte("3"), 30), nil)
	h.client.Travel(7 * 24 * time.Hour)
	v4 := h.mustPutObject(t, "nc-ret", "doc.txt", bytes.Repeat([]byte("4"), 40), nil)
	h.client.Travel(1 * 24 * time.Hour)
	v5 := h.mustPutObject(t, "nc-ret", "doc.txt", bytes.Repeat([]byte("5"), 50), nil)

	// Per-version tag filtering on tagged.txt.
	t1 := h.mustPutObject(t, "nc-ret", "tagged.txt", bytes.Repeat([]byte("a"), 15), map[string]string{"tier": "temp"})
	t2 := h.mustPutObject(t, "nc-ret", "tagged.txt", bytes.Repeat([]byte("b"), 25), map[string]string{"tier": "keep"})
	t3 := h.mustPutObject(t, "nc-ret", "tagged.txt", bytes.Repeat([]byte("c"), 35), map[string]string{"tier": "temp"})

	h.mustPutLifecycle(t, "nc-ret", lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:                          "nc-doc-keep-2",
				Status:                      lifecycle.StatusEnabled,
				Filter:                      lifecycle.Filter{Prefix: "doc.txt"},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7, NewerNoncurrentVersions: intPtr(2)},
			},
			{
				ID:                          "nc-tagged-temp",
				Status:                      lifecycle.StatusEnabled,
				Filter:                      lifecycle.Filter{Prefix: "tagged.txt", Tags: []lifecycle.Tag{{Key: "tier", Value: "temp"}}},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7},
			},
		},
	})

	h.client.Travel(19 * 24 * time.Hour)
	res := h.mustRun(t, &lifecycle.Engine{Store: h.store}, "nc-ret", false)
	if res.ExpiredNoncurrentVersions != 4 || res.BytesReclaimed != 45 {
		t.Fatalf("result = %+v, want ExpiredNoncurrentVersions=4 BytesReclaimed=45", res)
	}

	for _, kept := range []string{v5.VersionID, v4.VersionID, v3.VersionID} {
		h.assertObjectExists(t, "nc-ret", "doc.txt", kept)
	}
	for _, gone := range []string{v2.VersionID, dm1.VersionID, v1.VersionID} {
		h.assertObjectMissing(t, "nc-ret", "doc.txt", gone, storage.ErrNoSuchVersion)
	}
	h.assertObjectMissing(t, "nc-ret", "tagged.txt", t1.VersionID, storage.ErrNoSuchVersion)
	h.assertObjectExists(t, "nc-ret", "tagged.txt", t2.VersionID)
	h.assertObjectExists(t, "nc-ret", "tagged.txt", t3.VersionID)
}

func TestEngineMultiRuleDeduplication(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	// Unversioned overlapping enabled rules + disabled rule: counted once, RulesEvaluated counts enabled only.
	h.mustCreateBucket(t, "dedup-unver", storage.StorageCAS)
	h.mustPutObject(t, "dedup-unver", "data/match.bin", bytes.Repeat([]byte("a"), 50), map[string]string{"env": "dev"})
	h.mustPutLifecycle(t, "dedup-unver", lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{ID: "r1", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "data/"}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
			{ID: "r2", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "env", Value: "dev"}}}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
			{ID: "off", Status: lifecycle.StatusDisabled, Filter: lifecycle.Filter{Prefix: "data/"}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
		},
	})

	// Versioned overlapping enabled rules: no duplicate delete markers or double noncurrent deletes.
	h.mustCreateBucket(t, "dedup-ver", storage.StorageCAS)
	h.mustSetVersioning(t, "dedup-ver", storage.VersioningEnabled)
	h.mustPutObject(t, "dedup-ver", "dup.txt", []byte("old-12"), nil)
	h.mustPutObject(t, "dedup-ver", "dup.txt", []byte("cur-123"), nil)
	h.mustPutLifecycle(t, "dedup-ver", lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{ID: "v1", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1}},
			{ID: "v2", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "dup"}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1}},
		},
	})

	h.client.Travel(2 * 24 * time.Hour)
	eng := &lifecycle.Engine{Store: h.store}
	if res := h.mustRun(t, eng, "dedup-unver", false); res.RulesEvaluated != 2 || res.ExpiredObjects != 1 || res.BytesReclaimed != 50 {
		t.Fatalf("unver dedup = %+v, want rules=2 expired=1 bytes=50", res)
	}
	if res := h.mustRun(t, eng, "dedup-ver", false); res.ExpiredNoncurrentVersions != 1 || res.ExpiredObjects != 1 || res.BytesReclaimed != 6 {
		t.Fatalf("ver dedup = %+v, want nc=1 expired=1 bytes=6", res)
	}
	h.assertVersionCounts(t, "dedup-ver", 1, 1)
}

func assertResultParity(t *testing.T, dry, live lifecycle.BucketRunResult) {
	t.Helper()
	if !dry.DryRun || live.DryRun {
		t.Fatalf("DryRun flags = (%v, %v), want (true, false)", dry.DryRun, live.DryRun)
	}
	if dry.RulesEvaluated != live.RulesEvaluated ||
		dry.ExpiredObjects != live.ExpiredObjects ||
		dry.ExpiredDeleteMarkers != live.ExpiredDeleteMarkers ||
		dry.ExpiredNoncurrentVersions != live.ExpiredNoncurrentVersions ||
		dry.AbortedMultiparts != live.AbortedMultiparts ||
		dry.BytesReclaimed != live.BytesReclaimed {
		t.Fatalf("DryRun %+v != LiveRun %+v", dry, live)
	}
}

func TestEngineDryRunMatchesLiveRunExactly(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	h.mustCreateBucket(t, "dryrun", storage.StorageCAS)
	h.mustSetVersioning(t, "dryrun", storage.VersioningEnabled)

	h.mustPutObject(t, "dryrun", "cur/a", []byte("11111"), nil)
	h.mustPutObject(t, "dryrun", "cur/a", []byte("2222222"), nil)
	h.mustPutObject(t, "dryrun", "dm/b", []byte("333333333"), nil)
	h.mustDeleteObject(t, "dryrun", "dm/b")
	h.mustCreateMultipartWithPart(t, "dryrun", "mpu/c", 12)

	h.mustPutLifecycle(t, "dryrun", lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{ID: "cur-nc", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "cur/"}, Expiration: &lifecycle.Expiration{Days: intPtr(2)}, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 2}},
			{ID: "dm-nc", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "dm/"}, Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)}, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 2}},
			{ID: "abort-mpu", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "mpu/"}, AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 2}},
		},
	})

	h.client.Travel(3 * 24 * time.Hour)
	eng := &lifecycle.Engine{Store: h.store}

	beforeBkt, err := h.store.GetBucket(h.ctx(), "dryrun")
	if err != nil {
		t.Fatalf("GetBucket(before): %v", err)
	}
	dryRes := h.mustRun(t, eng, "dryrun", true)

	// Zero mutations after DryRun.
	afterDryBkt, err := h.store.GetBucket(h.ctx(), "dryrun")
	if err != nil || afterDryBkt.ObjectCount != beforeBkt.ObjectCount || afterDryBkt.LogicalBytes != beforeBkt.LogicalBytes {
		t.Fatalf("DryRun mutated bucket counters: before=%+v after=%+v err=%v", beforeBkt, afterDryBkt, err)
	}
	h.assertVersionCounts(t, "dryrun", 1, 3)

	liveRes := h.mustRun(t, eng, "dryrun", false)
	assertResultParity(t, dryRes, liveRes)
	if liveRes.ExpiredObjects != 1 || liveRes.ExpiredDeleteMarkers != 1 || liveRes.ExpiredNoncurrentVersions != 2 || liveRes.AbortedMultiparts != 1 || liveRes.BytesReclaimed != 26 {
		t.Fatalf("liveRes = %+v, want (obj=1 dm=1 nc=2 mpu=1 bytes=26)", liveRes)
	}
}

func seedPaginatedBuckets(t *testing.T, h *engineHarness) {
	t.Helper()
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		bucket := "paged-" + string(kind)
		h.mustCreateBucket(t, bucket, kind)
		for i := range 11 {
			h.mustPutObject(t, bucket, fmt.Sprintf("item-%02d.txt", i), []byte("1234"), nil)
		}
		h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
			Rules: []lifecycle.Rule{{ID: "expire-1d", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}}},
		})
	}
	h.mustCreateBucket(t, "no-lc", storage.StorageCAS)
	h.mustPutObject(t, "no-lc", "keep.txt", []byte("stay"), nil)

	h.mustCreateBucket(t, "disabled-only", storage.StorageMemory)
	h.mustPutObject(t, "disabled-only", "keep.txt", []byte("stay"), nil)
	h.mustPutLifecycle(t, "disabled-only", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{ID: "off", Status: lifecycle.StatusDisabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}}},
	})

	// Multi-page multipart abort with DaysAfterInitiation=10 (> 7d default TTL) verifying IncludeExpired pagination.
	h.mustCreateBucket(t, "mpu-paged", storage.StorageCAS)
	h.mustCreateMultipartWithPart(t, "mpu-paged", "tmp/a", 100)
	h.mustCreateMultipartWithPart(t, "mpu-paged", "tmp/b", 200)
	h.mustCreateMultipartWithPart(t, "mpu-paged", "tmp/c", 300)
	h.mustCreateMultipartWithPart(t, "mpu-paged", "keep/old", 400)
	h.mustPutLifecycle(t, "mpu-paged", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{
			ID:                             "abort-10d",
			Status:                         lifecycle.StatusEnabled,
			Filter:                         lifecycle.Filter{Prefix: "tmp/"},
			AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 10},
		}},
	})
}

func TestEngineBoundedPaginationMaxActionsAndRunAll(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	h := newEngineHarness(t, t0)

	if _, err := (&lifecycle.Engine{Store: h.store}).RunBucket(h.ctx(), "missing", lifecycle.RunOptions{}); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("RunBucket(missing) err = %v, want ErrNoSuchBucket", err)
	}
	seedPaginatedBuckets(t, h)

	// MaxActionsPerBucket=3 cap on paged-cas + zero-count no-lc bucket.
	nowPlus11d := t0.Add(11 * 24 * time.Hour)
	cappedEng := &lifecycle.Engine{Store: h.store, Now: func() time.Time { return nowPlus11d }, BatchSize: 2, MaxActionsPerBucket: 3}
	if partRes := h.mustRun(t, cappedEng, "paged-cas", false); partRes.ExpiredObjects != 3 || partRes.BytesReclaimed != 12 {
		t.Fatalf("capped result = %+v, want ExpiredObjects=3 BytesReclaimed=12", partRes)
	}
	if noLCRes := h.mustRun(t, cappedEng, "no-lc", false); noLCRes.RulesEvaluated != 0 || noLCRes.TotalActions() != 0 {
		t.Fatalf("no-lc result = %+v, want zero", noLCRes)
	}

	// Corrupt lifecycle_json bucket sorts first; RunAll isolates its error so remaining buckets finish.
	h.mustCreateBucket(t, "a-corrupt-lc", storage.StorageCAS)
	if err := h.gate.Write(h.ctx(), func(txCtx context.Context) error {
		_, err := db.Exec(txCtx, "UPDATE buckets SET lifecycle_json = ? WHERE name = ?", `{"rules":[]}`, "a-corrupt-lc")
		return err
	}); err != nil {
		t.Fatalf("inject corrupt lifecycle_json: %v", err)
	}

	results, runAllErr := (&lifecycle.Engine{Store: h.store, Now: func() time.Time { return nowPlus11d }, BatchSize: 2}).RunAll(h.ctx(), lifecycle.RunOptions{})
	if runAllErr == nil || !strings.Contains(runAllErr.Error(), "a-corrupt-lc") {
		t.Fatalf("RunAll err = %v, want error mentioning a-corrupt-lc", runAllErr)
	}

	byBucket := make(map[string]lifecycle.BucketRunResult, len(results))
	for _, r := range results {
		byBucket[r.Bucket] = r
	}
	if _, hasNoLC := byBucket["no-lc"]; hasNoLC {
		t.Fatal("RunAll should skip bucket without lifecycle config")
	}
	if r := byBucket["disabled-only"]; r.RulesEvaluated != 0 || r.TotalActions() != 0 {
		t.Fatalf("disabled-only = %+v", r)
	}
	if r := byBucket["paged-cas"]; r.ExpiredObjects != 8 || r.BytesReclaimed != 32 {
		t.Fatalf("paged-cas = %+v, want 8/32", r)
	}
	if r := byBucket["paged-filetree"]; r.ExpiredObjects != 11 || r.BytesReclaimed != 44 {
		t.Fatalf("paged-filetree = %+v, want 11/44", r)
	}
	if r := byBucket["paged-memory"]; r.ExpiredObjects != 11 || r.BytesReclaimed != 44 {
		t.Fatalf("paged-memory = %+v, want 11/44", r)
	}
	if r := byBucket["mpu-paged"]; r.AbortedMultiparts != 3 || r.BytesReclaimed != 600 {
		t.Fatalf("mpu-paged = %+v, want AbortedMultiparts=3 BytesReclaimed=600", r)
	}
	h.assertObjectExists(t, "no-lc", "keep.txt", "")
	h.assertObjectExists(t, "disabled-only", "keep.txt", "")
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

func runConcurrentOverwriteCase(t *testing.T, kind storage.StorageType, versioned bool) {
	t.Helper()
	h := newEngineHarness(t, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC))
	bucket := "race-" + string(kind)
	h.mustCreateBucket(t, bucket, kind)
	if versioned {
		h.mustSetVersioning(t, bucket, storage.VersioningEnabled)
	}
	h.mustPutObject(t, bucket, "hot.txt", []byte("stale-payload"), nil)
	h.mustPutLifecycle(t, bucket, lifecycle.Configuration{
		Rules: []lifecycle.Rule{{ID: "expire-1d", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}}},
	})
	h.client.Travel(2 * 24 * time.Hour)

	wrapper := &interceptingLifecycleStore{
		Store: h.store,
		onAfterPage: func(ctx context.Context) error {
			_, err := h.store.PutObject(ctx, storage.PutObjectInput{
				Bucket: bucket, Key: "hot.txt",
				ContentLength: int64(len("fresh-payload")), Body: bytes.NewReader([]byte("fresh-payload")),
			})
			return err
		},
	}
	if res := h.mustRun(t, &lifecycle.Engine{Store: wrapper}, bucket, false); res.ExpiredObjects != 0 || res.BytesReclaimed != 0 {
		t.Fatalf("result = %+v, want 0 expired after concurrent overwrite", res)
	}

	getOut, err := h.store.GetObject(h.ctx(), storage.GetObjectInput{Bucket: bucket, Key: "hot.txt"})
	if err != nil {
		t.Fatalf("GetObject hot.txt: %v", err)
	}
	defer func() { _ = getOut.Body.Close() }()
	gotBody, err := io.ReadAll(getOut.Body)
	if err != nil || string(gotBody) != "fresh-payload" {
		t.Fatalf("hot.txt body = %q (err=%v), want fresh-payload", string(gotBody), err)
	}
}

func TestEngineCurrentExpirationSkipsConcurrentlyOverwrittenObject(t *testing.T) {
	t.Parallel()
	t.Run("cas-versioned", func(t *testing.T) { runConcurrentOverwriteCase(t, storage.StorageCAS, true) })
	t.Run("filetree-unversioned", func(t *testing.T) { runConcurrentOverwriteCase(t, storage.StorageFiletree, false) })
}

func TestEngineNoncurrentExpirationHandlesConcurrentLockRace(t *testing.T) {
	t.Parallel()
	h := newEngineHarness(t, time.Date(2026, 9, 15, 0, 0, 0, 0, time.UTC))
	h.mustCreateBucket(t, "lock-race", storage.StorageCAS, func(in *storage.CreateBucketInput) { in.ObjectLockEnabled = true })

	v1 := h.mustPutObject(t, "lock-race", "race.txt", []byte("v1-data"), nil)
	h.mustPutObject(t, "lock-race", "race.txt", []byte("v2-data"), nil)
	h.mustPutLifecycle(t, "lock-race", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{
			ID:                          "expire-nc-1d",
			Status:                      lifecycle.StatusEnabled,
			NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1},
		}},
	})
	h.client.Travel(2 * 24 * time.Hour)

	wrapper := &interceptingLifecycleStore{
		Store: h.store,
		onAfterPage: func(ctx context.Context) error {
			return h.store.PutObjectLegalHold(ctx, storage.PutObjectLegalHoldInput{
				Bucket: "lock-race", Key: "race.txt", VersionID: v1.VersionID, Status: storage.LegalHoldOn,
			})
		},
	}
	if res := h.mustRun(t, &lifecycle.Engine{Store: wrapper}, "lock-race", false); res.SkippedLockedVersions != 1 || res.ExpiredNoncurrentVersions != 0 {
		t.Fatalf("race result = %+v, want SkippedLockedVersions=1 ExpiredNoncurrentVersions=0", res)
	}
	h.assertObjectExists(t, "lock-race", "race.txt", v1.VersionID)
}

func TestEngineCurrentExpirationOnLockedBucketInsertsDeleteMarker(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)
	h := newEngineHarness(t, t0)
	h.mustCreateBucket(t, "lock-cur", storage.StorageCAS, func(in *storage.CreateBucketInput) { in.ObjectLockEnabled = true })

	v1, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
		Bucket: "lock-cur", Key: "cur.txt", ContentLength: 4, Body: bytes.NewReader([]byte("worm")),
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: t0.Add(30 * 24 * time.Hour)},
		LegalHold: storage.LegalHoldOn,
	})
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	h.mustPutLifecycle(t, "lock-cur", lifecycle.Configuration{
		Rules: []lifecycle.Rule{{ID: "expire-cur-1d", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}}},
	})

	h.client.Travel(2 * 24 * time.Hour)
	if res := h.mustRun(t, &lifecycle.Engine{Store: h.store}, "lock-cur", false); res.ExpiredObjects != 1 || res.BytesReclaimed != 0 || res.SkippedLockedVersions != 0 {
		t.Fatalf("result = %+v, want ExpiredObjects=1 BytesReclaimed=0 SkippedLockedVersions=0", res)
	}
	var dmErr *storage.DeleteMarkerError
	if _, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: "lock-cur", Key: "cur.txt"}); !errors.As(err, &dmErr) {
		t.Fatalf("HeadObject latest err = %v, want DeleteMarkerError", err)
	}
	h.assertObjectExists(t, "lock-cur", "cur.txt", v1.VersionID)
}
