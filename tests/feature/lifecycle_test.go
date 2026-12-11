package feature_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/database/factories"
	metricshandler "github.com/bgalush/snowys3/handlers/metrics"
	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestControlPlaneLifecycleRunRBACDryRunTimeTravelAndMetrics(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "lc-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "lc-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "lc-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "lc-collab" })

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "lc-cas", "storage_type": "cas"}).AssertCreated()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/lc-cas/grants/lc-collab", map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()
	if err := svc.Store.SetBucketVersioning(ctx, "lc-cas", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}

	// Auth & validation checks:
	client.PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", nil).AssertUnauthorized()
	client.ActingAs(&collab).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", nil).AssertForbidden()
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", nil).AssertForbidden()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/no-such-bkt/lifecycle/run", nil).AssertNotFound()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": "maybe"}).AssertStatus(http.StatusBadRequest)

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": true}).
		AssertOK().AssertJSONPath("bucket", "lc-cas").AssertJSONPath("dry_run", true).
		AssertJSONPath("rules_evaluated", 0).AssertJSONPath("expired_objects", 0)

	days5, ncDays3, newerNC1, abortDays2, expDM := 5, 3, 1, 2, true
	encodedCfg, err := lifecycle.EncodeConfigurationJSON(lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{ID: "expire-logs", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "logs/"}, Expiration: &lifecycle.Expiration{Days: &days5}},
			{ID: "trim-noncurrent", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "hist/"}, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: ncDays3, NewerNoncurrentVersions: &newerNC1}},
			{ID: "clean-orphan-dm", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "orphan/"}, Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: &expDM}},
			{ID: "abort-mpu", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "uploads/"}, AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: abortDays2}},
		},
	})
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := svc.Store.PutBucketLifecycle(ctx, "lc-cas", encodedCfg); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}

	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{Bucket: "lc-cas", Key: "logs/a.log", ContentLength: 5, Body: strings.NewReader("hello")}); err != nil {
		t.Fatalf("PutObject logs/a.log: %v", err)
	}
	for _, body := range []string{"v1-old", "v2-mid", "v3-cur"} {
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{Bucket: "lc-cas", Key: "hist/item.txt", ContentLength: int64(len(body)), Body: strings.NewReader(body)}); err != nil {
			t.Fatalf("PutObject hist/item.txt: %v", err)
		}
	}
	if _, err := svc.Store.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "lc-cas", Key: "orphan/gone.txt"}); err != nil {
		t.Fatalf("DeleteObject orphan/gone.txt: %v", err)
	}
	if _, err := svc.Store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{Bucket: "lc-cas", Key: "uploads/stale.bin"}); err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	client.Travel(10 * 24 * time.Hour)

	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": true}).
		AssertOK().AssertJSONPath("bucket", "lc-cas").AssertJSONPath("dry_run", true).
		AssertJSONPath("rules_evaluated", 4).AssertJSONPath("expired_objects", 1).
		AssertJSONPath("expired_delete_markers", 1).AssertJSONPath("expired_noncurrent_versions", 1).
		AssertJSONPath("aborted_multiparts", 1)

	metricsHandler := metricshandler.Handler(true, svc.Metrics)
	scrapeMetrics := func() string {
		t.Helper()
		rec := doMetricsRequest(client, metricsHandler, http.MethodGet, "127.0.0.1:9000", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /snowy/metrics = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	if strings.Contains(scrapeMetrics(), `snowy_lifecycle_runs_total{outcome="success"}`) {
		t.Fatalf("dry-run should not record snowy_lifecycle_runs_total")
	}

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": false}).
		AssertOK().AssertJSONPath("bucket", "lc-cas").AssertJSONPath("dry_run", false).
		AssertJSONPath("expired_objects", 1).AssertJSONPath("expired_delete_markers", 1).
		AssertJSONPath("expired_noncurrent_versions", 1).AssertJSONPath("aborted_multiparts", 1)

	assertBodyContains(t, scrapeMetrics(),
		`snowy_lifecycle_runs_total{outcome="success"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="lc-cas"} 2`,
		`snowy_lifecycle_expired_versions_total{bucket="lc-cas"} 1`,
		`snowy_lifecycle_aborted_multiparts_total{bucket="lc-cas"} 1`,
	)

	if err := (jobs.EvaluateBucketLifecycle{}).Handle(client.Context()); err != nil {
		t.Fatalf("EvaluateBucketLifecycle.Handle: %v", err)
	}
	assertBodyContains(t, scrapeMetrics(), `snowy_lifecycle_runs_total{outcome="success"} 2`)

	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/lc-cas?force=true").AssertNoContent()
	if strings.Contains(scrapeMetrics(), `bucket="lc-cas"`) {
		t.Fatalf("deleted bucket lc-cas still present in lifecycle metrics")
	}
}

func TestControlPlaneLifecycleRunRecordsPartialMetricsOnError(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "lc-part-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "lc-partial", "storage_type": "filetree"}).AssertCreated()

	days1 := 1
	rawCfg, err := lifecycle.EncodeConfigurationJSON(lifecycle.Configuration{
		Rules: []lifecycle.Rule{{ID: "expire-1d", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: &days1}}},
	})
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := svc.Store.PutBucketLifecycle(ctx, "lc-partial", rawCfg); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}

	for _, key := range []string{"a.txt", "b.txt"} {
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket: "lc-partial", Key: key, ContentLength: 4, Body: strings.NewReader("data"),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", key, err)
		}
	}

	bPath := filepath.Join(svc.Dirs.BucketsDir, "lc-partial", "b.txt")
	if err := os.Remove(bPath); err != nil {
		t.Fatalf("remove b.txt: %v", err)
	}
	if err := os.Mkdir(bPath, 0o750); err != nil {
		t.Fatalf("mkdir b.txt: %v", err)
	}

	client.Travel(2 * 24 * time.Hour)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-partial/lifecycle/run", map[string]any{"dry_run": false}).
		AssertStatus(http.StatusInternalServerError)

	rec := doMetricsRequest(client, metricshandler.Handler(true, svc.Metrics), http.MethodGet, "127.0.0.1:9000", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /snowy/metrics = %d, want 200", rec.Code)
	}
	assertBodyContains(t, rec.Body.String(),
		`snowy_lifecycle_runs_total{outcome="error"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="lc-partial"} 1`,
	)
}

func TestControlPlaneLifecycleRunSkipsLockedVersionsWithTimeTravel(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "lc-ol-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "lc-worm", "storage_type": "cas", "object_lock_enabled": true,
	}).AssertCreated()

	ncDays, expDM := 3, true
	rawCfg, err := lifecycle.EncodeConfigurationJSON(lifecycle.Configuration{
		Rules: []lifecycle.Rule{{
			ID:                          "expire-noncurrent-3d-and-dm",
			Status:                      lifecycle.StatusEnabled,
			Filter:                      lifecycle.Filter{Prefix: "hist/"},
			NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: ncDays},
			Expiration:                  &lifecycle.Expiration{ExpiredObjectDeleteMarker: &expDM},
		}},
	})
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := svc.Store.PutBucketLifecycle(ctx, "lc-worm", rawCfg); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}

	now := time.Now().UTC()
	putVer := func(body string, ret *storage.ObjectRetention, lh storage.LegalHoldStatus) storage.Object {
		t.Helper()
		obj, putErr := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket: "lc-worm", Key: "hist/doc.txt", ContentLength: int64(len(body)), Body: strings.NewReader(body),
			Retention: ret, LegalHold: lh,
		})
		if putErr != nil {
			t.Fatalf("PutObject(%s): %v", body, putErr)
		}
		return obj
	}
	v1 := putVer("v1", nil, "")
	v2 := putVer("v2", &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: now.Add(10 * 24 * time.Hour)}, "")
	v3 := putVer("v3", &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: now.Add(15 * 24 * time.Hour)}, "")
	v4 := putVer("v4", nil, storage.LegalHoldOn)
	// Insert a delete marker so v1..v4 are all noncurrent behind it (delete marker stays until all locked versions clear).
	if _, err := svc.Store.DeleteObject(ctx, storage.DeleteObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt"}); err != nil {
		t.Fatalf("DeleteObject (insert delete marker): %v", err)
	}

	// +5d: v1 expires; v2/v3/v4 locked; delete marker preserved.
	client.Travel(5 * 24 * time.Hour)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-worm/lifecycle/run", map[string]any{"dry_run": true}).
		AssertOK().AssertJSONPath("dry_run", true).
		AssertJSONPath("expired_noncurrent_versions", 1).AssertJSONPath("skipped_locked_versions", 3).AssertJSONPath("expired_delete_markers", 0)
	client.ActingAs(&admin).Post("/snowy/api/v1/buckets/lc-worm/lifecycle/run", nil).
		AssertOK().AssertJSONPath("dry_run", false).
		AssertJSONPath("expired_noncurrent_versions", 1).AssertJSONPath("skipped_locked_versions", 3).AssertJSONPath("expired_delete_markers", 0)

	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: v1.VersionID}); err == nil {
		t.Fatal("expected unlocked noncurrent v1 to be expired")
	}
	for _, vid := range []string{v2.VersionID, v3.VersionID, v4.VersionID} {
		if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: vid}); err != nil {
			t.Fatalf("locked version %s should still exist: %v", vid, err)
		}
	}

	// +25d total: v2 (10d) and v3 (15d) expire; v4 LegalHold ON still skipped; delete marker still preserved.
	client.Travel(20 * 24 * time.Hour)
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-worm/lifecycle/run", map[string]any{}).
		AssertOK().AssertJSONPath("expired_noncurrent_versions", 2).
		AssertJSONPath("skipped_locked_versions", 1).AssertJSONPath("expired_delete_markers", 0)

	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: v4.VersionID}); err != nil {
		t.Fatalf("LegalHold ON version %s must never be expired by lifecycle: %v", v4.VersionID, err)
	}

	// Lift LegalHold on v4 -> subsequent lifecycle run expires v4 AND removes the now-orphaned delete marker.
	if err := svc.Store.PutObjectLegalHold(client.Context(), storage.PutObjectLegalHoldInput{
		Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: v4.VersionID, Status: storage.LegalHoldOff,
	}); err != nil {
		t.Fatalf("PutObjectLegalHold(OFF): %v", err)
	}
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-worm/lifecycle/run", map[string]any{}).
		AssertOK().AssertJSONPath("expired_noncurrent_versions", 1).
		AssertJSONPath("skipped_locked_versions", 0).AssertJSONPath("expired_delete_markers", 1)
	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: v4.VersionID}); err == nil {
		t.Fatal("expected v4 to be expired after lifting LegalHold")
	}
}
