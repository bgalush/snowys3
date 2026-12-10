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
	if svc == nil || svc.Store == nil {
		t.Fatal("services not initialized")
	}

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "lc-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "lc-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "lc-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "lc-collab" })

	// Create owner's CAS bucket, grant collab full permissions (including manage), and enable versioning.
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "lc-cas",
		"storage_type": "cas",
	}).AssertCreated()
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
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": "maybe"}).
		AssertStatus(http.StatusBadRequest)

	// No lifecycle config -> returns 200 with zero counts.
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": true}).
		AssertOK().
		AssertJSONPath("bucket", "lc-cas").
		AssertJSONPath("dry_run", true).
		AssertJSONPath("rules_evaluated", 0).
		AssertJSONPath("expired_objects", 0)

	// Configure lifecycle rules covering Expiration (Days), NoncurrentVersionExpiration, ExpiredObjectDeleteMarker, and AbortIncompleteMultipartUpload.
	days5 := 5
	ncDays3 := 3
	newerNC1 := 1
	abortDays2 := 2
	expDM := true
	cfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:         "expire-logs",
				Status:     lifecycle.StatusEnabled,
				Filter:     lifecycle.Filter{Prefix: "logs/"},
				Expiration: &lifecycle.Expiration{Days: &days5},
			},
			{
				ID:     "trim-noncurrent",
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{Prefix: "hist/"},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
					NoncurrentDays:          ncDays3,
					NewerNoncurrentVersions: &newerNC1,
				},
			},
			{
				ID:         "clean-orphan-dm",
				Status:     lifecycle.StatusEnabled,
				Filter:     lifecycle.Filter{Prefix: "orphan/"},
				Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: &expDM},
			},
			{
				ID:                             "abort-mpu",
				Status:                         lifecycle.StatusEnabled,
				Filter:                         lifecycle.Filter{Prefix: "uploads/"},
				AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: abortDays2},
			},
		},
	}
	encodedCfg, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := svc.Store.PutBucketLifecycle(ctx, "lc-cas", encodedCfg); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}

	// Seed objects at T0:
	// 1) logs/a.log (will expire -> delete marker on versioned bucket)
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "lc-cas", Key: "logs/a.log", ContentLength: 5, Body: strings.NewReader("hello"),
	}); err != nil {
		t.Fatalf("PutObject logs/a.log: %v", err)
	}
	// 2) hist/item.txt with 3 versions (v1, v2 noncurrent, v3 latest -> keeping 1 newer noncurrent expires only v1!)
	for _, body := range []string{"v1-old", "v2-mid", "v3-cur"} {
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket: "lc-cas", Key: "hist/item.txt", ContentLength: int64(len(body)), Body: strings.NewReader(body),
		}); err != nil {
			t.Fatalf("PutObject hist/item.txt: %v", err)
		}
	}
	// 3) orphan/gone.txt: lone delete marker with 0 noncurrent versions
	if _, err := svc.Store.DeleteObject(ctx, storage.DeleteObjectInput{
		Bucket: "lc-cas", Key: "orphan/gone.txt",
	}); err != nil {
		t.Fatalf("DeleteObject orphan/gone.txt: %v", err)
	}
	// 4) uploads/stale.bin: incomplete multipart upload
	if _, err := svc.Store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "lc-cas", Key: "uploads/stale.bin",
	}); err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}

	// Advance clock by 10 days using client.Travel!
	client.Travel(10 * 24 * time.Hour)

	// Dry-run preview returns exact candidate counts without mutating storage or metrics.
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": true}).
		AssertOK().
		AssertJSONPath("bucket", "lc-cas").
		AssertJSONPath("dry_run", true).
		AssertJSONPath("rules_evaluated", 4).
		AssertJSONPath("expired_objects", 1).
		AssertJSONPath("expired_delete_markers", 1).
		AssertJSONPath("expired_noncurrent_versions", 1).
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

	// Confirm dry-run did not increment Prometheus counters.
	metricsDry := scrapeMetrics()
	if strings.Contains(metricsDry, `snowy_lifecycle_runs_total{outcome="success"}`) {
		t.Fatalf("dry-run should not record snowy_lifecycle_runs_total:\n%s", metricsDry)
	}

	// Live run as admin executes all 4 actions and increments Prometheus counters.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-cas/lifecycle/run", map[string]any{"dry_run": false}).
		AssertOK().
		AssertJSONPath("bucket", "lc-cas").
		AssertJSONPath("dry_run", false).
		AssertJSONPath("expired_objects", 1).
		AssertJSONPath("expired_delete_markers", 1).
		AssertJSONPath("expired_noncurrent_versions", 1).
		AssertJSONPath("aborted_multiparts", 1)

	metricsAfter := scrapeMetrics()
	for _, want := range []string{
		`snowy_lifecycle_runs_total{outcome="success"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="lc-cas"} 2`,
		`snowy_lifecycle_expired_versions_total{bucket="lc-cas"} 1`,
		`snowy_lifecycle_aborted_multiparts_total{bucket="lc-cas"} 1`,
	} {
		if !strings.Contains(metricsAfter, want) {
			t.Fatalf("missing metric %q after lifecycle run:\n%s", want, metricsAfter)
		}
	}

	// Scheduled job EvaluateBucketLifecycle also executes cleanly and increments runs_total.
	if err := (jobs.EvaluateBucketLifecycle{}).Handle(client.Context()); err != nil {
		t.Fatalf("EvaluateBucketLifecycle.Handle: %v", err)
	}
	metricsAfterJob := scrapeMetrics()
	if !strings.Contains(metricsAfterJob, `snowy_lifecycle_runs_total{outcome="success"} 2`) {
		t.Fatalf("expected runs_total=2 after scheduled job:\n%s", metricsAfterJob)
	}

	// Force-deleting the bucket prunes its bucket-labeled lifecycle metrics!
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/lc-cas?force=true").AssertNoContent()
	metricsPruned := scrapeMetrics()
	if strings.Contains(metricsPruned, `bucket="lc-cas"`) {
		t.Fatalf("deleted bucket lc-cas still present in lifecycle metrics:\n%s", metricsPruned)
	}
}

func TestControlPlaneLifecycleRunRecordsPartialMetricsOnError(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil || svc.Dirs.BucketsDir == "" {
		t.Fatal("services not initialized")
	}

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "lc-part-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "lc-partial",
		"storage_type": "filetree",
	}).AssertCreated()

	days1 := 1
	rawCfg, err := lifecycle.EncodeConfigurationJSON(lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:         "expire-1d",
				Status:     lifecycle.StatusEnabled,
				Expiration: &lifecycle.Expiration{Days: &days1},
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := svc.Store.PutBucketLifecycle(ctx, "lc-partial", rawCfg); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}

	for _, key := range []string{"a.txt", "b.txt"} {
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "lc-partial",
			Key:           key,
			ContentLength: 4,
			Body:          strings.NewReader("data"),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", key, err)
		}
	}

	// Replace b.txt on disk with a directory so DeleteObject("b.txt") returns ErrConflict
	// AFTER a.txt has already been expired in the same lifecycle pass.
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
	metricsBody := rec.Body.String()
	for _, want := range []string{
		`snowy_lifecycle_runs_total{outcome="error"} 1`,
		`snowy_lifecycle_expired_objects_total{bucket="lc-partial"} 1`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Fatalf("missing partial-run metric %q:\n%s", want, metricsBody)
		}
	}
}

func TestControlPlaneLifecycleRunSkipsLockedVersionsWithTimeTravel(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		t.Fatal("services not initialized")
	}

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "lc-ol-admin" })

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":                "lc-worm",
		"storage_type":        "cas",
		"object_lock_enabled": true,
	}).AssertCreated()

	ncDays := 3
	rawCfg, err := lifecycle.EncodeConfigurationJSON(lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:     "expire-noncurrent-3d",
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{Prefix: "hist/"},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
					NoncurrentDays: ncDays,
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	if err := svc.Store.PutBucketLifecycle(ctx, "lc-worm", rawCfg); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}

	now := time.Now().UTC()
	// v1: unlocked noncurrent (will expire at +5d)
	v1, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "lc-worm", Key: "hist/doc.txt", ContentLength: 2, Body: strings.NewReader("v1"),
	})
	if err != nil {
		t.Fatalf("PutObject v1: %v", err)
	}
	// v2: GOVERNANCE locked for 10 days (skipped at +5d, expired at +20d)
	v2, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "lc-worm", Key: "hist/doc.txt", ContentLength: 2, Body: strings.NewReader("v2"),
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: now.Add(10 * 24 * time.Hour)},
	})
	if err != nil {
		t.Fatalf("PutObject v2: %v", err)
	}
	// v3: COMPLIANCE locked for 15 days (skipped at +5d, expired at +20d)
	v3, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "lc-worm", Key: "hist/doc.txt", ContentLength: 2, Body: strings.NewReader("v3"),
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: now.Add(15 * 24 * time.Hour)},
	})
	if err != nil {
		t.Fatalf("PutObject v3: %v", err)
	}
	// v4: LegalHold ON (always skipped!)
	v4, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "lc-worm", Key: "hist/doc.txt", ContentLength: 2, Body: strings.NewReader("v4"),
		LegalHold: storage.LegalHoldOn,
	})
	if err != nil {
		t.Fatalf("PutObject v4: %v", err)
	}
	// v5: current latest version (makes v1..v4 noncurrent)
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "lc-worm", Key: "hist/doc.txt", ContentLength: 2, Body: strings.NewReader("v5"),
	}); err != nil {
		t.Fatalf("PutObject v5: %v", err)
	}

	// Travel +5 days: noncurrent age (5d) >= 3d, so v1 is eligible and v2,v3,v4 are actively locked.
	client.Travel(5 * 24 * time.Hour)

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-worm/lifecycle/run", map[string]any{"dry_run": true}).
		AssertOK().
		AssertJSONPath("dry_run", true).
		AssertJSONPath("expired_noncurrent_versions", 1).
		AssertJSONPath("skipped_locked_versions", 3)

	client.ActingAs(&admin).Post("/snowy/api/v1/buckets/lc-worm/lifecycle/run", nil).
		AssertOK().
		AssertJSONPath("dry_run", false).
		AssertJSONPath("expired_noncurrent_versions", 1).
		AssertJSONPath("skipped_locked_versions", 3)

	// v1 gone; v2, v3, v4 intact.
	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: v1.VersionID}); err == nil {
		t.Fatal("expected unlocked noncurrent v1 to be expired")
	}
	for _, vid := range []string{v2.VersionID, v3.VersionID, v4.VersionID} {
		if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: vid}); err != nil {
			t.Fatalf("locked version %s should still exist: %v", vid, err)
		}
	}

	// Travel +20 days (total +25d): v2 (10d) and v3 (15d) retention expired; v4 LegalHold ON STILL skipped!
	client.Travel(20 * 24 * time.Hour)

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/lc-worm/lifecycle/run", map[string]any{}).
		AssertOK().
		AssertJSONPath("expired_noncurrent_versions", 2).
		AssertJSONPath("skipped_locked_versions", 1)

	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "lc-worm", Key: "hist/doc.txt", VersionID: v4.VersionID}); err != nil {
		t.Fatalf("LegalHold ON version %s must never be expired by lifecycle: %v", v4.VersionID, err)
	}
}
