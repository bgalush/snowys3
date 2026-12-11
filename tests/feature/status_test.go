package feature_test

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/database/factories"
	statushandler "github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func getStatusResponse(t *testing.T, client *laraveltest.Client) (statushandler.Response, string) {
	t.Helper()
	resp := client.GetJSON("/snowy/api/v1/status").AssertOK()
	return resp.JSON[statushandler.Response](), resp.Body
}

func TestLandingPage(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	services.From(client.Context()).Version = "9.9.9-test-version"

	client.Get("/snowy").
		AssertOK().
		AssertSee("SnowyS3").
		AssertSee("/snowy/api/v1/openapi.json").
		AssertDontSee("Version:").
		AssertDontSee("9.9.9-test-version").
		AssertDontSee("Status:").
		AssertDontSee("Degraded").
		AssertDontSee("corrupted")
}

func TestStatusHealthSummaryAndDegradedIntegrity(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	// Fresh server starts healthy with zero buckets, zero corruption, and idle scrubber.
	initial := client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":            statushandler.StatusOK,
			"version":           build.Version,
			"laravel_version":   laravel.Version,
			"buckets_count":     0,
			"corrupted_objects": 0,
			"corrupted_blobs":   0,
			"scrubber": map[string]any{
				"state":            statushandler.ScrubberStateIdle,
				"last_run_at":      nil,
				"last_verified_at": nil,
			},
		}).
		JSON[statushandler.Response]()
	if initial.Scrubber.LastRunAt != nil || initial.Scrubber.LastVerifiedAt != nil {
		t.Fatalf("expected nil scrubber timestamps on fresh server, got %+v", initial.Scrubber)
	}

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "status-admin" })
	seedStatusTestBuckets(t, client, svc, admin.ID)

	healthy, healthyBody := getStatusResponse(t, client)
	if healthy.Status != statushandler.StatusOK || healthy.BucketsCount != 3 ||
		healthy.CorruptedObjects != 0 || healthy.CorruptedBlobs != 0 || healthy.Scrubber.LastVerifiedAt == nil {
		t.Fatalf("unexpected healthy status: %+v", healthy)
	}
	assertNoSecretsLeaked(t, healthyBody, "status-cas", "status-ft", "status-mem", "cas-file.bin", "ft-file.bin", "status-admin")

	// Recording a clean scrubber run transitions scrubber state to healthy over HTTP.
	runAt := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)
	svc.Metrics.SetScrubberLastRun(runAt)

	builtHealthy, _ := getStatusResponse(t, client)
	if builtHealthy.Status != statushandler.StatusOK || builtHealthy.Scrubber.State != statushandler.ScrubberStateHealthy ||
		builtHealthy.Scrubber.LastRunAt == nil || !builtHealthy.Scrubber.LastRunAt.Equal(runAt) {
		t.Fatalf("unexpected builtHealthy status: %+v", builtHealthy)
	}

	// Flagging a CAS blob as corrupted degrades status and increments both corrupted_blobs and corrupted_objects.
	if _, err := db.Exec(ctx, "UPDATE blobs SET corrupted_at = ?, last_verified_at = ?", runAt, runAt); err != nil {
		t.Fatalf("flag CAS blob corrupted: %v", err)
	}
	client.GetJSON("/snowy/api/v1/status").AssertOK().AssertJSON(map[string]any{
		"status": statushandler.StatusDegraded, "buckets_count": 3, "corrupted_objects": 1, "corrupted_blobs": 1,
		"scrubber": map[string]any{"state": statushandler.ScrubberStateDegraded},
	})

	// Flagging the filetree object as corrupted increments corrupted_objects to 2 while corrupted_blobs stays 1.
	if _, err := db.Exec(ctx, "UPDATE objects SET corrupted_at = ? WHERE key = ?", runAt, "secret/ft-file.bin"); err != nil {
		t.Fatalf("flag filetree object corrupted: %v", err)
	}
	degraded, _ := getStatusResponse(t, client)
	if degraded.Status != statushandler.StatusDegraded || degraded.CorruptedObjects != 2 ||
		degraded.CorruptedBlobs != 1 || degraded.Scrubber.State != statushandler.ScrubberStateDegraded {
		t.Fatalf("unexpected degraded status: %+v", degraded)
	}

	// Deleting a bucket updates buckets_count immediately.
	if err := svc.Store.DeleteBucket(ctx, "status-mem"); err != nil {
		t.Fatalf("DeleteBucket(status-mem): %v", err)
	}
	client.GetJSON("/snowy/api/v1/status").AssertOK().AssertJSONPath("buckets_count", 2)
}

func seedStatusTestBuckets(t *testing.T, client *laraveltest.Client, svc *services.Services, ownerID int64) {
	t.Helper()
	ctx := client.Context()
	for _, tc := range []struct {
		name string
		kind storage.StorageType
		key  string
		body string
	}{
		{"status-cas", storage.StorageCAS, "secret/cas-file.bin", "cas-payload"},
		{"status-ft", storage.StorageFiletree, "secret/ft-file.bin", "filetree-payload"},
		{"status-mem", storage.StorageMemory, "", ""},
	} {
		if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
			Name: tc.name, StorageType: tc.kind, OwnerID: &ownerID,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.name, err)
		}
		if tc.key != "" {
			if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
				Bucket: tc.name, Key: tc.key, ContentLength: int64(len(tc.body)), Body: strings.NewReader(tc.body), ContentType: "application/octet-stream",
			}); err != nil {
				t.Fatalf("PutObject(%s/%s): %v", tc.name, tc.key, err)
			}
		}
	}
}
