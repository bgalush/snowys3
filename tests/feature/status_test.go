package feature_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"

	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/database/factories"
	statushandler "github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/internal/build"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestStatusEndpoint(t *testing.T) {
	client := tests.New(t)

	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":          "ok",
			"version":         build.Version,
			"laravel_version": laravel.Version,
		})
}

func TestLandingPage(t *testing.T) {
	client := tests.New(t)

	client.Get("/snowy").
		AssertOK().
		AssertSee("SnowyS3")
}

func TestStatusHealthSummaryAndDegradedIntegrity(t *testing.T) {
	client := newStatusHandlerTestClient(t)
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

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "status-admin"
	})

	// Create buckets across cas, filetree, and memory, and store objects.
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
			Name:        tc.name,
			StorageType: tc.kind,
			OwnerID:     &admin.ID,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", tc.name, err)
		}
		if tc.key != "" {
			if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
				Bucket:        tc.name,
				Key:           tc.key,
				ContentLength: int64(len(tc.body)),
				Body:          strings.NewReader(tc.body),
				ContentType:   "application/octet-stream",
			}); err != nil {
				t.Fatalf("PutObject(%s/%s): %v", tc.name, tc.key, err)
			}
		}
	}

	healthyResp := client.GetJSON("/snowy/api/v1/status").AssertOK()
	healthy := healthyResp.JSON[statushandler.Response]()
	if healthy.Status != statushandler.StatusOK {
		t.Errorf("healthy status = %q, want ok", healthy.Status)
	}
	if healthy.BucketsCount != 3 {
		t.Errorf("buckets_count = %d, want 3", healthy.BucketsCount)
	}
	if healthy.CorruptedObjects != 0 || healthy.CorruptedBlobs != 0 {
		t.Errorf("corrupted counts = (%d, %d), want (0, 0)", healthy.CorruptedObjects, healthy.CorruptedBlobs)
	}
	if healthy.Scrubber.LastVerifiedAt == nil {
		t.Errorf("expected scrubber.last_verified_at to be populated after filetree upload")
	}

	// Ensure no bucket names, object keys, or usernames leak into public status JSON.
	for _, secret := range []string{"status-cas", "status-ft", "status-mem", "cas-file.bin", "ft-file.bin", "status-admin"} {
		if strings.Contains(healthyResp.Body, secret) {
			t.Errorf("sensitive value %q leaked into /snowy/api/v1/status response: %s", secret, healthyResp.Body)
		}
	}

	// When the metrics registry records a scrubber run with zero corruption, scrubber state becomes healthy.
	reg := metrics.NewRegistry()
	runAt := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC)
	reg.SetScrubberLastRun(runAt)

	builtHealthy, err := statushandler.Build(ctx, build.Version, reg)
	if err != nil {
		t.Fatalf("status.Build healthy: %v", err)
	}
	if builtHealthy.Status != statushandler.StatusOK || builtHealthy.Scrubber.State != statushandler.ScrubberStateHealthy {
		t.Errorf("builtHealthy = %+v, want status=ok scrubber.state=healthy", builtHealthy)
	}
	if builtHealthy.Scrubber.LastRunAt == nil || !builtHealthy.Scrubber.LastRunAt.Equal(runAt) {
		t.Errorf("builtHealthy.Scrubber.LastRunAt = %v, want %v", builtHealthy.Scrubber.LastRunAt, runAt)
	}

	// Flagging a CAS blob as corrupted degrades status and increments both corrupted_blobs and corrupted_objects.
	if _, err := db.Exec(ctx, "UPDATE blobs SET corrupted_at = ?, last_verified_at = ?", runAt, runAt); err != nil {
		t.Fatalf("flag CAS blob corrupted: %v", err)
	}
	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":            statushandler.StatusDegraded,
			"buckets_count":     3,
			"corrupted_objects": 1,
			"corrupted_blobs":   1,
			"scrubber": map[string]any{
				"state": statushandler.ScrubberStateDegraded,
			},
		})

	// Flagging the filetree object as corrupted increments corrupted_objects to 2 while corrupted_blobs stays 1.
	if _, err := db.Exec(ctx, "UPDATE objects SET corrupted_at = ? WHERE key = ?", runAt, "secret/ft-file.bin"); err != nil {
		t.Fatalf("flag filetree object corrupted: %v", err)
	}
	builtDegraded, err := statushandler.Build(ctx, build.Version, reg)
	if err != nil {
		t.Fatalf("status.Build degraded: %v", err)
	}
	if builtDegraded.Status != statushandler.StatusDegraded ||
		builtDegraded.CorruptedObjects != 2 ||
		builtDegraded.CorruptedBlobs != 1 ||
		builtDegraded.Scrubber.State != statushandler.ScrubberStateDegraded {
		t.Errorf("builtDegraded = %+v, want degraded with (2 objects, 1 blob)", builtDegraded)
	}

	// Deleting a bucket updates buckets_count immediately.
	if err := svc.Store.DeleteBucket(ctx, "status-mem"); err != nil {
		t.Fatalf("DeleteBucket(status-mem): %v", err)
	}
	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSONPath("buckets_count", 2)
}

func newStatusHandlerTestClient(t *testing.T) *laraveltest.Client {
	t.Helper()

	dataDir := t.TempDir()
	dbPath := filepath.ToSlash(filepath.Join(dataDir, "db", "test.sqlite"))
	opts := bootstrap.OptionsForTesting(dataDir)
	opts.Routes.API = func(route *routing.Router, _ *config.Config) {
		route.Get("/status", statushandler.Show)
	}

	return laraveltest.New(t, opts,
		laraveltest.Env(map[string]string{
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
		}),
		laraveltest.RefreshDatabase,
	)
}
