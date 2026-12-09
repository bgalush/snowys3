package feature_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/queuetest"
	"go.laravel.com/workflow"
	"go.laravel.com/workflowtest"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/bootstrap"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/workflows"
)

func buildScanTestOptions(dataDir string) laravel.Options {
	return bootstrap.OptionsForTesting(dataDir)
}

func newScanFeatureClient(t testing.TB, workflowStore, queueConn string) (*laraveltest.Client, layout.Dirs) {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	opts := buildScanTestOptions(dataDir)
	dbPath := filepath.ToSlash(dirs.DBPath())
	env := map[string]string{
		"APP_ENV":           "testing",
		"APP_DEBUG":         "true",
		"APP_KEY":           crypt.GenerateKey(crypt.AES256CBC),
		"BCRYPT_ROUNDS":     "4",
		"CACHE_STORE":       "memory",
		"DATABASE_URL":      "sqlite://" + dbPath,
		"MAIL_MAILER":       "log",
		"OTEL_SDK_DISABLED": "true",
		"QUEUE_CONNECTION":  queueConn,
		"SESSION_DRIVER":    "memory",
		"WORKFLOW_STORE":    workflowStore,
	}

	var testOpts []laraveltest.Option
	testOpts = append(testOpts, laraveltest.Env(env))
	if workflowStore == "memory" && queueConn == "sync" {
		testOpts = append(testOpts, laraveltest.RefreshDatabase)
	}

	client := laraveltest.New(t, opts, testOpts...)
	if workflowStore != "memory" || queueConn != "sync" {
		client.Command("migrate --force").AssertSuccessful()
	}
	return client, dirs
}

func writeScanDiskFile(t testing.TB, dirs layout.Dirs, bucket, relKey string, data []byte) string {
	t.Helper()
	full := filepath.Join(dirs.BucketsDir, bucket, filepath.FromSlash(relKey))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func TestBucketScanDryRunRealScanPruneAndSafety(t *testing.T) {
	t.Parallel()

	client, dirs := newScanFeatureClient(t, "memory", "sync")

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "scan-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "photos",
		"storage_type": "filetree",
	}).AssertCreated()

	svc := services.From(client.Context())

	// Seed 3 tracked S3 objects: one unchanged, one modified on disk, one deleted on disk.
	for _, item := range []struct {
		key  string
		body string
	}{
		{"keep.txt", "keep-body"},
		{"edit.txt", "before"},
		{"removed.txt", "will-vanish"},
	} {
		if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
			Bucket:        "photos",
			Key:           item.key,
			Body:          strings.NewReader(item.body),
			ContentLength: int64(len(item.body)),
		}); err != nil {
			t.Fatalf("PutObject %s: %v", item.key, err)
		}
	}

	// Modify edit.txt out of band with newer mtime, delete removed.txt out of band,
	// add 2 new regular files, plus symlinks and .snowy* files that must be skipped.
	editPath := writeScanDiskFile(t, dirs, "photos", "edit.txt", []byte("after-longer"))
	future := time.Now().UTC().Add(5 * time.Second)
	if err := os.Chtimes(editPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	if err := os.Remove(filepath.Join(dirs.BucketsDir, "photos", "removed.txt")); err != nil {
		t.Fatalf("remove removed.txt: %v", err)
	}

	writeScanDiskFile(t, dirs, "photos", "2026/trip.json", []byte(`{"trip":"alps"}`))
	writeScanDiskFile(t, dirs, "photos", "blob-no-ext", []byte("rawbytes"))
	writeScanDiskFile(t, dirs, "photos", ".snowy-staging/put-active.tmp", []byte("staging-data"))
	writeScanDiskFile(t, dirs, "photos", ".snowy-hidden/secret.txt", []byte("hidden"))

	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(dirs.BucketsDir, "photos", "link.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "nested.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write outside dir: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(dirs.BucketsDir, "photos", "link-dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	// Mark bucket dirty so we can confirm dry-run does NOT mutate SQLite while real scan clears it.
	bktBefore, err := svc.Store.GetBucket(client.Context(), "photos")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if err := filetreescan.MarkBucketDirty(client.Context(), svc.WriterGate, bktBefore.ID); err != nil {
		t.Fatalf("MarkBucketDirty: %v", err)
	}

	// 1. Dry-run returns 200 OK with stat-only preview and zero SQLite mutations.
	dryResp := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/photos/scan", map[string]any{
		"dry_run": true,
		"prune":   true,
	}).AssertOK().JSON[actions.ScanResponse]()

	wantDiskBytes := int64(len("keep-body") + len("after-longer") + len(`{"trip":"alps"}`) + len("rawbytes"))
	if !dryResp.DryRun || !dryResp.Prune || dryResp.Status != "completed" || dryResp.Bucket != "photos" {
		t.Fatalf("unexpected dry-run envelope: %+v", dryResp)
	}
	if dryResp.Result.Added != 2 || dryResp.Result.Modified != 1 || dryResp.Result.Missing != 1 {
		t.Fatalf("unexpected dry-run diff: %+v", dryResp.Result)
	}
	if dryResp.Result.TotalDiskFiles != 4 || dryResp.Result.TotalDiskBytes != wantDiskBytes {
		t.Fatalf("unexpected dry-run totals: %+v (want files=4 bytes=%d)", dryResp.Result, wantDiskBytes)
	}

	// Verify dry-run left SQLite untouched.
	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "photos", Key: "2026/trip.json"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("expected 2026/trip.json NOT indexed during dry-run, got err=%v", err)
	}
	afterDryBkt, err := svc.Store.GetBucket(client.Context(), "photos")
	if err != nil || !afterDryBkt.DirtyScan {
		t.Fatalf("expected dirty_scan still true after dry-run: %+v (err=%v)", afterDryBkt, err)
	}

	// 2. Real scan without prune: returns 202 Accepted -> GET .../scan/{run_id} returns completed summary.
	startResp := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/photos/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).
		JSON[actions.ScanRunResponse]()
	if startResp.RunID == "" || startResp.Bucket != "photos" || startResp.DryRun || startResp.Prune {
		t.Fatalf("unexpected start scan response: %+v", startResp)
	}

	getResp := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/photos/scan/" + startResp.RunID).
		AssertOK().
		JSON[actions.ScanRunResponse]()
	if getResp.Status != workflow.Completed || getResp.Result == nil {
		t.Fatalf("expected completed scan run with result, got %+v", getResp)
	}
	if getResp.Result.Added != 2 || getResp.Result.Modified != 1 || getResp.Result.Unchanged != 1 || getResp.Result.Pruned != 0 {
		t.Fatalf("unexpected non-prune scan counts: %+v", getResp.Result)
	}
	if getResp.CreatedAt.IsZero() || getResp.UpdatedAt.IsZero() || getResp.UpdatedAt.Before(getResp.CreatedAt) {
		t.Fatalf("unexpected timestamps: created=%v updated=%v", getResp.CreatedAt, getResp.UpdatedAt)
	}

	// Verify newly indexed objects are readable via S3 Store, while symlinks & .snowy* are absent.
	tripObj, err := svc.Store.GetObject(client.Context(), storage.GetObjectInput{Bucket: "photos", Key: "2026/trip.json"})
	if err != nil {
		t.Fatalf("GetObject 2026/trip.json: %v", err)
	}
	tripBody, _ := io.ReadAll(tripObj.Body)
	_ = tripObj.Body.Close()
	if string(tripBody) != `{"trip":"alps"}` || !strings.HasPrefix(tripObj.Object.ContentType, "application/json") {
		t.Fatalf("unexpected indexed object: body=%q ct=%q", string(tripBody), tripObj.Object.ContentType)
	}
	rawObj, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "photos", Key: "blob-no-ext"})
	if err != nil || rawObj.ContentType != storage.DefaultContentType {
		t.Fatalf("unexpected extensionless object: %+v (err=%v)", rawObj, err)
	}
	for _, skippedKey := range []string{"link.txt", "link-dir/nested.txt"} {
		if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "photos", Key: skippedKey}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("expected symlink key %q NOT indexed, got err=%v", skippedKey, err)
		}
	}

	// Without prune, removed.txt row still exists in SQLite.
	removedCount, err := db.SelectOne[int64](client.Context(), "SELECT COUNT(*) FROM objects WHERE bucket_id = ? AND key = ?", bktBefore.ID, "removed.txt")
	if err != nil || removedCount != 1 {
		t.Fatalf("expected removed.txt row kept when prune=false, got count=%d err=%v", removedCount, err)
	}

	// 3. Real scan WITH prune=true removes removed.txt and reconciles exact bucket counters.
	pruneStart := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/photos/scan", map[string]any{
		"prune": true,
	}).AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()

	pruneGet := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/photos/scan/" + pruneStart.RunID).
		AssertOK().
		JSON[actions.ScanRunResponse]()
	if pruneGet.Status != workflow.Completed || !pruneGet.Prune || pruneGet.Result == nil {
		t.Fatalf("unexpected prune scan status: %+v", pruneGet)
	}
	if pruneGet.Result.Pruned != 1 || pruneGet.Result.Unchanged != 4 || pruneGet.Result.BytesRead != 0 {
		t.Fatalf("unexpected prune scan counts: %+v", pruneGet.Result)
	}
	if pruneGet.Result.ObjectCount != 4 || pruneGet.Result.LogicalBytes != wantDiskBytes {
		t.Fatalf("unexpected reconciled counters: %+v (want count=4 bytes=%d)", pruneGet.Result, wantDiskBytes)
	}

	afterScanBkt, err := svc.Store.GetBucket(client.Context(), "photos")
	if err != nil {
		t.Fatalf("GetBucket after prune scan: %v", err)
	}
	if afterScanBkt.DirtyScan || afterScanBkt.ObjectCount != 4 || afterScanBkt.LogicalBytes != wantDiskBytes {
		t.Fatalf("unexpected bucket row after scan: %+v", afterScanBkt)
	}
}

func TestBucketScanConcurrent409AndDatabaseWorkflowStoreDurability(t *testing.T) {
	t.Parallel()

	t.Run("memory store with queued advance returns 409 carrying active run_id", func(t *testing.T) {
		client, dirs := newScanFeatureClient(t, "memory", "sync")
		queuetest.New(client) // Hold advanceJob in fake queue so scan run remains active (pending).

		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "mem-admin" })
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         "active-bkt",
			"storage_type": "filetree",
		}).AssertCreated()
		writeScanDiskFile(t, dirs, "active-bkt", "file.txt", []byte("hello"))

		first := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/active-bkt/scan", nil).
			AssertStatus(http.StatusAccepted).
			JSON[actions.ScanRunResponse]()
		if first.RunID == "" || first.Status != workflow.Pending {
			t.Fatalf("expected pending first scan run, got %+v", first)
		}

		// Second concurrent scan MUST return 409 Conflict with the active run_id.
		conflict := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/active-bkt/scan", map[string]any{
			"prune": true,
		}).AssertConflict().JSON[actions.ScanConflictResponse]()
		if conflict.RunID != first.RunID || conflict.Message == "" {
			t.Fatalf("expected 409 with active run_id=%q, got %+v", first.RunID, conflict)
		}

		// GET returns pending status while active.
		pending := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/active-bkt/scan/" + first.RunID).
			AssertOK().
			JSON[actions.ScanRunResponse]()
		if pending.Status != workflow.Pending || pending.Result != nil {
			t.Fatalf("expected pending status before advance, got %+v", pending)
		}

		// Advance manually and verify completion releases the StartOnce deduplication key.
		if err := workflow.From(client.Context()).Advance(client.Context(), workflow.RunID(first.RunID), nil); err != nil {
			t.Fatalf("Advance: %v", err)
		}
		done := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/active-bkt/scan/" + first.RunID).
			AssertOK().
			JSON[actions.ScanRunResponse]()
		if done.Status != workflow.Completed || done.Result == nil || done.Result.Added != 1 {
			t.Fatalf("expected completed run after Advance, got %+v", done)
		}

		// After completion, starting a new scan succeeds with a fresh run_id.
		second := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/active-bkt/scan", nil).
			AssertStatus(http.StatusAccepted).
			JSON[actions.ScanRunResponse]()
		if second.RunID == "" || second.RunID == first.RunID {
			t.Fatalf("expected new run_id after completion, got %q (first=%q)", second.RunID, first.RunID)
		}
	})

	t.Run("database workflow store and database queue end-to-end", func(t *testing.T) {
		client, dirs := newScanFeatureClient(t, "database", "database")

		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "db-admin" })
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         "durable-bkt",
			"storage_type": "filetree",
		}).AssertCreated()
		writeScanDiskFile(t, dirs, "durable-bkt", "a.txt", []byte("alpha"))
		writeScanDiskFile(t, dirs, "durable-bkt", "b.txt", []byte("beta"))

		first := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/durable-bkt/scan", map[string]any{
			"prune": true,
		}).AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
		if first.RunID == "" || first.Status != workflow.Pending {
			t.Fatalf("expected pending run in database workflow store, got %+v", first)
		}

		// Concurrent start returns 409 with active run_id persisted in workflow_runs.
		conflict := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/durable-bkt/scan", nil).
			AssertConflict().
			JSON[actions.ScanConflictResponse]()
		if conflict.RunID != first.RunID {
			t.Fatalf("database store 409 run_id = %q, want %q", conflict.RunID, first.RunID)
		}

		// Advance the persisted run via the real DatabaseStore.
		if err := workflow.From(client.Context()).Advance(client.Context(), workflow.RunID(first.RunID), nil); err != nil {
			t.Fatalf("database store Advance: %v", err)
		}

		done := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/durable-bkt/scan/" + first.RunID).
			AssertOK().
			JSON[actions.ScanRunResponse]()
		if done.Status != workflow.Completed || done.Result == nil {
			t.Fatalf("expected completed database workflow run, got %+v", done)
		}
		if done.Result.Added != 2 || done.Result.ObjectCount != 2 || done.Result.LogicalBytes != 9 {
			t.Fatalf("unexpected database workflow scan result: %+v", done.Result)
		}
		if done.Progress == nil || done.Progress.KeysTotal != 2 || done.Progress.BatchesTotal != 1 || done.Progress.BatchesCompleted != 1 {
			t.Fatalf("unexpected progress payload: %+v", done.Progress)
		}
	})
}

func TestBucketScanChunkedBatchesAndFailureVisibility(t *testing.T) {
	t.Parallel()

	client, dirs := newScanFeatureClient(t, "memory", "sync")

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "chunk-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "chunked-bkt",
		"storage_type": "filetree",
	}).AssertCreated()

	for i := range 5 {
		writeScanDiskFile(t, dirs, "chunked-bkt", fmt.Sprintf("item-%02d.txt", i), []byte("payload"))
	}

	bkt, err := services.From(client.Context()).Store.GetBucket(client.Context(), "chunked-bkt")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}

	run := workflowtest.Start(client, workflows.ScanBucketWorkflow{
		BucketID:   bkt.ID,
		BucketName: bkt.Name,
		Prune:      true,
		BatchSize:  2,
	})
	run.AssertCompleted().
		AssertStepRan("resolve-bucket").
		AssertStepRan("scan-page-0").
		AssertStepRan("scan-page-1").
		AssertStepRan("scan-page-2").
		AssertStepRan("prune-missing").
		AssertStepRan("reconcile-counters")

	// GET .../scan/{run_id} reflects completed chunked progress.
	resp := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/chunked-bkt/scan/" + string(run.ID())).
		AssertOK().
		JSON[actions.ScanRunResponse]()
	if resp.Progress == nil || resp.Progress.KeysTotal != 5 || resp.Progress.BatchesTotal != 3 || resp.Progress.BatchesCompleted != 3 {
		t.Fatalf("unexpected chunked progress: %+v", resp.Progress)
	}

	// Failed workflow run (with the real bucket_id) is visible via GET with status="failed" and non-empty error.
	bucketDir := filepath.Join(dirs.BucketsDir, bkt.Name)
	if err := os.RemoveAll(bucketDir); err != nil {
		t.Fatalf("remove bucket dir: %v", err)
	}
	if err := os.WriteFile(bucketDir, []byte("not-a-directory"), layout.FileMode); err != nil {
		t.Fatalf("replace bucket dir with file: %v", err)
	}
	failedRun := workflowtest.Start(client, workflows.ScanBucketWorkflow{
		BucketID:   bkt.ID,
		BucketName: bkt.Name,
	})
	failedRun.AssertFailed()

	failedResp := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/chunked-bkt/scan/" + string(failedRun.ID())).
		AssertOK().
		JSON[actions.ScanRunResponse]()
	if failedResp.Status != workflow.Failed || failedResp.Error == "" || failedResp.Result != nil {
		t.Fatalf("expected failed run payload with error, got %+v", failedResp)
	}
}

func TestBucketScanRunIsolatedAcrossBucketDeleteAndRecreate(t *testing.T) {
	t.Parallel()

	client, dirs := newScanFeatureClient(t, "memory", "sync")

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "recreate-admin" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "recreate-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "recreate-bob" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "reused-ft",
		"storage_type": "filetree",
	}).AssertCreated()

	writeScanDiskFile(t, dirs, "reused-ft", "alice-secret.txt", []byte("alice-data"))
	oldRun := client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets/reused-ft/scan", nil).
		AssertStatus(http.StatusAccepted).
		JSON[actions.ScanRunResponse]()

	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/reused-ft/scan/"+oldRun.RunID).
		AssertOK().
		AssertJSONPath("result.added", 1)

	// Delete object + bucket, then recreate the same bucket name for Bob (new bucket_id).
	svc := services.From(client.Context())
	if _, err := svc.Store.DeleteObject(client.Context(), storage.DeleteObjectInput{
		Bucket: "reused-ft",
		Key:    "alice-secret.txt",
	}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/reused-ft").AssertNoContent()

	client.ActingAs(&bob).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "reused-ft",
		"storage_type": "filetree",
	}).AssertCreated()

	// Neither Bob nor Admin may read Alice's historical scan run under the recreated bucket.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/reused-ft/scan/" + oldRun.RunID).AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/reused-ft/scan/" + oldRun.RunID).AssertNotFound()
}

func TestBucketScanStartOnceNotBlockedAfterDeleteAndRecreateWhilePending(t *testing.T) {
	t.Parallel()

	client, _ := newScanFeatureClient(t, "memory", "sync")
	queuetest.New(client) // Keep scan workflow runs pending.

	alice := client.Create(factories.User, func(u *models.User) { u.Username = "pending-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "pending-bob" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "recycled-ft",
		"storage_type": "filetree",
	}).AssertCreated()

	// Start a scan on Alice's empty bucket (stays pending while queue is held).
	aliceRun := client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets/recycled-ft/scan", nil).
		AssertStatus(http.StatusAccepted).
		JSON[actions.ScanRunResponse]()
	if aliceRun.RunID == "" || aliceRun.Status != workflow.Pending {
		t.Fatalf("expected pending scan run for Alice, got %+v", aliceRun)
	}

	// Delete Alice's empty bucket and recreate the same bucket name for Bob (new bucket_id).
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/recycled-ft").AssertNoContent()
	client.ActingAs(&bob).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "recycled-ft",
		"storage_type": "filetree",
	}).AssertCreated()

	// Bob MUST be able to start a fresh scan (202 Accepted, new run_id) rather than 409 on Alice's stale run.
	bobRun := client.ActingAs(&bob).PostJSON("/snowy/api/v1/buckets/recycled-ft/scan", nil).
		AssertStatus(http.StatusAccepted).
		JSON[actions.ScanRunResponse]()
	if bobRun.RunID == "" || bobRun.RunID == aliceRun.RunID {
		t.Fatalf("expected distinct scan run_id for recreated bucket, got %q (alice=%q)", bobRun.RunID, aliceRun.RunID)
	}
}

func TestBucketScanOverQuotaOutOfBandIndexedReadableAndDeletable(t *testing.T) {
	t.Parallel()

	client, dirs := newScanFeatureClient(t, "memory", "sync")

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "quota-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "tight-quota",
		"storage_type": "filetree",
		"max_bytes":    32,
		"max_objects":  2,
	}).AssertCreated()

	// Drop a 100-byte out-of-band file exceeding max_bytes=32.
	oversize := bytes.Repeat([]byte("Q"), 100)
	writeScanDiskFile(t, dirs, "tight-quota", "oversize.bin", oversize)

	start := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/tight-quota/scan", nil).
		AssertStatus(http.StatusAccepted).
		JSON[actions.ScanRunResponse]()

	done := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/tight-quota/scan/" + start.RunID).
		AssertOK().
		JSON[actions.ScanRunResponse]()
	if done.Status != workflow.Completed || done.Result == nil || done.Result.Added != 1 || done.Result.LogicalBytes != 100 {
		t.Fatalf("expected over-quota out-of-band file indexed cleanly, got %+v", done)
	}

	svc := services.From(client.Context())

	// Over-quota file MUST remain readable via S3 Store.
	got, err := svc.Store.GetObject(client.Context(), storage.GetObjectInput{
		Bucket: "tight-quota",
		Key:    "oversize.bin",
	})
	if err != nil {
		t.Fatalf("GetObject over-quota file: %v", err)
	}
	body, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if !bytes.Equal(body, oversize) {
		t.Fatalf("over-quota GetObject content mismatch")
	}

	// Next S3 PutObject MUST fail with ErrQuotaExceeded while over quota.
	if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "tight-quota",
		Key:           "new-write.txt",
		Body:          strings.NewReader("hi"),
		ContentLength: 2,
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded after over-quota scan, got %v", err)
	}

	// Deleting the over-quota file succeeds and unblocks subsequent S3 writes.
	if _, err := svc.Store.DeleteObject(client.Context(), storage.DeleteObjectInput{
		Bucket: "tight-quota",
		Key:    "oversize.bin",
	}); err != nil {
		t.Fatalf("DeleteObject over-quota file: %v", err)
	}

	if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "tight-quota",
		Key:           "new-write.txt",
		Body:          strings.NewReader("ok-now"),
		ContentLength: 6,
	}); err != nil {
		t.Fatalf("PutObject after deleting over-quota file: %v", err)
	}
}

func TestBucketScanRBACStorageTypesAndCrossBucketRunIsolation(t *testing.T) {
	t.Parallel()

	client, _ := newScanFeatureClient(t, "memory", "sync")

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rbac-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "rbac-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "bucket-owner" })
	nonOwner := client.Create(factories.User, func(u *models.User) { u.Username = "other-member" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "manage-collab" })

	// Create filetree buckets owned by owner, plus cas and memory buckets.
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "owner-ft",
		"storage_type": "filetree",
	}).AssertCreated()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "other-ft",
		"storage_type": "filetree",
	}).AssertCreated()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "owner-cas",
		"storage_type": "cas",
	}).AssertCreated()
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "owner-mem",
		"storage_type": "memory",
	}).AssertCreated()

	// Grant collaborator full permissions including manage on owner-ft.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-ft/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	// Mint real Bearer tokens for owner and collaborator.
	ownerTok := client.ActingAs(&owner).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "owner-tok",
	}).AssertCreated().JSON[actions.CreateTokenResult]()
	collabTok := client.ActingAs(&collab).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "collab-tok",
	}).AssertCreated().JSON[actions.CreateTokenResult]()

	// Owner runs a scan so we have a real run_id on owner-ft.
	ownerRun := client.WithToken(ownerTok.Token).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).
		AssertStatus(http.StatusAccepted).
		JSON[actions.ScanRunResponse]()
	client.WithToken(ownerTok.Token).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{
		"dry_run": true,
	}).AssertOK()
	client.WithToken(ownerTok.Token).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertOK()

	// Admin is allowed on owner-ft too.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{
		"dry_run": true,
	}).AssertOK()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertOK()

	// Unauthenticated receives 401.
	client.PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertUnauthorized()

	// Missing bucket receives 404.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/no-such-bucket/scan", nil).AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket/scan/" + ownerRun.RunID).AssertNotFound()

	// Auditor, non-owner member, and collaborator holding manage grant MUST receive 403 Forbidden.
	for _, actor := range []*models.User{&auditor, &nonOwner, &collab} {
		client.ActingAs(actor).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{
			"dry_run": true,
		}).AssertForbidden()
		client.ActingAs(actor).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertForbidden()
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertForbidden()
		// Unauthorized callers on non-filetree buckets must still receive 403 (not 422).
		client.ActingAs(actor).PostJSON("/snowy/api/v1/buckets/owner-cas/scan", nil).AssertForbidden()
	}
	client.WithToken(collabTok.Token).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertForbidden()
	client.WithToken(collabTok.Token).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertForbidden()

	// Non-filetree buckets (cas and memory) return 422 Unprocessable Entity for authorized callers.
	for _, bucket := range []string{"owner-cas", "owner-mem"} {
		client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/"+bucket+"/scan", map[string]any{
			"dry_run": true,
		}).AssertUnprocessable()
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/"+bucket+"/scan", nil).AssertUnprocessable()
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/" + bucket + "/scan/" + ownerRun.RunID).AssertUnprocessable()
	}

	// Cross-bucket run_id isolation and missing run_id return 404 Not Found.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/other-ft/scan/" + ownerRun.RunID).AssertNotFound()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/other-ft/scan/" + ownerRun.RunID).AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/does-not-exist").AssertNotFound()

	// Empty body (no JSON payload) defaults dry_run=false, prune=false; invalid types fail with 422.
	client.ActingAs(&owner).Post("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertStatus(http.StatusAccepted)
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{
		"dry_run": "not-a-bool",
	}).AssertUnprocessable()
}
