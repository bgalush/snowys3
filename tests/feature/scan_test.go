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

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/queuetest"
	"go.laravel.com/workflow"
	"go.laravel.com/workflowtest"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
	"github.com/bgalush/snowys3/workflows"
)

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

	client := tests.New(t)
	svc := services.From(client.Context())
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "scan-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "photos", "storage_type": "filetree",
	}).AssertCreated()

	bktBefore, wantDiskBytes := seedScanScenario(t, client, svc, "photos")

	// 1. Dry-run returns 200 OK with stat-only preview and zero SQLite mutations.
	dryResp := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/photos/scan", map[string]any{
		"dry_run": true, "prune": true,
	}).AssertOK().JSON[actions.ScanResponse]()
	if !dryResp.DryRun || !dryResp.Prune || dryResp.Status != "completed" || dryResp.Bucket != "photos" {
		t.Fatalf("unexpected dry-run envelope: %+v", dryResp)
	}
	if dryResp.Result.Added != 2 || dryResp.Result.Modified != 1 || dryResp.Result.Missing != 1 ||
		dryResp.Result.TotalDiskFiles != 4 || dryResp.Result.TotalDiskBytes != wantDiskBytes {
		t.Fatalf("unexpected dry-run result: %+v (want files=4 bytes=%d)", dryResp.Result, wantDiskBytes)
	}
	if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "photos", Key: "2026/trip.json"}); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("expected 2026/trip.json NOT indexed during dry-run, got err=%v", err)
	}
	if afterDryBkt, err := svc.Store.GetBucket(client.Context(), "photos"); err != nil || !afterDryBkt.DirtyScan {
		t.Fatalf("expected dirty_scan still true after dry-run: %+v (err=%v)", afterDryBkt, err)
	}

	// 2. Real scan without prune: 202 Accepted -> completed summary; symlinks/.snowy* skipped; removed.txt kept.
	startResp := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/photos/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	if startResp.RunID == "" || startResp.Bucket != "photos" || startResp.DryRun || startResp.Prune {
		t.Fatalf("unexpected start scan response: %+v", startResp)
	}
	getResp := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/photos/scan/" + startResp.RunID).
		AssertOK().JSON[actions.ScanRunResponse]()
	assertScanCounts(t, getResp, 2, 1, 1, 0)
	if getResp.CreatedAt.IsZero() || getResp.UpdatedAt.IsZero() || getResp.UpdatedAt.Before(getResp.CreatedAt) {
		t.Fatalf("unexpected timestamps: created=%v updated=%v", getResp.CreatedAt, getResp.UpdatedAt)
	}
	assertScannedObjectsAndSymlinksSkipped(t, client, svc, bktBefore.ID)

	// 3. Real scan WITH prune=true removes removed.txt and reconciles exact bucket counters.
	pruneStart := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/photos/scan", map[string]any{"prune": true}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	pruneGet := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/photos/scan/" + pruneStart.RunID).
		AssertOK().JSON[actions.ScanRunResponse]()
	assertScanCounts(t, pruneGet, 0, 0, 4, 1)
	if !pruneGet.Prune || pruneGet.Result.BytesRead != 0 || pruneGet.Result.ObjectCount != 4 || pruneGet.Result.LogicalBytes != wantDiskBytes {
		t.Fatalf("unexpected prune scan result: %+v (want count=4 bytes=%d)", pruneGet.Result, wantDiskBytes)
	}
	afterScanBkt, err := svc.Store.GetBucket(client.Context(), "photos")
	if err != nil || afterScanBkt.DirtyScan || afterScanBkt.ObjectCount != 4 || afterScanBkt.LogicalBytes != wantDiskBytes {
		t.Fatalf("unexpected bucket row after scan: %+v (err=%v)", afterScanBkt, err)
	}
}

func seedScanScenario(t *testing.T, client *laraveltest.Client, svc *services.Services, bucket string) (storage.Bucket, int64) {
	t.Helper()
	dirs := svc.Dirs
	for _, item := range []struct{ key, body string }{
		{"keep.txt", "keep-body"},
		{"edit.txt", "before"},
		{"removed.txt", "will-vanish"},
	} {
		if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
			Bucket: bucket, Key: item.key, Body: strings.NewReader(item.body), ContentLength: int64(len(item.body)),
		}); err != nil {
			t.Fatalf("PutObject %s: %v", item.key, err)
		}
	}

	editPath := writeScanDiskFile(t, dirs, bucket, "edit.txt", []byte("after-longer"))
	future := time.Now().UTC().Add(5 * time.Second)
	if err := os.Chtimes(editPath, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	if err := os.Remove(filepath.Join(dirs.BucketsDir, bucket, "removed.txt")); err != nil {
		t.Fatalf("remove removed.txt: %v", err)
	}

	writeScanDiskFile(t, dirs, bucket, "2026/trip.json", []byte(`{"trip":"alps"}`))
	writeScanDiskFile(t, dirs, bucket, "blob-no-ext", []byte("rawbytes"))
	writeScanDiskFile(t, dirs, bucket, ".snowy-staging/put-active.tmp", []byte("staging-data"))
	writeScanDiskFile(t, dirs, bucket, ".snowy-hidden/secret.txt", []byte("hidden"))

	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(dirs.BucketsDir, bucket, "link.txt")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	outsideDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideDir, "nested.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write outside dir: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(dirs.BucketsDir, bucket, "link-dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	bkt, err := svc.Store.GetBucket(client.Context(), bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if err := filetreescan.MarkBucketDirty(client.Context(), svc.WriterGate, bkt.ID); err != nil {
		t.Fatalf("MarkBucketDirty: %v", err)
	}
	wantDiskBytes := int64(len("keep-body") + len("after-longer") + len(`{"trip":"alps"}`) + len("rawbytes"))
	return bkt, wantDiskBytes
}

func assertScanCounts(t *testing.T, resp actions.ScanRunResponse, added, modified, unchanged, pruned int64) {
	t.Helper()
	if resp.Status != workflow.Completed || resp.Result == nil {
		t.Fatalf("expected completed scan run with result, got %+v", resp)
	}
	if resp.Result.Added != added || resp.Result.Modified != modified || resp.Result.Unchanged != unchanged || resp.Result.Pruned != pruned {
		t.Fatalf("scan counts = %+v, want added=%d modified=%d unchanged=%d pruned=%d", resp.Result, added, modified, unchanged, pruned)
	}
}

func assertScannedObjectsAndSymlinksSkipped(t *testing.T, client *laraveltest.Client, svc *services.Services, bucketID int64) {
	t.Helper()
	tripObj, err := svc.Store.GetObject(client.Context(), storage.GetObjectInput{Bucket: "photos", Key: "2026/trip.json"})
	if err != nil {
		t.Fatalf("GetObject 2026/trip.json: %v", err)
	}
	tripBody, _ := io.ReadAll(tripObj.Body)
	_ = tripObj.Body.Close()
	if string(tripBody) != `{"trip":"alps"}` || !strings.HasPrefix(tripObj.Object.ContentType, "application/json") {
		t.Fatalf("unexpected indexed object: body=%q ct=%q", string(tripBody), tripObj.Object.ContentType)
	}
	if rawObj, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "photos", Key: "blob-no-ext"}); err != nil || rawObj.ContentType != storage.DefaultContentType {
		t.Fatalf("unexpected extensionless object: %+v (err=%v)", rawObj, err)
	}
	for _, skippedKey := range []string{"link.txt", "link-dir/nested.txt"} {
		if _, err := svc.Store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "photos", Key: skippedKey}); !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("expected symlink key %q NOT indexed, got err=%v", skippedKey, err)
		}
	}
	removedCount, err := db.SelectOne[int64](client.Context(), "SELECT COUNT(*) FROM objects WHERE bucket_id = ? AND key = ?", bucketID, "removed.txt")
	if err != nil || removedCount != 1 {
		t.Fatalf("expected removed.txt row kept when prune=false, got count=%d err=%v", removedCount, err)
	}
}

type scanStoreCase struct {
	name          string
	workflowStore string
	queueConn     string
	fakeQueue     bool
	files         map[string]string
	wantBytes     int64
	checkRestart  bool
}

func TestBucketScanConcurrent409AndDatabaseWorkflowStoreDurability(t *testing.T) {
	t.Parallel()

	cases := []scanStoreCase{
		{
			name:          "memory store with queued advance returns 409 carrying active run_id",
			workflowStore: "memory",
			queueConn:     "sync",
			fakeQueue:     true,
			files:         map[string]string{"file.txt": "hello"},
			wantBytes:     5,
			checkRestart:  true,
		},
		{
			name:          "database workflow store and database queue end-to-end",
			workflowStore: "database",
			queueConn:     "database",
			files:         map[string]string{"a.txt": "alpha", "b.txt": "beta"},
			wantBytes:     9,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runScanStoreDurabilityCase(t, tc)
		})
	}
}

func runScanStoreDurabilityCase(t *testing.T, tc scanStoreCase) {
	t.Helper()
	client := tests.NewWithEnv(t, map[string]string{
		"WORKFLOW_STORE":   tc.workflowStore,
		"QUEUE_CONNECTION": tc.queueConn,
	})
	if tc.fakeQueue {
		queuetest.New(client)
	}
	dirs := services.From(client.Context()).Dirs

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "scan-store-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "active-bkt", "storage_type": "filetree",
	}).AssertCreated()
	for k, body := range tc.files {
		writeScanDiskFile(t, dirs, "active-bkt", k, []byte(body))
	}

	first := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/active-bkt/scan", map[string]any{"prune": true}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	if first.RunID == "" || first.Status != workflow.Pending {
		t.Fatalf("expected pending scan run, got %+v", first)
	}

	// Second concurrent scan MUST return 409 Conflict with the active run_id.
	conflict := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/active-bkt/scan", map[string]any{}).
		AssertConflict().JSON[actions.ScanConflictResponse]()
	if conflict.RunID != first.RunID || conflict.Message == "" {
		t.Fatalf("409 conflict = %+v, want run_id=%q", conflict, first.RunID)
	}

	pending := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/active-bkt/scan/" + first.RunID).
		AssertOK().JSON[actions.ScanRunResponse]()
	if pending.Status != workflow.Pending || pending.Result != nil {
		t.Fatalf("expected pending status before advance, got %+v", pending)
	}

	if err := workflow.From(client.Context()).Advance(client.Context(), workflow.RunID(first.RunID), nil); err != nil {
		t.Fatalf("Advance: %v", err)
	}

	done := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/active-bkt/scan/" + first.RunID).
		AssertOK().JSON[actions.ScanRunResponse]()
	assertScanCounts(t, done, int64(len(tc.files)), 0, 0, 0)
	if done.Result.ObjectCount != int64(len(tc.files)) || done.Result.LogicalBytes != tc.wantBytes {
		t.Fatalf("unexpected scan result: %+v", done.Result)
	}
	if done.Progress == nil || done.Progress.KeysTotal != len(tc.files) || done.Progress.BatchesTotal != 1 || done.Progress.BatchesCompleted != 1 {
		t.Fatalf("unexpected progress payload: %+v", done.Progress)
	}

	if tc.checkRestart {
		second := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/active-bkt/scan", map[string]any{}).
			AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
		if second.RunID == "" || second.RunID == first.RunID {
			t.Fatalf("expected new run_id after completion, got %q (first=%q)", second.RunID, first.RunID)
		}
	}
}

func TestBucketScanChunkedBatchesAndFailureVisibility(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	dirs := services.From(client.Context()).Dirs

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "chunk-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "chunked-bkt", "storage_type": "filetree",
	}).AssertCreated()

	for i := range 5 {
		writeScanDiskFile(t, dirs, "chunked-bkt", fmt.Sprintf("item-%02d.txt", i), []byte("payload"))
	}

	bkt, err := services.From(client.Context()).Store.GetBucket(client.Context(), "chunked-bkt")
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}

	run := workflowtest.Start(client, workflows.ScanBucketWorkflow{
		BucketID: bkt.ID, BucketName: bkt.Name, Prune: true, BatchSize: 2,
	})
	run.AssertCompleted().
		AssertStepRan("resolve-bucket").
		AssertStepRan("scan-page-0").
		AssertStepRan("scan-page-1").
		AssertStepRan("scan-page-2").
		AssertStepRan("prune-missing").
		AssertStepRan("reconcile-counters")

	resp := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/chunked-bkt/scan/" + string(run.ID())).
		AssertOK().JSON[actions.ScanRunResponse]()
	if resp.Progress == nil || resp.Progress.KeysTotal != 5 || resp.Progress.BatchesTotal != 3 || resp.Progress.BatchesCompleted != 3 {
		t.Fatalf("unexpected chunked progress: %+v", resp.Progress)
	}

	// Failed workflow run is visible via GET with status="failed" and non-empty error.
	bucketDir := filepath.Join(dirs.BucketsDir, bkt.Name)
	if err := os.RemoveAll(bucketDir); err != nil {
		t.Fatalf("remove bucket dir: %v", err)
	}
	if err := os.WriteFile(bucketDir, []byte("not-a-directory"), layout.FileMode); err != nil {
		t.Fatalf("replace bucket dir with file: %v", err)
	}
	failedRun := workflowtest.Start(client, workflows.ScanBucketWorkflow{BucketID: bkt.ID, BucketName: bkt.Name})
	failedRun.AssertFailed()

	failedResp := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/chunked-bkt/scan/" + string(failedRun.ID())).
		AssertOK().JSON[actions.ScanRunResponse]()
	if failedResp.Status != workflow.Failed || failedResp.Error == "" || failedResp.Result != nil {
		t.Fatalf("expected failed run payload with error, got %+v", failedResp)
	}
}

func TestBucketScanRunIsolatedAcrossBucketDeleteAndRecreate(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	dirs := services.From(client.Context()).Dirs

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "recreate-admin" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "recreate-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "recreate-bob" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "reused-ft", "storage_type": "filetree"}).AssertCreated()
	writeScanDiskFile(t, dirs, "reused-ft", "alice-secret.txt", []byte("alice-data"))
	oldRun := client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets/reused-ft/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/reused-ft/scan/"+oldRun.RunID).AssertOK().AssertJSONPath("result.added", 1)

	if _, err := services.From(client.Context()).Store.DeleteObject(client.Context(), storage.DeleteObjectInput{
		Bucket: "reused-ft", Key: "alice-secret.txt",
	}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/reused-ft").AssertNoContent()
	client.ActingAs(&bob).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "reused-ft", "storage_type": "filetree"}).AssertCreated()

	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/reused-ft/scan/" + oldRun.RunID).AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/reused-ft/scan/" + oldRun.RunID).AssertNotFound()
}

func TestBucketScanStartOnceNotBlockedAfterDeleteAndRecreateWhilePending(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	queuetest.New(client)

	alice := client.Create(factories.User, func(u *models.User) { u.Username = "pending-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "pending-bob" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "recycled-ft", "storage_type": "filetree"}).AssertCreated()
	aliceRun := client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets/recycled-ft/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	if aliceRun.RunID == "" || aliceRun.Status != workflow.Pending {
		t.Fatalf("expected pending scan run for Alice, got %+v", aliceRun)
	}

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/recycled-ft").AssertNoContent()
	client.ActingAs(&bob).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "recycled-ft", "storage_type": "filetree"}).AssertCreated()

	bobRun := client.ActingAs(&bob).PostJSON("/snowy/api/v1/buckets/recycled-ft/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	if bobRun.RunID == "" || bobRun.RunID == aliceRun.RunID {
		t.Fatalf("expected distinct scan run_id for recreated bucket, got %q (alice=%q)", bobRun.RunID, aliceRun.RunID)
	}
}

func TestBucketScanOverQuotaOutOfBandIndexedReadableAndDeletable(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	svc := services.From(client.Context())

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "quota-admin" })
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "tight-quota", "storage_type": "filetree", "max_bytes": 32, "max_objects": 2,
	}).AssertCreated()

	oversize := bytes.Repeat([]byte("Q"), 100)
	writeScanDiskFile(t, svc.Dirs, "tight-quota", "oversize.bin", oversize)

	start := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/tight-quota/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	done := client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/tight-quota/scan/" + start.RunID).
		AssertOK().JSON[actions.ScanRunResponse]()
	if done.Status != workflow.Completed || done.Result == nil || done.Result.Added != 1 || done.Result.LogicalBytes != 100 {
		t.Fatalf("expected over-quota out-of-band file indexed cleanly, got %+v", done)
	}

	got, err := svc.Store.GetObject(client.Context(), storage.GetObjectInput{Bucket: "tight-quota", Key: "oversize.bin"})
	if err != nil {
		t.Fatalf("GetObject over-quota file: %v", err)
	}
	body, _ := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if !bytes.Equal(body, oversize) {
		t.Fatalf("over-quota GetObject content mismatch")
	}

	if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "tight-quota", Key: "new-write.txt", Body: strings.NewReader("hi"), ContentLength: 2,
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded after over-quota scan, got %v", err)
	}

	if _, err := svc.Store.DeleteObject(client.Context(), storage.DeleteObjectInput{Bucket: "tight-quota", Key: "oversize.bin"}); err != nil {
		t.Fatalf("DeleteObject over-quota file: %v", err)
	}
	if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "tight-quota", Key: "new-write.txt", Body: strings.NewReader("ok-now"), ContentLength: 6,
	}); err != nil {
		t.Fatalf("PutObject after deleting over-quota file: %v", err)
	}
}

func TestBucketScanRBACStorageTypesAndCrossBucketRunIsolation(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rbac-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "rbac-auditor" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "bucket-owner" })
	nonOwner := client.Create(factories.User, func(u *models.User) { u.Username = "other-member" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "manage-collab" })

	for _, b := range []struct{ name, kind string }{
		{"owner-ft", "filetree"},
		{"other-ft", "filetree"},
		{"owner-cas", "cas"},
		{"owner-mem", "memory"},
	} {
		client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": b.name, "storage_type": b.kind}).AssertCreated()
	}
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/owner-ft/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	ownerTok := client.ActingAs(&owner).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "owner-tok"}).AssertCreated().JSON[actions.CreateTokenResult]()
	collabTok := client.ActingAs(&collab).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "collab-tok"}).AssertCreated().JSON[actions.CreateTokenResult]()

	ownerRun := client.WithToken(ownerTok.Token).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{}).
		AssertStatus(http.StatusAccepted).JSON[actions.ScanRunResponse]()
	client.WithToken(ownerTok.Token).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{"dry_run": true}).AssertOK()
	client.WithToken(ownerTok.Token).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertOK()

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{"dry_run": true}).AssertOK()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertOK()

	client.PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertUnauthorized()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/no-such-bucket/scan", nil).AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket/scan/" + ownerRun.RunID).AssertNotFound()

	for _, actor := range []*models.User{&auditor, &nonOwner, &collab} {
		client.ActingAs(actor).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{"dry_run": true}).AssertForbidden()
		client.ActingAs(actor).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertForbidden()
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertForbidden()
		client.ActingAs(actor).PostJSON("/snowy/api/v1/buckets/owner-cas/scan", nil).AssertForbidden()
	}
	client.WithToken(collabTok.Token).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertForbidden()
	client.WithToken(collabTok.Token).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/" + ownerRun.RunID).AssertForbidden()

	for _, bucket := range []string{"owner-cas", "owner-mem"} {
		client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/"+bucket+"/scan", map[string]any{"dry_run": true}).AssertUnprocessable()
		client.ActingAs(&admin).Post("/snowy/api/v1/buckets/"+bucket+"/scan", nil).AssertUnprocessable()
		client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/" + bucket + "/scan/" + ownerRun.RunID).AssertUnprocessable()
	}

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/other-ft/scan/" + ownerRun.RunID).AssertNotFound()
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/other-ft/scan/" + ownerRun.RunID).AssertNotFound()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/owner-ft/scan/does-not-exist").AssertNotFound()

	client.ActingAs(&owner).Post("/snowy/api/v1/buckets/owner-ft/scan", nil).AssertStatus(http.StatusAccepted)
	client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets/owner-ft/scan", map[string]any{"dry_run": "not-a-bool"}).AssertStatus(http.StatusBadRequest)
}
