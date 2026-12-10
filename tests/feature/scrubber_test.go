package feature_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/database/factories"
	metricshandler "github.com/bgalush/snowys3/handlers/metrics"
	statushandler "github.com/bgalush/snowys3/handlers/status"
	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/jobs"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestScrubberJobCASBitRotDegradesStatusMetricsLandingAndS3Get(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "scrub-admin"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "scrub-auditor"
	})
	auditorToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "scrub-scrape", nil)

	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:            "scrub-cas",
		StorageType:     storage.StorageCAS,
		OwnerID:         &admin.ID,
		AnonymousAccess: storage.AccessDownload,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	payload := []byte("important-cas-document-payload")
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "scrub-cas",
		Key:           "docs/report.txt",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "text/plain",
	}); err != nil {
		t.Fatalf("PutObject: %v", err)
	}

	// Healthy state: /snowy has no degraded banner and /snowy/api/v1/status is ok.
	client.Get("/snowy").
		AssertOK().
		AssertSee("SnowyS3").
		AssertSee("/snowy/api/v1/openapi.json").
		AssertDontSee("Degraded")

	if err := (jobs.ScrubStorageIntegrity{}).Handle(client.Context()); err != nil {
		t.Fatalf("initial ScrubStorageIntegrity.Handle: %v", err)
	}
	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":            statushandler.StatusOK,
			"corrupted_objects": 0,
			"corrupted_blobs":   0,
			"scrubber": map[string]any{
				"state": statushandler.ScrubberStateHealthy,
			},
		})

	// Advance time and introduce silent bit-rot in the CAS blob file on disk.
	client.Travel(2 * time.Hour)
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])
	blobPath := filepath.Join(svc.Dirs.CASBlobsDir(), shaHex[:2], shaHex)
	if err := os.Chmod(blobPath, layout.FileMode); err != nil {
		t.Fatalf("Chmod blob writable: %v", err)
	}
	corrupted := bytes.Clone(payload)
	corrupted[0] ^= 0xff
	if err := os.WriteFile(blobPath, corrupted, layout.FileMode); err != nil {
		t.Fatalf("corrupt CAS blob: %v", err)
	}
	if err := os.Chmod(blobPath, 0o444); err != nil {
		t.Fatalf("Chmod blob readonly: %v", err)
	}

	// Run scheduled bit-rot scrubber job.
	if err := (jobs.ScrubStorageIntegrity{}).Handle(client.Context()); err != nil {
		t.Fatalf("ScrubStorageIntegrity.Handle after bit-rot: %v", err)
	}

	// Verify SQLite blobs.corrupted_at is set.
	corruptedAt, err := db.SelectOne[*time.Time](client.Context(), "SELECT corrupted_at FROM blobs WHERE sha256 = ?", shaHex)
	if err != nil || corruptedAt == nil {
		t.Fatalf("expected blobs.corrupted_at to be set, got %v (err=%v)", corruptedAt, err)
	}

	// Storage GetObject returns ErrCorruptedObject, and S3 HTTP GetObject returns 500 InternalError (never 200 OK).
	if _, err := svc.Store.GetObject(client.Context(), storage.GetObjectInput{
		Bucket: "scrub-cas",
		Key:    "docs/report.txt",
	}); !errors.Is(err, storage.ErrCorruptedObject) {
		t.Fatalf("Store.GetObject err = %v, want ErrCorruptedObject", err)
	}

	s3Handler := s3.NewHandler(s3.Config{})
	s3Req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/scrub-cas/docs/report.txt", nil)
	s3Rec := httptest.NewRecorder()
	s3Handler.ServeHTTP(s3Rec, s3Req.WithContext(client.Context()))
	if s3Rec.Code != http.StatusInternalServerError || !strings.Contains(s3Rec.Body.String(), "<Code>InternalError</Code>") {
		t.Fatalf("S3 GetObject corrupted = %d (%s), want 500 InternalError", s3Rec.Code, s3Rec.Body.String())
	}

	// /snowy/api/v1/status reports degraded integrity.
	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":            statushandler.StatusDegraded,
			"corrupted_objects": 1,
			"corrupted_blobs":   1,
			"scrubber": map[string]any{
				"state": statushandler.ScrubberStateDegraded,
			},
		})

	// /snowy HTML landing page stays minimal and MUST NOT disclose corruption counts or version.
	client.Get("/snowy").
		AssertOK().
		AssertSee("SnowyS3").
		AssertSee("/snowy/api/v1/openapi.json").
		AssertDontSee("Status: Degraded").
		AssertDontSee("corrupted object(s)").
		AssertDontSee("corrupted blob(s)").
		AssertDontSee("Version:")

	// /snowy/metrics exports corrupted blob/object gauges and scrubber last run timestamp.
	metricsRec := doMetricsRequest(client, metricshandler.Handler(false, svc.Metrics), http.MethodGet, "127.0.0.1:9000", "Bearer "+auditorToken)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("GET /snowy/metrics = %d, want 200 (body=%s)", metricsRec.Code, metricsRec.Body.String())
	}
	metricsBody := metricsRec.Body.String()
	for _, want := range []string{
		"snowy_integrity_corrupted_blobs 1",
		"snowy_integrity_corrupted_objects 1",
		"snowy_scrubber_last_run_timestamp_seconds " + strconv.FormatFloat(float64(client.Now().UTC().Unix()), 'g', -1, 64),
	} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("/snowy/metrics missing %q:\n%s", want, metricsBody)
		}
	}

	// Healing via valid re-upload clears corruption across S3, status, and /snowy landing page.
	if _, err := svc.Store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "scrub-cas",
		Key:           "docs/report.txt",
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		ContentType:   "text/plain",
	}); err != nil {
		t.Fatalf("healing PutObject: %v", err)
	}

	healedRec := httptest.NewRecorder()
	s3Handler.ServeHTTP(healedRec, s3Req.WithContext(client.Context()))
	if healedRec.Code != http.StatusOK || !bytes.Equal(healedRec.Body.Bytes(), payload) {
		t.Fatalf("healed S3 GetObject = %d (%q), want 200 %q", healedRec.Code, healedRec.Body.String(), payload)
	}
	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSONPath("status", statushandler.StatusOK)
	client.Get("/snowy").
		AssertOK().
		AssertDontSee("Degraded")
}

func TestScrubberJobFiletreeBitRotAndOutOfBandEditSkip(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) {
		u.Username = "ft-scrub-admin"
	})
	auditor := client.Create(factories.Auditor, func(u *models.User) {
		u.Username = "ft-scrub-auditor"
	})
	auditorToken := mintAPITokenForTest(t, client, &admin, auditor.Username, "ft-scrub-scrape", nil)

	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:            "scrub-ft",
		StorageType:     storage.StorageFiletree,
		OwnerID:         &admin.ID,
		AnonymousAccess: storage.AccessDownload,
	}); err != nil {
		t.Fatalf("CreateBucket filetree: %v", err)
	}

	rotPayload := []byte("filetree-silent-bitrot")
	editPayload := []byte("filetree-oob-modified!")
	for _, item := range []struct {
		key  string
		body []byte
	}{
		{"rot.txt", rotPayload},
		{"edited.txt", editPayload},
	} {
		if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
			Bucket:        "scrub-ft",
			Key:           item.key,
			ContentLength: int64(len(item.body)),
			Body:          bytes.NewReader(item.body),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", item.key, err)
		}
	}

	client.Travel(time.Hour)
	bucketDir := filepath.Join(svc.Dirs.BucketsDir, "scrub-ft")

	// Corrupt rot.txt bytes while keeping identical size and mtime.
	rotPath := filepath.Join(bucketDir, "rot.txt")
	rotInfo, err := os.Stat(rotPath)
	if err != nil {
		t.Fatalf("Stat rot.txt: %v", err)
	}
	rotBad := bytes.Clone(rotPayload)
	rotBad[0] ^= 0xff
	if err := os.WriteFile(rotPath, rotBad, layout.FileMode); err != nil {
		t.Fatalf("WriteFile rot.txt: %v", err)
	}
	if err := os.Chtimes(rotPath, rotInfo.ModTime(), rotInfo.ModTime()); err != nil {
		t.Fatalf("Chtimes rot.txt: %v", err)
	}

	// Modify edited.txt out-of-band with a newer mtime -> must NOT be falsely flagged.
	editPath := filepath.Join(bucketDir, "edited.txt")
	editInfo, err := os.Stat(editPath)
	if err != nil {
		t.Fatalf("Stat edited.txt: %v", err)
	}
	if err := os.WriteFile(editPath, []byte("filetree-oob-updated!!"), layout.FileMode); err != nil {
		t.Fatalf("WriteFile edited.txt: %v", err)
	}
	newMtime := editInfo.ModTime().Add(30 * time.Second)
	if err := os.Chtimes(editPath, newMtime, newMtime); err != nil {
		t.Fatalf("Chtimes edited.txt: %v", err)
	}

	if err := (jobs.ScrubStorageIntegrity{}).Handle(client.Context()); err != nil {
		t.Fatalf("ScrubStorageIntegrity.Handle: %v", err)
	}

	// rot.txt returns 500 InternalError via S3 handler; edited.txt is not marked corrupted.
	s3Handler := s3.NewHandler(s3.Config{})
	rotReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/scrub-ft/rot.txt", nil)
	rotRec := httptest.NewRecorder()
	s3Handler.ServeHTTP(rotRec, rotReq.WithContext(client.Context()))
	if rotRec.Code != http.StatusInternalServerError || !strings.Contains(rotRec.Body.String(), "<Code>InternalError</Code>") {
		t.Fatalf("S3 GetObject(rot.txt) = %d (%s), want 500 InternalError", rotRec.Code, rotRec.Body.String())
	}

	editedCorrupted, err := db.SelectOne[*time.Time](client.Context(), "SELECT corrupted_at FROM objects WHERE key = 'edited.txt'")
	if err != nil || editedCorrupted != nil {
		t.Fatalf("expected out-of-band edited.txt corrupted_at=nil, got %v (err=%v)", editedCorrupted, err)
	}

	client.GetJSON("/snowy/api/v1/status").
		AssertOK().
		AssertJSON(map[string]any{
			"status":            statushandler.StatusDegraded,
			"corrupted_objects": 1,
			"corrupted_blobs":   0,
			"scrubber": map[string]any{
				"state": statushandler.ScrubberStateDegraded,
			},
		})

	client.Get("/snowy").
		AssertOK().
		AssertSee("SnowyS3").
		AssertSee("/snowy/api/v1/openapi.json").
		AssertDontSee("Status: Degraded").
		AssertDontSee("corrupted object(s)").
		AssertDontSee("corrupted blob(s)").
		AssertDontSee("Version:")

	metricsRec := doMetricsRequest(client, metricshandler.Handler(false, svc.Metrics), http.MethodGet, "127.0.0.1:9000", "Bearer "+auditorToken)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("GET /snowy/metrics = %d, want 200", metricsRec.Code)
	}
	out := metricsRec.Body.String()
	if !strings.Contains(out, "snowy_integrity_corrupted_objects 1") || !strings.Contains(out, "snowy_integrity_corrupted_blobs 0") {
		t.Fatalf("unexpected integrity gauges:\n%s", out)
	}
}

func TestSweepStorageOrphansJobEndToEnd(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "orphan-cas",
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket cas: %v", err)
	}
	if _, err := svc.Store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "orphan-ft",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket filetree: %v", err)
	}

	liveCAS := []byte("live-cas-object")
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "orphan-cas",
		Key:           "keep.bin",
		ContentLength: int64(len(liveCAS)),
		Body:          bytes.NewReader(liveCAS),
	}); err != nil {
		t.Fatalf("PutObject cas: %v", err)
	}

	ftUp, err := svc.Store.CreateMultipartUpload(ctx, storage.CreateMultipartUploadInput{
		Bucket: "orphan-ft",
		Key:    "active-mp.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload ft: %v", err)
	}
	partBytes := []byte("active-part")
	if _, err := svc.Store.UploadPart(ctx, storage.UploadPartInput{
		Bucket:        "orphan-ft",
		Key:           "active-mp.bin",
		UploadID:      ftUp.UploadID,
		PartNumber:    1,
		ContentLength: int64(len(partBytes)),
		Body:          bytes.NewReader(partBytes),
	}); err != nil {
		t.Fatalf("UploadPart ft: %v", err)
	}

	preBoot := svc.CAS.BootWatermark().Add(-time.Hour)
	postBoot := svc.CAS.BootWatermark().Add(time.Minute)

	// Seed pre-boot CAS staging, active tracked CAS staging, and unreferenced pre-boot CAS blob.
	casStaleTmp := filepath.Join(svc.Dirs.CASStagingDir(), "put-stale.tmp")
	casActiveTmp := filepath.Join(svc.Dirs.CASStagingDir(), "put-tracked.tmp")
	orphanSum := sha256.Sum256([]byte("orphan-cas-blob"))
	orphanSHA := hex.EncodeToString(orphanSum[:])
	casOrphanBlob := filepath.Join(svc.Dirs.CASBlobsDir(), orphanSHA[:2], orphanSHA)

	for _, f := range []struct {
		path string
		mode os.FileMode
		ts   time.Time
	}{
		{casStaleTmp, layout.FileMode, preBoot},
		{casActiveTmp, layout.FileMode, preBoot},
		{casOrphanBlob, 0o444, preBoot},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), layout.DirMode); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(f.path, []byte("data"), layout.FileMode); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.Chtimes(f.path, f.ts, f.ts); err != nil {
			t.Fatalf("Chtimes: %v", err)
		}
		if err := os.Chmod(f.path, f.mode); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}
	untrack := svc.CAS.TrackStaging(casActiveTmp)
	defer untrack()

	// Seed filetree pre-boot staging temp, pre-boot orphan mp dir, and post-boot temp.
	ftStaging := filepath.Join(svc.Dirs.BucketsDir, "orphan-ft", ".snowy-staging")
	ftStaleTmp := filepath.Join(ftStaging, "put-stale.tmp")
	ftPostBootTmp := filepath.Join(ftStaging, "put-new.tmp")
	ftOrphanMPDir := filepath.Join(ftStaging, "mp-abandoned-crash")
	ftOrphanMPPart := filepath.Join(ftOrphanMPDir, "1.part")
	ftActiveMPPart := filepath.Join(ftStaging, "mp-"+ftUp.UploadID, "1.part")

	for _, f := range []struct {
		path string
		ts   time.Time
	}{
		{ftStaleTmp, preBoot},
		{ftPostBootTmp, postBoot},
		{ftOrphanMPPart, preBoot},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), layout.DirMode); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(f.path, []byte("tmp"), layout.FileMode); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.Chtimes(f.path, f.ts, f.ts); err != nil {
			t.Fatalf("Chtimes: %v", err)
		}
	}
	if err := os.Chtimes(ftOrphanMPDir, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes ftOrphanMPDir: %v", err)
	}
	if err := os.Chtimes(ftActiveMPPart, preBoot, preBoot); err != nil {
		t.Fatalf("Chtimes ftActiveMPPart: %v", err)
	}

	if err := (jobs.SweepStorageOrphans{}).Handle(ctx); err != nil {
		t.Fatalf("SweepStorageOrphans.Handle: %v", err)
	}

	for _, gone := range []string{casStaleTmp, casOrphanBlob, ftStaleTmp, ftOrphanMPDir} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected orphan %s to be removed, stat err = %v", gone, err)
		}
	}
	for _, kept := range []string{casActiveTmp, ftPostBootTmp, ftActiveMPPart} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected active/post-boot path %s to remain: %v", kept, err)
		}
	}

	// Verify live CAS blob still intact and readable.
	liveOut, err := svc.Store.GetObject(ctx, storage.GetObjectInput{Bucket: "orphan-cas", Key: "keep.bin"})
	if err != nil {
		t.Fatalf("GetObject keep.bin after sweep: %v", err)
	}
	_ = liveOut.Body.Close()
}
