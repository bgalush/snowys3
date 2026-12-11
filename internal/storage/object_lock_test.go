package storage_test

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestObjectLockErrorMappingsAndValidation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err        error
		wantStatus int
		wantCode   string
	}{
		{storage.ErrObjectLockConfigurationNotFound, http.StatusNotFound, "ObjectLockConfigurationNotFoundError"},
		{storage.ErrNoSuchObjectLockConfiguration, http.StatusNotFound, "NoSuchObjectLockConfiguration"},
		{storage.ErrObjectLocked, http.StatusForbidden, "AccessDenied"},
		{storage.ErrInvalidRetentionDate, http.StatusBadRequest, "InvalidArgument"},
	} {
		if storage.StatusCode(tc.err) != tc.wantStatus || storage.ErrorCode(tc.err) != tc.wantCode {
			t.Fatalf("%v mapping = (%d, %q), want (%d, %q)", tc.err, storage.StatusCode(tc.err), storage.ErrorCode(tc.err), tc.wantStatus, tc.wantCode)
		}
	}
	storagetest.AssertErrIs(t, storage.ErrInvalidRetentionDate, storage.ErrInvalidArgument, "ErrInvalidRetentionDate wraps ErrInvalidArgument")

	for i, cfg := range []storage.ObjectLockConfig{
		{Enabled: false},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: "INVALID", Days: 1}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 0, Years: 0}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: -1}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeCompliance, Years: -2}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeCompliance, Days: 5, Years: 1}},
	} {
		err := storage.ValidateObjectLockConfig(cfg)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidArgument, "invalid ObjectLockConfig")
		_ = i
	}
	for _, cfg := range []storage.ObjectLockConfig{
		{Enabled: true},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 7}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeCompliance, Years: 2}},
	} {
		if err := storage.ValidateObjectLockConfig(cfg); err != nil {
			t.Fatalf("valid ObjectLockConfig(%+v): %v", cfg, err)
		}
	}
}

func TestStoreObjectLockCrossBackendCopyForwardsHeadersAndDoesNotInherit(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	h := newStoreHarness(t, storagetest.WithVirtualClock(t0))

	h.actions().MustCreateBucket("src-cas", storage.StorageCAS, func(in *storage.CreateBucketInput) { in.ObjectLockEnabled = true })
	h.actions().MustCreateBucket("dst-mem", storage.StorageMemory, func(in *storage.CreateBucketInput) { in.ObjectLockEnabled = true })
	h.actions().MustCreateBucket("dst-ft", storage.StorageFiletree)

	h.actions().MustPut("src-cas", "k.txt", []byte("hello"), func(in *storage.PutObjectInput) {
		in.Retention = &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: t0.Add(48 * time.Hour)}
		in.LegalHold = storage.LegalHoldOn
	})

	// cas -> memory with explicit GOVERNANCE header applies explicit header (never inherits source COMPLIANCE/LegalHold).
	wantUntil := t0.Add(24 * time.Hour)
	outMem := h.actions().MustCopy("src-cas", "k.txt", "dst-mem", "k2.txt", func(in *storage.CopyObjectInput) {
		in.Retention = &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: wantUntil}
		in.LegalHold = storage.LegalHoldOff
	})
	if outMem.Retention == nil || outMem.Retention.Mode != storage.RetentionModeGovernance || !outMem.Retention.RetainUntilDate.Equal(wantUntil) || outMem.LegalHold != storage.LegalHoldOff {
		t.Fatalf("outMem lock = (%+v, %q), want GOVERNANCE %v + OFF", outMem.Retention, outMem.LegalHold, wantUntil)
	}

	// cas -> filetree WITHOUT explicit headers succeeds (no lock inherited).
	outFT := h.actions().MustCopy("src-cas", "k.txt", "dst-ft", "k3.txt")
	if outFT.Retention != nil || outFT.LegalHold != "" {
		t.Fatalf("outFT lock = (%+v, %q), want nil/empty", outFT.Retention, outFT.LegalHold)
	}

	// cas -> filetree WITH explicit lock header fails with ErrInvalidRequest.
	_, err := h.store.CopyObject(h.env.Context(), storage.CopyObjectInput{
		SourceBucket: "src-cas", SourceKey: "k.txt", DestBucket: "dst-ft", DestKey: "k4.txt",
		LegalHold: storage.LegalHoldOn,
	})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidRequest, "cas->filetree with LegalHold")
}

func TestStoreObjectLockVirtualClockExpiryAndCommitIntegrityGuard(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			verifyObjectLockExpiryAndCommitGuard(t, kind, t0)
		})
	}
}

func verifyObjectLockExpiryAndCommitGuard(t *testing.T, kind storage.StorageType, t0 time.Time) {
	t.Helper()
	h := newStoreHarness(t, storagetest.WithVirtualClock(t0))
	bucket := "lock-exp-" + string(kind)
	h.actions().MustCreateBucket(bucket, kind, func(in *storage.CreateBucketInput) { in.ObjectLockEnabled = true })
	if err := h.store.PutObjectLockConfiguration(h.env.Context(), bucket, storage.ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 10},
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration: %v", err)
	}

	// Commit-time integrity check rejects unchecksummed PutObject when DefaultRetention is enabled.
	_, err := h.store.PutObject(h.env.Context(), storage.PutObjectInput{
		Bucket: bucket, Key: "no-checksum.txt", ContentLength: 4, Body: bytes.NewReader([]byte("nope")),
		RequireIntegrityHeaderForDefaultRetention: true,
	})
	storagetest.AssertErrIs(t, err, storage.ErrInvalidRequest, "RequireIntegrityHeaderForDefaultRetention")

	// Multipart without explicit retention stamps bucket DefaultRetention at CompleteMultipartUpload time.
	up, err := h.store.CreateMultipartUpload(h.env.Context(), storage.CreateMultipartUploadInput{Bucket: bucket, Key: "mp-def.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	part, err := h.store.UploadPart(h.env.Context(), storage.UploadPartInput{
		Bucket: bucket, Key: "mp-def.bin", UploadID: up.UploadID, PartNumber: 1,
		ContentLength: 3, Body: bytes.NewReader([]byte("xyz")),
	})
	if err != nil {
		t.Fatalf("UploadPart: %v", err)
	}
	h.env.Travel(24 * time.Hour)
	t1 := t0.Add(24 * time.Hour)
	mpDone, err := h.store.CompleteMultipartUpload(h.env.Context(), storage.CompleteMultipartUploadInput{
		Bucket: bucket, Key: "mp-def.bin", UploadID: up.UploadID,
		Parts: []storage.CompletePart{{PartNumber: 1, ETag: part.ETag}},
	})
	if err != nil || mpDone.Retention == nil || mpDone.Retention.Mode != storage.RetentionModeGovernance || !mpDone.Retention.RetainUntilDate.Equal(t1.AddDate(0, 0, 10)) {
		t.Fatalf("mpDone.Retention = (%+v, %v), want GOVERNANCE %v", mpDone.Retention, err, t1.AddDate(0, 0, 10))
	}

	// COMPLIANCE + LegalHold ON: past COMPLIANCE expiry, LegalHold still blocks even with bypass=true; turning LegalHold OFF allows delete without bypass.
	compUntil := t1.Add(48 * time.Hour)
	obj := h.actions().MustPut(bucket, "worm.txt", []byte("worm"), func(in *storage.PutObjectInput) {
		in.Retention = &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: compUntil}
		in.LegalHold = storage.LegalHoldOn
	})

	h.env.TravelTo(compUntil.Add(time.Second))
	_, err = h.store.DeleteObject(h.env.Context(), storage.DeleteObjectInput{
		Bucket: bucket, Key: "worm.txt", VersionID: obj.VersionID, BypassGovernanceRetention: true,
	})
	storagetest.AssertErrIs(t, err, storage.ErrObjectLocked, "expired COMPLIANCE with LegalHold ON")

	if err := h.store.PutObjectLegalHold(h.env.Context(), storage.PutObjectLegalHoldInput{
		Bucket: bucket, Key: "worm.txt", VersionID: obj.VersionID, Status: storage.LegalHoldOff,
	}); err != nil {
		t.Fatalf("PutObjectLegalHold(OFF): %v", err)
	}
	del := h.actions().MustDelete(bucket, "worm.txt", func(in *storage.DeleteObjectInput) { in.VersionID = obj.VersionID })
	if !del.Deleted {
		t.Fatalf("DeleteObject after unlock = %+v, want Deleted=true", del)
	}
}
