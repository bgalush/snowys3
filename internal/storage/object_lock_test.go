package storage_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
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
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

type objectLockHarness struct {
	client *laraveltest.Client
	store  *storage.Store
}

func newObjectLockHarness(t *testing.T, start time.Time) *objectLockHarness {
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

	return &objectLockHarness{
		client: client,
		store:  storage.NewStore(casB, ftB, memB),
	}
}

func (h *objectLockHarness) ctx() context.Context {
	return h.client.Context()
}

func TestObjectLockErrorMappingsAndValidation(t *testing.T) {
	t.Parallel()
	if storage.StatusCode(storage.ErrObjectLockConfigurationNotFound) != http.StatusNotFound ||
		storage.ErrorCode(storage.ErrObjectLockConfigurationNotFound) != "ObjectLockConfigurationNotFoundError" {
		t.Fatalf("ErrObjectLockConfigurationNotFound mapping = (%d, %q)",
			storage.StatusCode(storage.ErrObjectLockConfigurationNotFound),
			storage.ErrorCode(storage.ErrObjectLockConfigurationNotFound))
	}
	if storage.StatusCode(storage.ErrNoSuchObjectLockConfiguration) != http.StatusNotFound ||
		storage.ErrorCode(storage.ErrNoSuchObjectLockConfiguration) != "NoSuchObjectLockConfiguration" {
		t.Fatalf("ErrNoSuchObjectLockConfiguration mapping = (%d, %q)",
			storage.StatusCode(storage.ErrNoSuchObjectLockConfiguration),
			storage.ErrorCode(storage.ErrNoSuchObjectLockConfiguration))
	}
	if storage.StatusCode(storage.ErrObjectLocked) != http.StatusForbidden ||
		storage.ErrorCode(storage.ErrObjectLocked) != "AccessDenied" {
		t.Fatalf("ErrObjectLocked mapping = (%d, %q)",
			storage.StatusCode(storage.ErrObjectLocked),
			storage.ErrorCode(storage.ErrObjectLocked))
	}
	if storage.StatusCode(storage.ErrInvalidRetentionDate) != http.StatusBadRequest ||
		storage.ErrorCode(storage.ErrInvalidRetentionDate) != "InvalidArgument" ||
		!errors.Is(storage.ErrInvalidRetentionDate, storage.ErrInvalidArgument) {
		t.Fatalf("ErrInvalidRetentionDate mapping = (%d, %q, isInvalidArg=%v)",
			storage.StatusCode(storage.ErrInvalidRetentionDate),
			storage.ErrorCode(storage.ErrInvalidRetentionDate),
			errors.Is(storage.ErrInvalidRetentionDate, storage.ErrInvalidArgument))
	}

	invalidConfigs := []storage.ObjectLockConfig{
		{Enabled: false},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: "INVALID", Days: 1}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 0, Years: 0}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: -1}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeCompliance, Years: -2}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeCompliance, Days: 5, Years: 1}},
	}
	for i, cfg := range invalidConfigs {
		if err := storage.ValidateObjectLockConfig(cfg); !errors.Is(err, storage.ErrInvalidArgument) {
			t.Fatalf("invalidConfigs[%d] (%+v): err = %v, want ErrInvalidArgument", i, cfg, err)
		}
	}

	validConfigs := []storage.ObjectLockConfig{
		{Enabled: true},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 7}},
		{Enabled: true, DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeCompliance, Years: 2}},
	}
	for i, cfg := range validConfigs {
		if err := storage.ValidateObjectLockConfig(cfg); err != nil {
			t.Fatalf("validConfigs[%d] (%+v): unexpected err = %v", i, cfg, err)
		}
	}
}

func TestStoreObjectLockBucketCreationEnableAndVersioningBlock(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	h := newObjectLockHarness(t, t0)

	// 1. filetree rejects CreateBucket(ObjectLockEnabled: true) and PutObjectLockConfiguration.
	_, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
		Name:              "ft-locked-fail",
		StorageType:       storage.StorageFiletree,
		ObjectLockEnabled: true,
	})
	if !errors.Is(err, storage.ErrInvalidBucketState) || storage.StatusCode(err) != http.StatusBadRequest {
		t.Fatalf("filetree CreateBucket(ObjectLockEnabled) err = %v, want 400 ErrInvalidBucketState", err)
	}
	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
		Name:        "ft-plain",
		StorageType: storage.StorageFiletree,
	}); err != nil {
		t.Fatalf("CreateBucket(ft-plain): %v", err)
	}
	if _, err := h.store.GetObjectLockConfiguration(h.ctx(), "ft-plain"); !errors.Is(err, storage.ErrObjectLockConfigurationNotFound) {
		t.Fatalf("filetree GetObjectLockConfiguration err = %v, want ErrObjectLockConfigurationNotFound", err)
	}
	if err := h.store.PutObjectLockConfiguration(h.ctx(), "ft-plain", storage.ObjectLockConfig{Enabled: true}); !errors.Is(err, storage.ErrInvalidBucketState) {
		t.Fatalf("filetree PutObjectLockConfiguration err = %v, want ErrInvalidBucketState", err)
	}
	if _, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
		Bucket:        "ft-plain",
		Key:           "a.txt",
		ContentLength: 2,
		Body:          bytes.NewReader([]byte("hi")),
		LegalHold:     storage.LegalHoldOn,
	}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("filetree PutObject with LegalHold err = %v, want ErrInvalidRequest", err)
	}
	if _, err := h.store.GetObjectRetention(h.ctx(), storage.GetObjectRetentionInput{Bucket: "ft-plain", Key: "a.txt"}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("filetree GetObjectRetention err = %v, want ErrInvalidRequest", err)
	}
	if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
		Bucket:    "ft-plain",
		Key:       "a.txt",
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: t0.Add(time.Hour)},
	}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("filetree PutObjectRetention err = %v, want ErrInvalidRequest", err)
	}
	if _, err := h.store.GetObjectLegalHold(h.ctx(), storage.GetObjectLegalHoldInput{Bucket: "ft-plain", Key: "a.txt"}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("filetree GetObjectLegalHold err = %v, want ErrInvalidRequest", err)
	}
	if err := h.store.PutObjectLegalHold(h.ctx(), storage.PutObjectLegalHoldInput{Bucket: "ft-plain", Key: "a.txt", Status: storage.LegalHoldOn}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("filetree PutObjectLegalHold err = %v, want ErrInvalidRequest", err)
	}

	// 2. CAS & memory dual-path enablement and irreversible versioning lock.
	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			// Path A: CreateBucket with ObjectLockEnabled: true atomically enables versioning + lock.
			bktCreated, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:              "lock-create-" + string(kind),
				StorageType:       kind,
				ObjectLockEnabled: true,
			})
			if err != nil {
				t.Fatalf("CreateBucket(ObjectLockEnabled): %v", err)
			}
			if !bktCreated.ObjectLockEnabled || bktCreated.VersioningStatus != storage.VersioningEnabled {
				t.Fatalf("created bucket = %+v, want ObjectLockEnabled=true VersioningStatus=enabled", bktCreated)
			}

			// ListBuckets must also surface ObjectLockEnabled=true.
			allBkts, err := h.store.ListBuckets(h.ctx())
			if err != nil {
				t.Fatalf("ListBuckets: %v", err)
			}
			found := false
			for _, b := range allBkts {
				if b.Name == bktCreated.Name {
					found = true
					if !b.ObjectLockEnabled || b.VersioningStatus != storage.VersioningEnabled {
						t.Fatalf("ListBuckets entry = %+v, want ObjectLockEnabled=true VersioningStatus=enabled", b)
					}
				}
			}
			if !found {
				t.Fatalf("ListBuckets missing %q", bktCreated.Name)
			}

			// Suspending versioning on an Object Lock bucket must fail with 409 InvalidBucketState.
			err = h.store.SetBucketVersioning(h.ctx(), bktCreated.Name, storage.VersioningSuspended)
			if !errors.Is(err, storage.ErrInvalidBucketState) || storage.StatusCode(err) != http.StatusConflict {
				t.Fatalf("SetBucketVersioning(Suspended) on locked bucket err = %v, want 409 ErrInvalidBucketState", err)
			}
			if !strings.Contains(err.Error(), "Object Lock") {
				t.Fatalf("SetBucketVersioning(Suspended) message = %q, want mention of Object Lock", err.Error())
			}
			// Idempotent SetBucketVersioning(Enabled) succeeds.
			if err := h.store.SetBucketVersioning(h.ctx(), bktCreated.Name, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning(Enabled) on locked bucket: %v", err)
			}

			// Path B: Enabling on existing bucket requires VersioningStatus == enabled.
			existingName := "lock-existing-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:        existingName,
				StorageType: kind,
			}); err != nil {
				t.Fatalf("CreateBucket(existing): %v", err)
			}
			if _, err := h.store.GetObjectLockConfiguration(h.ctx(), existingName); !errors.Is(err, storage.ErrObjectLockConfigurationNotFound) {
				t.Fatalf("GetObjectLockConfiguration(unlocked) err = %v, want ErrObjectLockConfigurationNotFound", err)
			}
			if err := h.store.PutObjectLockConfiguration(h.ctx(), existingName, storage.ObjectLockConfig{Enabled: true}); !errors.Is(err, storage.ErrInvalidBucketState) {
				t.Fatalf("PutObjectLockConfiguration(unversioned) err = %v, want ErrInvalidBucketState", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), existingName, storage.VersioningSuspended); err != nil {
				t.Fatalf("SetBucketVersioning(suspended): %v", err)
			}
			if err := h.store.PutObjectLockConfiguration(h.ctx(), existingName, storage.ObjectLockConfig{Enabled: true}); !errors.Is(err, storage.ErrInvalidBucketState) {
				t.Fatalf("PutObjectLockConfiguration(suspended) err = %v, want ErrInvalidBucketState", err)
			}
			if err := h.store.SetBucketVersioning(h.ctx(), existingName, storage.VersioningEnabled); err != nil {
				t.Fatalf("SetBucketVersioning(enabled): %v", err)
			}

			// Now enable with DefaultRetention (Days=15, GOVERNANCE).
			if err := h.store.PutObjectLockConfiguration(h.ctx(), existingName, storage.ObjectLockConfig{
				Enabled: true,
				DefaultRetention: &storage.ObjectLockDefaultRetention{
					Mode: storage.RetentionModeGovernance,
					Days: 15,
				},
			}); err != nil {
				t.Fatalf("PutObjectLockConfiguration(enabled): %v", err)
			}
			cfg, err := h.store.GetObjectLockConfiguration(h.ctx(), existingName)
			if err != nil {
				t.Fatalf("GetObjectLockConfiguration: %v", err)
			}
			if !cfg.Enabled || cfg.DefaultRetention == nil || cfg.DefaultRetention.Mode != storage.RetentionModeGovernance || cfg.DefaultRetention.Days != 15 || cfg.DefaultRetention.Years != 0 {
				t.Fatalf("GetObjectLockConfiguration = %+v, want Enabled=true GOVERNANCE 15d", cfg)
			}

			// Replace DefaultRetention with Years=2, COMPLIANCE, then clear DefaultRetention (keep Enabled).
			if err := h.store.PutObjectLockConfiguration(h.ctx(), existingName, storage.ObjectLockConfig{
				Enabled: true,
				DefaultRetention: &storage.ObjectLockDefaultRetention{
					Mode:  storage.RetentionModeCompliance,
					Years: 2,
				},
			}); err != nil {
				t.Fatalf("PutObjectLockConfiguration(years): %v", err)
			}
			cfg2, err := h.store.GetObjectLockConfiguration(h.ctx(), existingName)
			if err != nil {
				t.Fatalf("GetObjectLockConfiguration(years): %v", err)
			}
			if cfg2.DefaultRetention == nil || cfg2.DefaultRetention.Mode != storage.RetentionModeCompliance || cfg2.DefaultRetention.Days != 0 || cfg2.DefaultRetention.Years != 2 {
				t.Fatalf("GetObjectLockConfiguration(years) = %+v, want COMPLIANCE 2y", cfg2)
			}
			if err := h.store.PutObjectLockConfiguration(h.ctx(), existingName, storage.ObjectLockConfig{Enabled: true}); err != nil {
				t.Fatalf("PutObjectLockConfiguration(clear default): %v", err)
			}
			cfg3, err := h.store.GetObjectLockConfiguration(h.ctx(), existingName)
			if err != nil {
				t.Fatalf("GetObjectLockConfiguration(cleared): %v", err)
			}
			if !cfg3.Enabled || cfg3.DefaultRetention != nil {
				t.Fatalf("GetObjectLockConfiguration(cleared) = %+v, want Enabled=true DefaultRetention=nil", cfg3)
			}
			// Versioning suspension must now be blocked!
			if err := h.store.SetBucketVersioning(h.ctx(), existingName, storage.VersioningSuspended); !errors.Is(err, storage.ErrInvalidBucketState) {
				t.Fatalf("SetBucketVersioning(suspended) after enabling lock err = %v, want ErrInvalidBucketState", err)
			}
		})
	}
}

func TestStoreObjectLockDefaultRetentionAndWriteTimeHeaders(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 10, 10, 8, 30, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newObjectLockHarness(t, t0)
			unlockedBkt := "unlocked-" + string(kind)
			lockedBkt := "locked-" + string(kind)

			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: unlockedBkt, StorageType: kind}); err != nil {
				t.Fatalf("CreateBucket(unlocked): %v", err)
			}
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: lockedBkt, StorageType: kind, ObjectLockEnabled: true}); err != nil {
				t.Fatalf("CreateBucket(locked): %v", err)
			}
			if err := h.store.PutObjectLockConfiguration(h.ctx(), lockedBkt, storage.ObjectLockConfig{
				Enabled: true,
				DefaultRetention: &storage.ObjectLockDefaultRetention{
					Mode: storage.RetentionModeGovernance,
					Days: 10,
				},
			}); err != nil {
				t.Fatalf("PutObjectLockConfiguration: %v", err)
			}

			// Explicit lock headers on unlocked bucket -> ErrInvalidRequest.
			if _, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        unlockedBkt,
				Key:           "a.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("ok")),
				Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: t0.Add(time.Hour)},
			}); !errors.Is(err, storage.ErrInvalidRequest) {
				t.Fatalf("PutObject explicit retention on unlocked bucket err = %v, want ErrInvalidRequest", err)
			}
			if _, err := h.store.CreateMultipartUpload(h.ctx(), storage.CreateMultipartUploadInput{
				Bucket:    unlockedBkt,
				Key:       "mp.bin",
				LegalHold: storage.LegalHoldOn,
			}); !errors.Is(err, storage.ErrInvalidRequest) {
				t.Fatalf("CreateMultipartUpload explicit legal hold on unlocked bucket err = %v, want ErrInvalidRequest", err)
			}

			// Past/present RetainUntilDate -> ErrInvalidRetentionDate (400 InvalidArgument).
			for _, badDate := range []time.Time{t0, t0.Add(-time.Second)} {
				if _, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
					Bucket:        lockedBkt,
					Key:           "past.txt",
					ContentLength: 2,
					Body:          bytes.NewReader([]byte("no")),
					Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: badDate},
				}); !errors.Is(err, storage.ErrInvalidRetentionDate) {
					t.Fatalf("PutObject RetainUntilDate=%v err = %v, want ErrInvalidRetentionDate", badDate, err)
				}
			}

			// PutObject without explicit retention -> stamps bucket DefaultRetention (GOVERNANCE + 10 days).
			defObj, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        lockedBkt,
				Key:           "default.txt",
				ContentLength: 4,
				Body:          bytes.NewReader([]byte("data")),
			})
			if err != nil {
				t.Fatalf("PutObject(default): %v", err)
			}
			wantDefaultUntil := t0.AddDate(0, 0, 10)
			if defObj.Retention == nil || defObj.Retention.Mode != storage.RetentionModeGovernance || !defObj.Retention.RetainUntilDate.Equal(wantDefaultUntil) {
				t.Fatalf("defObj.Retention = %+v, want GOVERNANCE %v", defObj.Retention, wantDefaultUntil)
			}
			if defObj.LegalHold != "" {
				t.Fatalf("defObj.LegalHold = %q, want empty", defObj.LegalHold)
			}

			// PutObject with explicit COMPLIANCE + LegalHold ON overrides DefaultRetention.
			explicitUntil := t0.Add(72 * time.Hour)
			expObj, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        lockedBkt,
				Key:           "explicit.txt",
				ContentLength: 4,
				Body:          bytes.NewReader([]byte("worm")),
				Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: explicitUntil},
				LegalHold:     storage.LegalHoldOn,
			})
			if err != nil {
				t.Fatalf("PutObject(explicit): %v", err)
			}
			if expObj.Retention == nil || expObj.Retention.Mode != storage.RetentionModeCompliance || !expObj.Retention.RetainUntilDate.Equal(explicitUntil) || expObj.LegalHold != storage.LegalHoldOn {
				t.Fatalf("expObj lock = (%+v, %q), want COMPLIANCE %v + ON", expObj.Retention, expObj.LegalHold, explicitUntil)
			}

			// CopyObject from locked source to locked dest WITHOUT explicit lock headers:
			// must NOT inherit source COMPLIANCE/LegalHold; must stamp destination DefaultRetention (GOVERNANCE 10d) and LegalHold="".
			h.client.Travel(24 * time.Hour) // t1 = t0 + 1d
			t1 := t0.Add(24 * time.Hour)
			copiedObj, err := h.store.CopyObject(h.ctx(), storage.CopyObjectInput{
				SourceBucket: lockedBkt,
				SourceKey:    "explicit.txt",
				DestBucket:   lockedBkt,
				DestKey:      "copied.txt",
			})
			if err != nil {
				t.Fatalf("CopyObject: %v", err)
			}
			wantCopyUntil := t1.AddDate(0, 0, 10)
			if copiedObj.Retention == nil || copiedObj.Retention.Mode != storage.RetentionModeGovernance || !copiedObj.Retention.RetainUntilDate.Equal(wantCopyUntil) {
				t.Fatalf("copiedObj.Retention = %+v, want destination default GOVERNANCE %v", copiedObj.Retention, wantCopyUntil)
			}
			if copiedObj.LegalHold != "" {
				t.Fatalf("copiedObj.LegalHold = %q, want empty (must not inherit source LegalHold)", copiedObj.LegalHold)
			}

			// CopyObject from locked source to unlocked bucket -> destination has NO retention/legal hold.
			copiedUnlocked, err := h.store.CopyObject(h.ctx(), storage.CopyObjectInput{
				SourceBucket: lockedBkt,
				SourceKey:    "explicit.txt",
				DestBucket:   unlockedBkt,
				DestKey:      "copied-unlocked.txt",
			})
			if err != nil {
				t.Fatalf("CopyObject to unlocked: %v", err)
			}
			if copiedUnlocked.Retention != nil || copiedUnlocked.LegalHold != "" {
				t.Fatalf("copiedUnlocked lock = (%+v, %q), want nil/empty", copiedUnlocked.Retention, copiedUnlocked.LegalHold)
			}

			// Multipart upload: explicit headers persisted on CreateMultipartUpload -> stamped on CompleteMultipartUpload.
			mpUntil := t1.Add(48 * time.Hour)
			upExp, err := h.store.CreateMultipartUpload(h.ctx(), storage.CreateMultipartUploadInput{
				Bucket:    lockedBkt,
				Key:       "mp-explicit.bin",
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: mpUntil},
				LegalHold: storage.LegalHoldOn,
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload(explicit): %v", err)
			}
			p1, err := h.store.UploadPart(h.ctx(), storage.UploadPartInput{
				Bucket:        lockedBkt,
				Key:           "mp-explicit.bin",
				UploadID:      upExp.UploadID,
				PartNumber:    1,
				ContentLength: 3,
				Body:          bytes.NewReader([]byte("abc")),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			mpDone, err := h.store.CompleteMultipartUpload(h.ctx(), storage.CompleteMultipartUploadInput{
				Bucket:   lockedBkt,
				Key:      "mp-explicit.bin",
				UploadID: upExp.UploadID,
				Parts:    []storage.CompletePart{{PartNumber: 1, ETag: p1.ETag}},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload(explicit): %v", err)
			}
			if mpDone.Retention == nil || mpDone.Retention.Mode != storage.RetentionModeCompliance || !mpDone.Retention.RetainUntilDate.Equal(mpUntil) || mpDone.LegalHold != storage.LegalHoldOn {
				t.Fatalf("mpDone lock = (%+v, %q), want COMPLIANCE %v + ON", mpDone.Retention, mpDone.LegalHold, mpUntil)
			}

			// Commit-time DefaultRetention integrity check: RequireIntegrityHeaderForDefaultRetention rejects unchecksummed PutObject.
			if _, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        lockedBkt,
				Key:           "missing-integrity.txt",
				ContentLength: 4,
				Body:          bytes.NewReader([]byte("nope")),
				RequireIntegrityHeaderForDefaultRetention: true,
			}); !errors.Is(err, storage.ErrInvalidRequest) {
				t.Fatalf("PutObject(RequireIntegrityHeaderForDefaultRetention) err = %v, want ErrInvalidRequest", err)
			}

			// Multipart upload without explicit retention -> stamps bucket DefaultRetention at CompleteMultipartUpload time!
			upDef, err := h.store.CreateMultipartUpload(h.ctx(), storage.CreateMultipartUploadInput{
				Bucket: lockedBkt,
				Key:    "mp-default.bin",
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload(default): %v", err)
			}
			pDef, err := h.store.UploadPart(h.ctx(), storage.UploadPartInput{
				Bucket:        lockedBkt,
				Key:           "mp-default.bin",
				UploadID:      upDef.UploadID,
				PartNumber:    1,
				ContentLength: 3,
				Body:          bytes.NewReader([]byte("xyz")),
			})
			if err != nil {
				t.Fatalf("UploadPart(default): %v", err)
			}
			h.client.Travel(24 * time.Hour) // t2 = t0 + 2d
			t2 := t0.Add(48 * time.Hour)
			mpDefDone, err := h.store.CompleteMultipartUpload(h.ctx(), storage.CompleteMultipartUploadInput{
				Bucket:   lockedBkt,
				Key:      "mp-default.bin",
				UploadID: upDef.UploadID,
				Parts:    []storage.CompletePart{{PartNumber: 1, ETag: pDef.ETag}},
			})
			if err != nil {
				t.Fatalf("CompleteMultipartUpload(default): %v", err)
			}
			wantMPDefUntil := t2.AddDate(0, 0, 10)
			if mpDefDone.Retention == nil || mpDefDone.Retention.Mode != storage.RetentionModeGovernance || !mpDefDone.Retention.RetainUntilDate.Equal(wantMPDefUntil) {
				t.Fatalf("mpDefDone.Retention = %+v, want GOVERNANCE %v", mpDefDone.Retention, wantMPDefUntil)
			}
		})
	}
}

func TestStoreObjectLockCrossBackendCopyForwardsHeadersAndDoesNotInherit(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	h := newObjectLockHarness(t, t0)

	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: "src-cas", StorageType: storage.StorageCAS, ObjectLockEnabled: true}); err != nil {
		t.Fatalf("CreateBucket(src-cas): %v", err)
	}
	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: "dst-mem", StorageType: storage.StorageMemory, ObjectLockEnabled: true}); err != nil {
		t.Fatalf("CreateBucket(dst-mem): %v", err)
	}
	if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{Name: "dst-ft", StorageType: storage.StorageFiletree}); err != nil {
		t.Fatalf("CreateBucket(dst-ft): %v", err)
	}

	if _, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
		Bucket:        "src-cas",
		Key:           "k.txt",
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("hello")),
		Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: t0.Add(48 * time.Hour)},
		LegalHold:     storage.LegalHoldOn,
	}); err != nil {
		t.Fatalf("PutObject(src-cas): %v", err)
	}

	// Cross-backend cas -> memory with explicit GOVERNANCE header applies explicit header (not source).
	wantUntil := t0.Add(24 * time.Hour)
	outMem, err := h.store.CopyObject(h.ctx(), storage.CopyObjectInput{
		SourceBucket: "src-cas",
		SourceKey:    "k.txt",
		DestBucket:   "dst-mem",
		DestKey:      "k2.txt",
		Retention:    &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: wantUntil},
		LegalHold:    storage.LegalHoldOff,
	})
	if err != nil {
		t.Fatalf("CopyObject cas->memory: %v", err)
	}
	if outMem.Retention == nil || outMem.Retention.Mode != storage.RetentionModeGovernance || !outMem.Retention.RetainUntilDate.Equal(wantUntil) || outMem.LegalHold != storage.LegalHoldOff {
		t.Fatalf("outMem lock = (%+v, %q), want GOVERNANCE %v + OFF", outMem.Retention, outMem.LegalHold, wantUntil)
	}

	// Cross-backend cas -> filetree WITHOUT explicit headers succeeds (no lock inherited).
	outFT, err := h.store.CopyObject(h.ctx(), storage.CopyObjectInput{
		SourceBucket: "src-cas",
		SourceKey:    "k.txt",
		DestBucket:   "dst-ft",
		DestKey:      "k3.txt",
	})
	if err != nil {
		t.Fatalf("CopyObject cas->filetree: %v", err)
	}
	if outFT.Retention != nil || outFT.LegalHold != "" {
		t.Fatalf("outFT lock = (%+v, %q), want nil/empty", outFT.Retention, outFT.LegalHold)
	}

	// Cross-backend cas -> filetree WITH explicit lock header fails with ErrInvalidRequest.
	if _, err := h.store.CopyObject(h.ctx(), storage.CopyObjectInput{
		SourceBucket: "src-cas",
		SourceKey:    "k.txt",
		DestBucket:   "dst-ft",
		DestKey:      "k4.txt",
		LegalHold:    storage.LegalHoldOn,
	}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("CopyObject cas->filetree with LegalHold err = %v, want ErrInvalidRequest", err)
	}
}

func TestStoreObjectLockWORMTransitionsLegalHoldAndDeleteEnforcement(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			h := newObjectLockHarness(t, t0)
			bucket := "worm-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx(), storage.CreateBucketInput{
				Name:              bucket,
				StorageType:       kind,
				ObjectLockEnabled: true,
			}); err != nil {
				t.Fatalf("CreateBucket: %v", err)
			}

			obj, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "rec.txt",
				ContentLength: 7,
				Body:          bytes.NewReader([]byte("payload")),
			})
			if err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			origUpdatedAt := obj.UpdatedAt

			// Unset retention & legal hold return 404 NoSuchObjectLockConfiguration.
			if _, err := h.store.GetObjectRetention(h.ctx(), storage.GetObjectRetentionInput{Bucket: bucket, Key: "rec.txt"}); !errors.Is(err, storage.ErrNoSuchObjectLockConfiguration) {
				t.Fatalf("GetObjectRetention(unset) err = %v, want ErrNoSuchObjectLockConfiguration", err)
			}
			if _, err := h.store.GetObjectLegalHold(h.ctx(), storage.GetObjectLegalHoldInput{Bucket: bucket, Key: "rec.txt"}); !errors.Is(err, storage.ErrNoSuchObjectLockConfiguration) {
				t.Fatalf("GetObjectLegalHold(unset) err = %v, want ErrNoSuchObjectLockConfiguration", err)
			}

			// Set GOVERNANCE retention to t0 + 10d.
			d10 := t0.Add(10 * 24 * time.Hour)
			d5 := t0.Add(5 * 24 * time.Hour)
			d20 := t0.Add(20 * 24 * time.Hour)

			h.client.Travel(time.Hour) // t0 + 1h
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d10},
			}); err != nil {
				t.Fatalf("PutObjectRetention(GOVERNANCE 10d): %v", err)
			}

			// LastModified must NOT change after PutObjectRetention.
			headAfterRet, err := h.store.HeadObject(h.ctx(), storage.HeadObjectInput{Bucket: bucket, Key: "rec.txt", VersionID: obj.VersionID})
			if err != nil {
				t.Fatalf("HeadObject: %v", err)
			}
			if !headAfterRet.UpdatedAt.Equal(origUpdatedAt) {
				t.Fatalf("PutObjectRetention mutated UpdatedAt: got %v, want %v", headAfterRet.UpdatedAt, origUpdatedAt)
			}

			// Active GOVERNANCE: shortening or clearing without bypass fails with ErrObjectLocked (403 AccessDenied).
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d5},
			}); !errors.Is(err, storage.ErrObjectLocked) || storage.StatusCode(err) != http.StatusForbidden {
				t.Fatalf("shorten GOVERNANCE without bypass err = %v, want 403 ErrObjectLocked", err)
			}
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: nil,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("clear GOVERNANCE without bypass err = %v, want ErrObjectLocked", err)
			}

			// Active GOVERNANCE: extending forward without bypass succeeds.
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d20},
			}); err != nil {
				t.Fatalf("extend GOVERNANCE without bypass: %v", err)
			}

			// Active GOVERNANCE: shortening with BypassGovernanceRetention=true succeeds.
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				Retention:                 &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d5},
				BypassGovernanceRetention: true,
			}); err != nil {
				t.Fatalf("shorten GOVERNANCE with bypass: %v", err)
			}

			// Active GOVERNANCE: clearing with BypassGovernanceRetention=true succeeds.
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				Retention:                 nil,
				BypassGovernanceRetention: true,
			}); err != nil {
				t.Fatalf("clear GOVERNANCE with bypass: %v", err)
			}
			if _, err := h.store.GetObjectRetention(h.ctx(), storage.GetObjectRetentionInput{Bucket: bucket, Key: "rec.txt", VersionID: obj.VersionID}); !errors.Is(err, storage.ErrNoSuchObjectLockConfiguration) {
				t.Fatalf("GetObjectRetention after clear err = %v, want ErrNoSuchObjectLockConfiguration", err)
			}

			// Set GOVERNANCE again: upgrading active GOVERNANCE -> COMPLIANCE without bypass fails (403 AccessDenied),
			// while upgrading with BypassGovernanceRetention=true succeeds.
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d10},
			}); err != nil {
				t.Fatalf("re-set GOVERNANCE: %v", err)
			}
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: d10},
			}); !errors.Is(err, storage.ErrObjectLocked) || storage.StatusCode(err) != http.StatusForbidden {
				t.Fatalf("upgrade GOVERNANCE -> COMPLIANCE without bypass err = %v, want 403 ErrObjectLocked", err)
			}
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				Retention:                 &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: d10},
				BypassGovernanceRetention: true,
			}); err != nil {
				t.Fatalf("upgrade GOVERNANCE -> COMPLIANCE with bypass: %v", err)
			}

			// Active COMPLIANCE: NEVER allow clearing, downgrading, or shortening even WITH BypassGovernanceRetention=true!
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				Retention:                 nil,
				BypassGovernanceRetention: true,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("clear COMPLIANCE with bypass err = %v, want ErrObjectLocked", err)
			}
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				Retention:                 &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d20},
				BypassGovernanceRetention: true,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("downgrade COMPLIANCE -> GOVERNANCE with bypass err = %v, want ErrObjectLocked", err)
			}
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				Retention:                 &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: d5},
				BypassGovernanceRetention: true,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("shorten COMPLIANCE with bypass err = %v, want ErrObjectLocked", err)
			}
			// Extending COMPLIANCE forward succeeds!
			if err := h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Retention: &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: d20},
			}); err != nil {
				t.Fatalf("extend COMPLIANCE: %v", err)
			}

			// DeleteObject enforcement on active COMPLIANCE: permanent delete fails even with bypass.
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				BypassGovernanceRetention: true,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("DeleteObject(COMPLIANCE, bypass=true) err = %v, want ErrObjectLocked", err)
			}

			// Unversioned DeleteObject (delete marker insertion) ALWAYS succeeds even on locked object!
			dmOut, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket: bucket,
				Key:    "rec.txt",
			})
			if err != nil || !dmOut.DeleteMarker || dmOut.VersionID == "" {
				t.Fatalf("unversioned DeleteObject on locked object = (%+v, %v), want DeleteMarker", dmOut, err)
			}

			// Get/PutObjectRetention & Get/PutObjectLegalHold on delete marker return DeleteMarkerError{MethodNotAllowed: true}.
			for _, check := range []struct {
				name string
				fn   func() error
			}{
				{"GetObjectRetention(latest DM)", func() error {
					_, err := h.store.GetObjectRetention(h.ctx(), storage.GetObjectRetentionInput{Bucket: bucket, Key: "rec.txt"})
					return err
				}},
				{"GetObjectRetention(explicit DM)", func() error {
					_, err := h.store.GetObjectRetention(h.ctx(), storage.GetObjectRetentionInput{Bucket: bucket, Key: "rec.txt", VersionID: dmOut.VersionID})
					return err
				}},
				{"PutObjectRetention(explicit DM)", func() error {
					return h.store.PutObjectRetention(h.ctx(), storage.PutObjectRetentionInput{
						Bucket:    bucket,
						Key:       "rec.txt",
						VersionID: dmOut.VersionID,
						Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d20},
					})
				}},
				{"GetObjectLegalHold(explicit DM)", func() error {
					_, err := h.store.GetObjectLegalHold(h.ctx(), storage.GetObjectLegalHoldInput{Bucket: bucket, Key: "rec.txt", VersionID: dmOut.VersionID})
					return err
				}},
				{"PutObjectLegalHold(explicit DM)", func() error {
					return h.store.PutObjectLegalHold(h.ctx(), storage.PutObjectLegalHoldInput{
						Bucket:    bucket,
						Key:       "rec.txt",
						VersionID: dmOut.VersionID,
						Status:    storage.LegalHoldOn,
					})
				}},
			} {
				err := check.fn()
				var dmErr *storage.DeleteMarkerError
				if !errors.As(err, &dmErr) || !dmErr.MethodNotAllowed || storage.StatusCode(err) != http.StatusMethodNotAllowed {
					t.Fatalf("%s err = %v, want 405 DeleteMarkerError{MethodNotAllowed:true}", check.name, err)
				}
			}

			// Permanent deletion of the delete marker itself ALWAYS succeeds!
			if delDM, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: dmOut.VersionID,
			}); err != nil || !delDM.Deleted || !delDM.DeleteMarker {
				t.Fatalf("DeleteObject(delete marker) = (%+v, %v), want Deleted=true DeleteMarker=true", delDM, err)
			}

			// Set LegalHold ON on obj.VersionID; LastModified must not change.
			if err := h.store.PutObjectLegalHold(h.ctx(), storage.PutObjectLegalHoldInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Status:    storage.LegalHoldOn,
			}); err != nil {
				t.Fatalf("PutObjectLegalHold(ON): %v", err)
			}
			lh, err := h.store.GetObjectLegalHold(h.ctx(), storage.GetObjectLegalHoldInput{Bucket: bucket, Key: "rec.txt", VersionID: obj.VersionID})
			if err != nil || lh.Status != storage.LegalHoldOn {
				t.Fatalf("GetObjectLegalHold = (%+v, %v), want ON", lh, err)
			}

			// Travel past COMPLIANCE expiry (d20): LegalHold ON still blocks deletion even with bypass=true!
			h.client.TravelTo(d20.Add(time.Second))
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket:                    bucket,
				Key:                       "rec.txt",
				VersionID:                 obj.VersionID,
				BypassGovernanceRetention: true,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("DeleteObject(expired COMPLIANCE + LegalHold ON) err = %v, want ErrObjectLocked", err)
			}

			// Turn LegalHold OFF -> now permanent deletion succeeds!
			if err := h.store.PutObjectLegalHold(h.ctx(), storage.PutObjectLegalHoldInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
				Status:    storage.LegalHoldOff,
			}); err != nil {
				t.Fatalf("PutObjectLegalHold(OFF): %v", err)
			}
			delObj, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket:    bucket,
				Key:       "rec.txt",
				VersionID: obj.VersionID,
			})
			if err != nil || !delObj.Deleted {
				t.Fatalf("DeleteObject(after unlock) = (%+v, %v), want Deleted=true", delObj, err)
			}

			// Verify GOVERNANCE delete: blocked without bypass, allowed with bypass=true.
			govObj, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "gov.txt",
				ContentLength: 3,
				Body:          bytes.NewReader([]byte("gov")),
				Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: d20.Add(48 * time.Hour)},
			})
			if err != nil {
				t.Fatalf("PutObject(gov): %v", err)
			}
			if _, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket:    bucket,
				Key:       "gov.txt",
				VersionID: govObj.VersionID,
			}); !errors.Is(err, storage.ErrObjectLocked) {
				t.Fatalf("DeleteObject(GOVERNANCE, bypass=false) err = %v, want ErrObjectLocked", err)
			}
			if delGov, err := h.store.DeleteObject(h.ctx(), storage.DeleteObjectInput{
				Bucket:                    bucket,
				Key:                       "gov.txt",
				VersionID:                 govObj.VersionID,
				BypassGovernanceRetention: true,
			}); err != nil || !delGov.Deleted {
				t.Fatalf("DeleteObject(GOVERNANCE, bypass=true) = (%+v, %v), want Deleted=true", delGov, err)
			}

			// Bucket counters must be zero after deleting all versions.
			bkt, err := h.store.GetBucket(h.ctx(), bucket)
			if err != nil {
				t.Fatalf("GetBucket: %v", err)
			}
			if bkt.ObjectCount != 0 || bkt.LogicalBytes != 0 {
				t.Fatalf("bucket counters = (%d, %d), want (0, 0)", bkt.ObjectCount, bkt.LogicalBytes)
			}

			// Sanity-check GetObject returns Retention & LegalHold fields intact.
			checkUntil := d20.Add(72 * time.Hour)
			checkObj, err := h.store.PutObject(h.ctx(), storage.PutObjectInput{
				Bucket:        bucket,
				Key:           "read.txt",
				ContentLength: 2,
				Body:          bytes.NewReader([]byte("ok")),
				Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: checkUntil},
				LegalHold:     storage.LegalHoldOn,
			})
			if err != nil {
				t.Fatalf("PutObject(read): %v", err)
			}
			getOut, err := h.store.GetObject(h.ctx(), storage.GetObjectInput{Bucket: bucket, Key: "read.txt", VersionID: checkObj.VersionID})
			if err != nil {
				t.Fatalf("GetObject: %v", err)
			}
			_, _ = io.Copy(io.Discard, getOut.Body)
			_ = getOut.Body.Close()
			if getOut.Object.Retention == nil || getOut.Object.Retention.Mode != storage.RetentionModeGovernance ||
				!getOut.Object.Retention.RetainUntilDate.Equal(checkUntil) || getOut.Object.LegalHold != storage.LegalHoldOn {
				t.Fatalf("GetObject lock fields = (%+v, %q), want GOVERNANCE %v + ON", getOut.Object.Retention, getOut.Object.LegalHold, checkUntil)
			}
		})
	}
}
