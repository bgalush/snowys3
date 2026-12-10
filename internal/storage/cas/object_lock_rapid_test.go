package cas_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

type modelLockEntry struct {
	versionID      string
	isDeleteMarker bool
	size           int64
	retention      *storage.ObjectRetention
	legalHold      storage.LegalHoldStatus
}

type casObjectLockMachine struct {
	client  *laraveltest.Client
	backend *cas.Backend
	store   *storage.Store
	bucket  string
	now     time.Time

	defaultRet *storage.ObjectLockDefaultRetention
	history    map[string][]modelLockEntry // key -> newest-first
	pool       [][]byte
	checkSteps int
}

func (m *casObjectLockMachine) ctx() context.Context {
	return m.client.Context()
}

var objectLockPropKeys = []string{"a", "b", "dir/c"}

func (m *casObjectLockMachine) AdvanceClock(t *rapid.T) {
	hours := rapid.SampledFrom([]int{1, 12, 24, 24 * 5, 24 * 20, 24 * 400}).Draw(t, "hours")
	m.now = m.now.Add(time.Duration(hours) * time.Hour)
	m.client.TravelTo(m.now)
}

func (m *casObjectLockMachine) PutObjectLockConfig(t *rapid.T) {
	kind := rapid.IntRange(0, 2).Draw(t, "cfgKind")
	var def *storage.ObjectLockDefaultRetention
	switch kind {
	case 0:
		def = nil
	case 1:
		mode := rapid.SampledFrom([]storage.LockMode{storage.RetentionModeGovernance, storage.RetentionModeCompliance}).Draw(t, "mode")
		days := rapid.IntRange(1, 30).Draw(t, "days")
		def = &storage.ObjectLockDefaultRetention{Mode: mode, Days: days}
	case 2:
		mode := rapid.SampledFrom([]storage.LockMode{storage.RetentionModeGovernance, storage.RetentionModeCompliance}).Draw(t, "mode")
		years := rapid.IntRange(1, 2).Draw(t, "years")
		def = &storage.ObjectLockDefaultRetention{Mode: mode, Years: years}
	}
	if err := m.store.PutObjectLockConfiguration(m.ctx(), m.bucket, storage.ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: def,
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration(%+v): %v", def, err)
	}
	m.defaultRet = storage.CloneObjectLockDefault(def)
}

func (m *casObjectLockMachine) PutObject(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	payload := rapid.SampledFrom(m.pool).Draw(t, "payload")

	var ret *storage.ObjectRetention
	retKind := rapid.IntRange(0, 3).Draw(t, "retKind")
	switch retKind {
	case 1:
		ret = &storage.ObjectRetention{
			Mode:            storage.RetentionModeGovernance,
			RetainUntilDate: m.now.Add(time.Duration(rapid.IntRange(1, 48).Draw(t, "govHours")) * time.Hour),
		}
	case 2:
		ret = &storage.ObjectRetention{
			Mode:            storage.RetentionModeCompliance,
			RetainUntilDate: m.now.Add(time.Duration(rapid.IntRange(1, 48).Draw(t, "compHours")) * time.Hour),
		}
	case 3:
		// Past date must fail with ErrInvalidRetentionDate and NOT create an object.
		ret = &storage.ObjectRetention{
			Mode:            storage.RetentionModeGovernance,
			RetainUntilDate: m.now.Add(-time.Hour),
		}
	}
	lh := rapid.SampledFrom([]storage.LegalHoldStatus{"", storage.LegalHoldOn, storage.LegalHoldOff}).Draw(t, "legalHold")

	obj, err := m.backend.PutObject(m.ctx(), storage.PutObjectInput{
		Bucket:        m.bucket,
		Key:           key,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		Retention:     ret,
		LegalHold:     lh,
	})
	if retKind == 3 {
		if !errors.Is(err, storage.ErrInvalidRetentionDate) {
			t.Fatalf("PutObject past RetainUntilDate err = %v, want ErrInvalidRetentionDate", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}

	wantRet := storage.ResolveWriteRetention(m.defaultRet, ret, m.now)
	m.history[key] = append([]modelLockEntry{{
		versionID: obj.VersionID,
		size:      int64(len(payload)),
		retention: wantRet,
		legalHold: lh,
	}}, m.history[key]...)
}

func (m *casObjectLockMachine) CopyObject(t *rapid.T) {
	srcKey := rapid.SampledFrom(objectLockPropKeys).Draw(t, "srcKey")
	dstKey := rapid.SampledFrom(objectLockPropKeys).Draw(t, "dstKey")
	versions := m.history[srcKey]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "srcIdx")
	target := versions[idx]

	var ret *storage.ObjectRetention
	if rapid.Bool().Draw(t, "explicitRet") {
		mode := rapid.SampledFrom([]storage.LockMode{storage.RetentionModeGovernance, storage.RetentionModeCompliance}).Draw(t, "copyMode")
		ret = &storage.ObjectRetention{
			Mode:            mode,
			RetainUntilDate: m.now.Add(24 * time.Hour),
		}
	}
	lh := rapid.SampledFrom([]storage.LegalHoldStatus{"", storage.LegalHoldOn, storage.LegalHoldOff}).Draw(t, "copyLH")

	obj, err := m.backend.CopyObject(m.ctx(), storage.CopyObjectInput{
		SourceBucket:    m.bucket,
		SourceKey:       srcKey,
		SourceVersionID: target.versionID,
		DestBucket:      m.bucket,
		DestKey:         dstKey,
		Retention:       ret,
		LegalHold:       lh,
	})
	if target.isDeleteMarker {
		if !errors.Is(err, storage.ErrDeleteMarker) {
			t.Fatalf("CopyObject from DM err = %v, want ErrDeleteMarker", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}

	wantRet := storage.ResolveWriteRetention(m.defaultRet, ret, m.now)
	m.history[dstKey] = append([]modelLockEntry{{
		versionID: obj.VersionID,
		size:      target.size,
		retention: wantRet,
		legalHold: lh,
	}}, m.history[dstKey]...)
}

func (m *casObjectLockMachine) PutObjectRetention(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := &versions[idx]
	bypass := rapid.Bool().Draw(t, "bypass")

	var next *storage.ObjectRetention
	action := rapid.IntRange(0, 4).Draw(t, "retAction")
	switch action {
	case 0:
		next = nil // clear
	case 1:
		next = &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: m.now.Add(-time.Hour)} // past
	case 2:
		next = &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: m.now.Add(6 * time.Hour)}
	case 3:
		next = &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: m.now.Add(12 * time.Hour)}
	case 4:
		mode := rapid.SampledFrom([]storage.LockMode{storage.RetentionModeGovernance, storage.RetentionModeCompliance}).Draw(t, "extMode")
		base := m.now
		if target.retention != nil && target.retention.RetainUntilDate.After(base) {
			base = target.retention.RetainUntilDate
		}
		next = &storage.ObjectRetention{Mode: mode, RetainUntilDate: base.Add(24 * time.Hour)}
	}

	err := m.backend.PutObjectRetention(m.ctx(), storage.PutObjectRetentionInput{
		Bucket:                    m.bucket,
		Key:                       key,
		VersionID:                 target.versionID,
		Retention:                 next,
		BypassGovernanceRetention: bypass,
	})
	if target.isDeleteMarker {
		var dmErr *storage.DeleteMarkerError
		if !errors.As(err, &dmErr) || !dmErr.MethodNotAllowed {
			t.Fatalf("PutObjectRetention(DM) err = %v, want DeleteMarkerError{MethodNotAllowed:true}", err)
		}
		return
	}

	wantNext, wantErr := storage.ValidateRetentionTransition(target.retention, next, bypass, m.now)
	if wantErr != nil {
		if err == nil {
			t.Fatalf("PutObjectRetention(%s@%s, existing=%+v, next=%+v, bypass=%v) succeeded, want err %v",
				key, target.versionID, target.retention, next, bypass, wantErr)
		}
		if errors.Is(wantErr, storage.ErrObjectLocked) && !errors.Is(err, storage.ErrObjectLocked) {
			t.Fatalf("PutObjectRetention err = %v, want ErrObjectLocked", err)
		}
		if errors.Is(wantErr, storage.ErrInvalidRetentionDate) && !errors.Is(err, storage.ErrInvalidRetentionDate) {
			t.Fatalf("PutObjectRetention err = %v, want ErrInvalidRetentionDate", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObjectRetention(%s@%s) unexpected err = %v", key, target.versionID, err)
	}

	// Assert strict COMPLIANCE WORM monotonicity invariant!
	if target.retention != nil && target.retention.Mode == storage.RetentionModeCompliance && target.retention.RetainUntilDate.After(m.now) {
		if wantNext == nil || wantNext.Mode != storage.RetentionModeCompliance || wantNext.RetainUntilDate.Before(target.retention.RetainUntilDate) {
			t.Fatalf("COMPLIANCE WORM violation: %+v -> %+v at %v", target.retention, wantNext, m.now)
		}
	}
	target.retention = wantNext
}

func (m *casObjectLockMachine) PutObjectLegalHold(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := &versions[idx]
	status := rapid.SampledFrom([]storage.LegalHoldStatus{storage.LegalHoldOn, storage.LegalHoldOff}).Draw(t, "status")

	err := m.backend.PutObjectLegalHold(m.ctx(), storage.PutObjectLegalHoldInput{
		Bucket:    m.bucket,
		Key:       key,
		VersionID: target.versionID,
		Status:    status,
	})
	if target.isDeleteMarker {
		var dmErr *storage.DeleteMarkerError
		if !errors.As(err, &dmErr) || !dmErr.MethodNotAllowed {
			t.Fatalf("PutObjectLegalHold(DM) err = %v, want DeleteMarkerError{MethodNotAllowed:true}", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("PutObjectLegalHold: %v", err)
	}
	target.legalHold = status
}

func (m *casObjectLockMachine) DeleteUnversioned(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	out, err := m.backend.DeleteObject(m.ctx(), storage.DeleteObjectInput{
		Bucket: m.bucket,
		Key:    key,
	})
	if err != nil {
		t.Fatalf("DeleteObject(unversioned %s): %v", key, err)
	}
	if !out.DeleteMarker || out.VersionID == "" {
		t.Fatalf("DeleteObject(unversioned) = %+v, want DeleteMarker", out)
	}
	m.history[key] = append([]modelLockEntry{{
		versionID:      out.VersionID,
		isDeleteMarker: true,
	}}, m.history[key]...)
}

func (m *casObjectLockMachine) DeleteByVersion(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := versions[idx]
	bypass := rapid.Bool().Draw(t, "bypass")

	out, err := m.backend.DeleteObject(m.ctx(), storage.DeleteObjectInput{
		Bucket:                    m.bucket,
		Key:                       key,
		VersionID:                 target.versionID,
		BypassGovernanceRetention: bypass,
	})
	wantErr := storage.CheckObjectDeletable(storage.Object{
		IsDeleteMarker: target.isDeleteMarker,
		Retention:      target.retention,
		LegalHold:      target.legalHold,
	}, bypass, m.now)
	if wantErr != nil {
		if !errors.Is(err, storage.ErrObjectLocked) {
			t.Fatalf("DeleteObject(%s@%s, bypass=%v) err = %v, want ErrObjectLocked", key, target.versionID, bypass, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("DeleteObject(%s@%s, bypass=%v) unexpected err = %v", key, target.versionID, bypass, err)
	}
	if !out.Deleted || out.VersionID != target.versionID || out.DeleteMarker != target.isDeleteMarker {
		t.Fatalf("DeleteObject(%s@%s) = %+v, want Deleted=true", key, target.versionID, out)
	}
	m.history[key] = slices.Delete(versions, idx, idx+1)
	if len(m.history[key]) == 0 {
		delete(m.history, key)
	}
}

func (m *casObjectLockMachine) Check(t *rapid.T) {
	m.checkFast(t)
	m.checkSteps++
	if m.checkSteps%rapidFullCheckInterval == 0 {
		m.checkFullBody(t)
	}
}

func (m *casObjectLockMachine) checkFast(t *rapid.T) {
	var wantCount, wantBytes int64
	for _, key := range objectLockPropKeys {
		for _, v := range m.history[key] {
			wantCount++
			wantBytes += v.size
		}
	}

	bkt, err := m.backend.GetBucket(m.ctx(), m.bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	if bkt.ObjectCount != wantCount || bkt.LogicalBytes != wantBytes {
		t.Fatalf("bucket counters = (%d, %d), want (%d, %d)", bkt.ObjectCount, bkt.LogicalBytes, wantCount, wantBytes)
	}
	if !bkt.ObjectLockEnabled || bkt.VersioningStatus != storage.VersioningEnabled {
		t.Fatalf("bucket lock/versioning mutated: %+v", bkt)
	}
}

func (m *casObjectLockMachine) checkFull(t *rapid.T) {
	m.checkFast(t)
	m.checkFullBody(t)
}

func (m *casObjectLockMachine) checkFullBody(t *rapid.T) {

	cfg, err := m.store.GetObjectLockConfiguration(m.ctx(), m.bucket)
	if err != nil {
		t.Fatalf("GetObjectLockConfiguration: %v", err)
	}
	if !cfg.Enabled {
		t.Fatal("ObjectLockConfig.Enabled became false")
	}

	for _, key := range objectLockPropKeys {
		versions := m.history[key]
		for _, v := range versions {
			if v.isDeleteMarker {
				continue
			}
			gotRet, retErr := m.backend.GetObjectRetention(m.ctx(), storage.GetObjectRetentionInput{
				Bucket:    m.bucket,
				Key:       key,
				VersionID: v.versionID,
			})
			if v.retention == nil {
				if !errors.Is(retErr, storage.ErrNoSuchObjectLockConfiguration) {
					t.Fatalf("GetObjectRetention(%s@%s) = (%+v, %v), want ErrNoSuchObjectLockConfiguration", key, v.versionID, gotRet, retErr)
				}
			} else if retErr != nil || gotRet.Mode != v.retention.Mode || !gotRet.RetainUntilDate.Equal(v.retention.RetainUntilDate) {
				t.Fatalf("GetObjectRetention(%s@%s) = (%+v, %v), want %+v", key, v.versionID, gotRet, retErr, v.retention)
			}

			gotLH, lhErr := m.backend.GetObjectLegalHold(m.ctx(), storage.GetObjectLegalHoldInput{
				Bucket:    m.bucket,
				Key:       key,
				VersionID: v.versionID,
			})
			if v.legalHold == "" {
				if !errors.Is(lhErr, storage.ErrNoSuchObjectLockConfiguration) {
					t.Fatalf("GetObjectLegalHold(%s@%s) = (%+v, %v), want ErrNoSuchObjectLockConfiguration", key, v.versionID, gotLH, lhErr)
				}
			} else if lhErr != nil || gotLH.Status != v.legalHold {
				t.Fatalf("GetObjectLegalHold(%s@%s) = (%+v, %v), want %q", key, v.versionID, gotLH, lhErr, v.legalHold)
			}
		}
	}
}

func TestCASObjectLockRapidProperties(t *testing.T) {
	t.Parallel()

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

	gate := sqlitex.NewWriterGate()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	runSeq := 0

	rapid.Check(t, func(rt *rapid.T) {
		runSeq++
		client.TravelTo(t0)
		be, err := cas.New(cas.Config{
			Dirs:    dirs,
			Gate:    gate,
			Quota:   quota.NewManager(quota.Config{DBDir: dirs.DBDir, CASDir: dirs.CASDir, BucketsDir: dirs.BucketsDir}),
			DevMode: true,
		})
		if err != nil {
			rt.Fatalf("cas.New: %v", err)
		}
		bucket := fmt.Sprintf("cas-lock-prop-%d", runSeq)
		if _, err := be.CreateBucket(client.Context(), storage.CreateBucketInput{
			Name:              bucket,
			StorageType:       storage.StorageCAS,
			ObjectLockEnabled: true,
		}); err != nil {
			rt.Fatalf("CreateBucket(%s): %v", bucket, err)
		}

		m := &casObjectLockMachine{
			client:  client,
			backend: be,
			store:   storage.NewStore(be, nil, nil),
			bucket:  bucket,
			now:     t0,
			history: make(map[string][]modelLockEntry),
			pool:    [][]byte{{}, []byte("worm-a"), []byte("worm-payload-bbbb")},
		}
		rt.Repeat(rapid.StateMachineActions(m))
		m.checkFull(rt)
	})
}
