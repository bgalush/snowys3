package storagetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"go.laravel.com/laraveltest"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
)

// ObjectLockInstance is constructed fresh for each rapid iteration.
type ObjectLockInstance struct {
	Backend storage.CoreBackend
	Config  storage.BucketConfigBackend
	Lock    storage.LockableBackend
	Bucket  string
}

// ObjectLockHooks configures RunObjectLockStateMachine for a backend.
type ObjectLockHooks struct {
	Kind         storage.StorageType
	BucketPrefix string
	NewInstance  func(t *rapid.T, env *DBEnv, iter int) ObjectLockInstance
}

type modelLockEntry struct {
	versionID      string
	isDeleteMarker bool
	size           int64
	retention      *storage.ObjectRetention
	legalHold      storage.LegalHoldStatus
}

var objectLockPropKeys = []string{"a", "b", "dir/c"}

// RunObjectLockStateMachine executes the unified rapid Object Lock (WORM
// retention, legal hold, default retention, clock travel, and delete guards)
// state machine against a lockable storage backend.
func RunObjectLockStateMachine(t *testing.T, hooks ObjectLockHooks) {
	t.Helper()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	env := NewDBEnv(t, WithVirtualClock(t0))

	prefix := hooks.BucketPrefix
	if prefix == "" {
		prefix = string(hooks.Kind) + "-lock-prop"
	}
	var runSeq int
	rapid.Check(t, func(rt *rapid.T) {
		runSeq++
		env.TravelTo(t0)
		inst := hooks.NewInstance(rt, env, runSeq)
		if inst.Bucket == "" {
			inst.Bucket = fmt.Sprintf("%s-%d", prefix, runSeq)
		}
		if _, err := inst.Backend.CreateBucket(env.Context(), storage.CreateBucketInput{
			Name:              inst.Bucket,
			StorageType:       hooks.Kind,
			ObjectLockEnabled: true,
		}); err != nil {
			rt.Fatalf("CreateBucket(%s): %v", inst.Bucket, err)
		}
		m := &objectLockMachine{
			client:  env.Client,
			inst:    inst,
			now:     t0,
			history: make(map[string][]modelLockEntry),
			pool:    [][]byte{{}, []byte("worm-a"), []byte("worm-payload-bbbb")},
		}
		rt.Repeat(rapid.StateMachineActions(m))
		m.checkFull(rt)
	})
}

type objectLockMachine struct {
	client     *laraveltest.Client
	inst       ObjectLockInstance
	now        time.Time
	defaultRet *storage.ObjectLockDefaultRetention
	history    map[string][]modelLockEntry
	pool       [][]byte
	checkSteps int
}

func (m *objectLockMachine) ctx() context.Context {
	return m.client.Context()
}

func (m *objectLockMachine) AdvanceClock(t *rapid.T) {
	hours := rapid.SampledFrom([]int{1, 12, 24, 24 * 5, 24 * 20, 24 * 400}).Draw(t, "hours")
	m.now = m.now.Add(time.Duration(hours) * time.Hour)
	m.client.TravelTo(m.now)
}

func (m *objectLockMachine) PutObjectLockConfig(t *rapid.T) {
	def := drawDefaultRetention(t)
	if err := m.inst.Config.PutObjectLockConfiguration(m.ctx(), m.inst.Bucket, storage.ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: def,
	}); err != nil {
		t.Fatalf("PutObjectLockConfiguration(%+v): %v", def, err)
	}
	m.defaultRet = storage.CloneObjectLockDefault(def)
}

func drawDefaultRetention(t *rapid.T) *storage.ObjectLockDefaultRetention {
	kind := rapid.IntRange(0, 2).Draw(t, "cfgKind")
	if kind == 0 {
		return nil
	}
	mode := drawLockMode(t, "mode")
	if kind == 1 {
		return &storage.ObjectLockDefaultRetention{Mode: mode, Days: rapid.IntRange(1, 30).Draw(t, "days")}
	}
	return &storage.ObjectLockDefaultRetention{Mode: mode, Years: rapid.IntRange(1, 2).Draw(t, "years")}
}

func drawLockMode(t *rapid.T, label string) storage.LockMode {
	return rapid.SampledFrom([]storage.LockMode{
		storage.RetentionModeGovernance,
		storage.RetentionModeCompliance,
	}).Draw(t, label)
}

func drawLegalHold(t *rapid.T, label string) storage.LegalHoldStatus {
	return rapid.SampledFrom([]storage.LegalHoldStatus{
		"",
		storage.LegalHoldOn,
		storage.LegalHoldOff,
	}).Draw(t, label)
}

func (m *objectLockMachine) PutObject(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	payload := rapid.SampledFrom(m.pool).Draw(t, "payload")
	ret, isPast := drawWriteRetention(t, m.now)
	lh := drawLegalHold(t, "legalHold")

	obj, err := m.inst.Backend.PutObject(m.ctx(), storage.PutObjectInput{
		Bucket:        m.inst.Bucket,
		Key:           key,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
		Retention:     ret,
		LegalHold:     lh,
	})
	if isPast {
		AssertErrIs(t, err, storage.ErrInvalidRetentionDate, "PutObject past RetainUntilDate")
		return
	}
	if err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}
	m.history[key] = append([]modelLockEntry{{
		versionID: obj.VersionID,
		size:      int64(len(payload)),
		retention: storage.ResolveWriteRetention(m.defaultRet, ret, m.now),
		legalHold: lh,
	}}, m.history[key]...)
}

func drawWriteRetention(t *rapid.T, now time.Time) (*storage.ObjectRetention, bool) {
	switch rapid.IntRange(0, 3).Draw(t, "retKind") {
	case 1:
		return &storage.ObjectRetention{
			Mode:            storage.RetentionModeGovernance,
			RetainUntilDate: now.Add(time.Duration(rapid.IntRange(1, 48).Draw(t, "govHours")) * time.Hour),
		}, false
	case 2:
		return &storage.ObjectRetention{
			Mode:            storage.RetentionModeCompliance,
			RetainUntilDate: now.Add(time.Duration(rapid.IntRange(1, 48).Draw(t, "compHours")) * time.Hour),
		}, false
	case 3:
		return &storage.ObjectRetention{
			Mode:            storage.RetentionModeGovernance,
			RetainUntilDate: now.Add(-time.Hour),
		}, true
	default:
		return nil, false
	}
}

func (m *objectLockMachine) CopyObject(t *rapid.T) {
	srcKey := rapid.SampledFrom(objectLockPropKeys).Draw(t, "srcKey")
	dstKey := rapid.SampledFrom(objectLockPropKeys).Draw(t, "dstKey")
	versions := m.history[srcKey]
	if len(versions) == 0 {
		return
	}
	target := versions[rapid.IntRange(0, len(versions)-1).Draw(t, "srcIdx")]

	var ret *storage.ObjectRetention
	if rapid.Bool().Draw(t, "explicitRet") {
		ret = &storage.ObjectRetention{
			Mode:            drawLockMode(t, "copyMode"),
			RetainUntilDate: m.now.Add(24 * time.Hour),
		}
	}
	lh := drawLegalHold(t, "copyLH")

	obj, err := m.inst.Backend.CopyObject(m.ctx(), storage.CopyObjectInput{
		SourceBucket:    m.inst.Bucket,
		SourceKey:       srcKey,
		SourceVersionID: target.versionID,
		DestBucket:      m.inst.Bucket,
		DestKey:         dstKey,
		Retention:       ret,
		LegalHold:       lh,
	})
	if target.isDeleteMarker {
		AssertErrIs(t, err, storage.ErrDeleteMarker, "CopyObject from DM")
		return
	}
	if err != nil {
		t.Fatalf("CopyObject: %v", err)
	}
	m.history[dstKey] = append([]modelLockEntry{{
		versionID: obj.VersionID,
		size:      target.size,
		retention: storage.ResolveWriteRetention(m.defaultRet, ret, m.now),
		legalHold: lh,
	}}, m.history[dstKey]...)
}

func (m *objectLockMachine) PutObjectRetention(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := &versions[idx]
	bypass := rapid.Bool().Draw(t, "bypass")
	next := drawNextRetention(t, m.now, target.retention)

	err := m.inst.Lock.PutObjectRetention(m.ctx(), storage.PutObjectRetentionInput{
		Bucket:                    m.inst.Bucket,
		Key:                       key,
		VersionID:                 target.versionID,
		Retention:                 next,
		BypassGovernanceRetention: bypass,
	})
	if target.isDeleteMarker {
		assertLockDeleteMarker405(t, err, "PutObjectRetention")
		return
	}

	wantNext, wantErr := storage.ValidateRetentionTransition(target.retention, next, bypass, m.now)
	if wantErr != nil {
		assertRetentionTransitionErr(t, err, wantErr)
		return
	}
	if err != nil {
		t.Fatalf("PutObjectRetention(%s@%s): %v", key, target.versionID, err)
	}
	assertComplianceMonotonic(t, target.retention, wantNext, m.now)
	target.retention = wantNext
}

func drawNextRetention(t *rapid.T, now time.Time, cur *storage.ObjectRetention) *storage.ObjectRetention {
	switch rapid.IntRange(0, 4).Draw(t, "retAction") {
	case 0:
		return nil
	case 1:
		return &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: now.Add(-time.Hour)}
	case 2:
		return &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: now.Add(6 * time.Hour)}
	case 3:
		return &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: now.Add(12 * time.Hour)}
	default:
		base := now
		if cur != nil && cur.RetainUntilDate.After(base) {
			base = cur.RetainUntilDate
		}
		return &storage.ObjectRetention{Mode: drawLockMode(t, "extMode"), RetainUntilDate: base.Add(24 * time.Hour)}
	}
}

func assertLockDeleteMarker405(t *rapid.T, err error, op string) {
	t.Helper()
	var dmErr *storage.DeleteMarkerError
	if !errors.As(err, &dmErr) || !dmErr.MethodNotAllowed {
		t.Fatalf("%s(DM) err = %v, want DeleteMarkerError{MethodNotAllowed:true}", op, err)
	}
}

func assertRetentionTransitionErr(t *rapid.T, err, wantErr error) {
	t.Helper()
	if err == nil {
		t.Fatalf("PutObjectRetention succeeded, want err %v", wantErr)
	}
	if errors.Is(wantErr, storage.ErrObjectLocked) && !errors.Is(err, storage.ErrObjectLocked) {
		t.Fatalf("PutObjectRetention err = %v, want ErrObjectLocked", err)
	}
	if errors.Is(wantErr, storage.ErrInvalidRetentionDate) && !errors.Is(err, storage.ErrInvalidRetentionDate) {
		t.Fatalf("PutObjectRetention err = %v, want ErrInvalidRetentionDate", err)
	}
}

func assertComplianceMonotonic(t *rapid.T, prev, next *storage.ObjectRetention, now time.Time) {
	t.Helper()
	if prev == nil || prev.Mode != storage.RetentionModeCompliance || !prev.RetainUntilDate.After(now) {
		return
	}
	if next == nil || next.Mode != storage.RetentionModeCompliance || next.RetainUntilDate.Before(prev.RetainUntilDate) {
		t.Fatalf("COMPLIANCE WORM violation: %+v -> %+v at %v", prev, next, now)
	}
}

func (m *objectLockMachine) PutObjectLegalHold(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := &versions[idx]
	status := rapid.SampledFrom([]storage.LegalHoldStatus{storage.LegalHoldOn, storage.LegalHoldOff}).Draw(t, "status")

	err := m.inst.Lock.PutObjectLegalHold(m.ctx(), storage.PutObjectLegalHoldInput{
		Bucket:    m.inst.Bucket,
		Key:       key,
		VersionID: target.versionID,
		Status:    status,
	})
	if target.isDeleteMarker {
		assertLockDeleteMarker405(t, err, "PutObjectLegalHold")
		return
	}
	if err != nil {
		t.Fatalf("PutObjectLegalHold: %v", err)
	}
	target.legalHold = status
}

func (m *objectLockMachine) DeleteUnversioned(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	out, err := m.inst.Backend.DeleteObject(m.ctx(), storage.DeleteObjectInput{
		Bucket: m.inst.Bucket,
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

func (m *objectLockMachine) DeleteByVersion(t *rapid.T) {
	key := rapid.SampledFrom(objectLockPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := versions[idx]
	bypass := rapid.Bool().Draw(t, "bypass")

	out, err := m.inst.Backend.DeleteObject(m.ctx(), storage.DeleteObjectInput{
		Bucket:                    m.inst.Bucket,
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
		AssertErrIs(t, err, storage.ErrObjectLocked, "DeleteObject locked")
		return
	}
	if err != nil {
		t.Fatalf("DeleteObject(%s@%s, bypass=%v): %v", key, target.versionID, bypass, err)
	}
	if !out.Deleted || out.VersionID != target.versionID || out.DeleteMarker != target.isDeleteMarker {
		t.Fatalf("DeleteObject(%s@%s) = %+v, want Deleted=true", key, target.versionID, out)
	}
	m.history[key] = slices.Delete(versions, idx, idx+1)
	if len(m.history[key]) == 0 {
		delete(m.history, key)
	}
}

func (m *objectLockMachine) Check(t *rapid.T) {
	m.checkFast(t)
	m.checkSteps++
	if m.checkSteps%RapidFullCheckInterval == 0 {
		m.checkFullBody(t)
	}
}

func (m *objectLockMachine) checkFast(t *rapid.T) {
	var wantCount, wantBytes int64
	for _, key := range objectLockPropKeys {
		for _, v := range m.history[key] {
			wantCount++
			wantBytes += v.size
		}
	}
	bkt, err := m.inst.Backend.GetBucket(m.ctx(), m.inst.Bucket)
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

func (m *objectLockMachine) checkFull(t *rapid.T) {
	m.checkFast(t)
	m.checkFullBody(t)
}

func (m *objectLockMachine) checkFullBody(t *rapid.T) {
	cfg, err := m.inst.Config.GetObjectLockConfiguration(m.ctx(), m.inst.Bucket)
	if err != nil {
		t.Fatalf("GetObjectLockConfiguration: %v", err)
	}
	if !cfg.Enabled {
		t.Fatal("ObjectLockConfig.Enabled became false")
	}
	for _, key := range objectLockPropKeys {
		for _, v := range m.history[key] {
			if !v.isDeleteMarker {
				m.verifyVersionLockState(t, key, v)
			}
		}
	}
}

func (m *objectLockMachine) verifyVersionLockState(t *rapid.T, key string, v modelLockEntry) {
	gotRet, retErr := m.inst.Lock.GetObjectRetention(m.ctx(), storage.GetObjectRetentionInput{
		Bucket:    m.inst.Bucket,
		Key:       key,
		VersionID: v.versionID,
	})
	if v.retention == nil {
		AssertErrIs(t, retErr, storage.ErrNoSuchObjectLockConfiguration, "GetObjectRetention unset")
	} else if retErr != nil || gotRet.Mode != v.retention.Mode || !gotRet.RetainUntilDate.Equal(v.retention.RetainUntilDate) {
		t.Fatalf("GetObjectRetention(%s@%s) = (%+v, %v), want %+v", key, v.versionID, gotRet, retErr, v.retention)
	}

	gotLH, lhErr := m.inst.Lock.GetObjectLegalHold(m.ctx(), storage.GetObjectLegalHoldInput{
		Bucket:    m.inst.Bucket,
		Key:       key,
		VersionID: v.versionID,
	})
	if v.legalHold == "" {
		AssertErrIs(t, lhErr, storage.ErrNoSuchObjectLockConfiguration, "GetObjectLegalHold unset")
	} else if lhErr != nil || gotLH.Status != v.legalHold {
		t.Fatalf("GetObjectLegalHold(%s@%s) = (%+v, %v), want %q", key, v.versionID, gotLH, lhErr, v.legalHold)
	}
}
