package storagetest

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
)

// VersionEntry is a single entry in the versioning state-machine reference history.
type VersionEntry struct {
	VersionID      string
	IsDeleteMarker bool
	Data           []byte
}

// VersioningModel exposes the reference version history to backend-specific checkers.
type VersioningModel struct {
	Bucket  string
	Status  storage.VersioningStatus
	History map[string][]VersionEntry // key -> newest-first entries
}

// VersioningInstance is created fresh for each rapid iteration.
type VersioningInstance struct {
	Ctx       context.Context
	Backend   storage.CoreBackend
	Config    storage.BucketConfigBackend
	Bucket    string
	CheckFull func(t *rapid.T, model *VersioningModel)
}

// VersioningHooks configures RunVersioningStateMachine for a backend.
type VersioningHooks struct {
	Kind        storage.StorageType
	NewInstance func(t *rapid.T, iter int) VersioningInstance
}

var versionPropKeys = []string{"a", "b", "dir/x", "dir/y", "z"}

// RunVersioningStateMachine executes the unified rapid versioning state machine
// across Unversioned/Enabled/Suspended transitions, CopyObject, DeleteObject,
// GetObject, ListObjectsV2, and paginated ListObjectVersions.
func RunVersioningStateMachine(t *testing.T, hooks VersioningHooks) {
	t.Helper()
	var iter int
	rapid.Check(t, func(rt *rapid.T) {
		iter++
		m := newVersioningMachine(rt, hooks, iter)
		rt.Repeat(rapid.StateMachineActions(m))
		m.checkFull(rt)
	})
}

type versioningMachine struct {
	inst       VersioningInstance
	model      *VersioningModel
	pool       [][]byte
	checkSteps int
}

func newVersioningMachine(t *rapid.T, hooks VersioningHooks, iter int) *versioningMachine {
	inst := hooks.NewInstance(t, iter)
	if inst.Bucket == "" {
		inst.Bucket = "ver-prop"
	}
	if _, err := inst.Backend.CreateBucket(inst.Ctx, storage.CreateBucketInput{
		Name:        inst.Bucket,
		StorageType: hooks.Kind,
	}); err != nil {
		t.Fatalf("CreateBucket(%s): %v", inst.Bucket, err)
	}
	return &versioningMachine{
		inst: inst,
		model: &VersioningModel{
			Bucket:  inst.Bucket,
			Status:  storage.VersioningUnversioned,
			History: make(map[string][]VersionEntry),
		},
		pool: [][]byte{
			{},
			[]byte("alpha"),
			[]byte("beta-shared-blob"),
			[]byte("gamma-longer-payload-123456"),
		},
	}
}

func (m *versioningMachine) SetVersioning(t *rapid.T) {
	next := rapid.SampledFrom([]storage.VersioningStatus{
		storage.VersioningEnabled,
		storage.VersioningSuspended,
	}).Draw(t, "status")
	if err := m.inst.Config.SetBucketVersioning(m.inst.Ctx, m.model.Bucket, next); err != nil {
		t.Fatalf("SetBucketVersioning(%s): %v", next, err)
	}
	m.model.Status = next
}

func (m *versioningMachine) PutObject(t *rapid.T) {
	key := rapid.SampledFrom(versionPropKeys).Draw(t, "key")
	payload := rapid.SampledFrom(m.pool).Draw(t, "payload")

	obj, err := m.inst.Backend.PutObject(m.inst.Ctx, storage.PutObjectInput{
		Bucket:        m.model.Bucket,
		Key:           key,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}
	m.recordWrite(t, key, obj.VersionID, payload)
}

func (m *versioningMachine) CopyObject(t *rapid.T) {
	srcKey := rapid.SampledFrom(versionPropKeys).Draw(t, "srcKey")
	dstKey := rapid.SampledFrom(versionPropKeys).Draw(t, "dstKey")
	versions := m.model.History[srcKey]
	if len(versions) == 0 {
		return
	}

	target, srcVerID := pickCopyTarget(t, versions)
	obj, err := m.inst.Backend.CopyObject(m.inst.Ctx, storage.CopyObjectInput{
		SourceBucket:    m.model.Bucket,
		SourceKey:       srcKey,
		SourceVersionID: srcVerID,
		DestBucket:      m.model.Bucket,
		DestKey:         dstKey,
	})
	if target.IsDeleteMarker {
		AssertErrIs(t, err, storage.ErrDeleteMarker, "CopyObject from delete marker")
		return
	}
	if err != nil {
		t.Fatalf("CopyObject(%s@%s -> %s): %v", srcKey, srcVerID, dstKey, err)
	}
	if m.model.Status != storage.VersioningUnversioned && obj.CopySourceVersionID != target.VersionID {
		t.Fatalf("CopySourceVersionID = %q, want %q", obj.CopySourceVersionID, target.VersionID)
	}
	m.recordWrite(t, dstKey, obj.VersionID, target.Data)
}

func pickCopyTarget(t *rapid.T, versions []VersionEntry) (VersionEntry, string) {
	if rapid.Bool().Draw(t, "explicitVer") {
		idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
		return versions[idx], versions[idx].VersionID
	}
	return versions[0], ""
}

func (m *versioningMachine) recordWrite(t *rapid.T, key, versionID string, payload []byte) {
	entry := VersionEntry{VersionID: versionID, Data: slices.Clone(payload)}
	switch m.model.Status {
	case storage.VersioningEnabled:
		if versionID == "" || versionID == storage.NullVersionID {
			t.Fatalf("enabled write got invalid VersionID %q", versionID)
		}
		m.model.History[key] = append([]VersionEntry{entry}, m.model.History[key]...)
	case storage.VersioningSuspended:
		if versionID != storage.NullVersionID {
			t.Fatalf("suspended write got VersionID %q, want null", versionID)
		}
		cur := dropNullVersion(m.model.History[key])
		m.model.History[key] = append([]VersionEntry{entry}, cur...)
	case storage.VersioningUnversioned:
		if versionID != storage.NullVersionID {
			t.Fatalf("unversioned write got VersionID %q, want null", versionID)
		}
		m.model.History[key] = []VersionEntry{entry}
	}
}

func dropNullVersion(entries []VersionEntry) []VersionEntry {
	return slices.DeleteFunc(slices.Clone(entries), func(e VersionEntry) bool {
		return e.VersionID == storage.NullVersionID
	})
}

func (m *versioningMachine) DeleteUnversioned(t *rapid.T) {
	key := rapid.SampledFrom(versionPropKeys).Draw(t, "key")
	out, err := m.inst.Backend.DeleteObject(m.inst.Ctx, storage.DeleteObjectInput{
		Bucket: m.model.Bucket,
		Key:    key,
	})
	if err != nil {
		t.Fatalf("DeleteObject(%s): %v", key, err)
	}

	switch m.model.Status {
	case storage.VersioningEnabled:
		if !out.DeleteMarker || out.VersionID == "" || out.VersionID == storage.NullVersionID {
			t.Fatalf("enabled delete = %+v, want DeleteMarker with unique VersionID", out)
		}
		m.model.History[key] = append([]VersionEntry{{VersionID: out.VersionID, IsDeleteMarker: true}}, m.model.History[key]...)
	case storage.VersioningSuspended:
		if !out.DeleteMarker || out.VersionID != storage.NullVersionID {
			t.Fatalf("suspended delete = %+v, want null DeleteMarker", out)
		}
		cur := dropNullVersion(m.model.History[key])
		m.model.History[key] = append([]VersionEntry{{VersionID: storage.NullVersionID, IsDeleteMarker: true}}, cur...)
	case storage.VersioningUnversioned:
		if out.DeleteMarker {
			t.Fatalf("unversioned delete returned DeleteMarker=true")
		}
		delete(m.model.History, key)
	}
}

func (m *versioningMachine) DeleteVersion(t *rapid.T) {
	key := rapid.SampledFrom(versionPropKeys).Draw(t, "key")
	versions := m.model.History[key]
	if len(versions) == 0 {
		out, err := m.inst.Backend.DeleteObject(m.inst.Ctx, storage.DeleteObjectInput{
			Bucket:    m.model.Bucket,
			Key:       key,
			VersionID: "missing-ver",
		})
		if err != nil || out.Deleted {
			t.Fatalf("DeleteVersion(missing) = %+v, err=%v", out, err)
		}
		return
	}

	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := versions[idx]
	out, err := m.inst.Backend.DeleteObject(m.inst.Ctx, storage.DeleteObjectInput{
		Bucket:    m.model.Bucket,
		Key:       key,
		VersionID: target.VersionID,
	})
	if err != nil {
		t.Fatalf("DeleteVersion(%s@%s): %v", key, target.VersionID, err)
	}
	if !out.Deleted || out.VersionID != target.VersionID || out.DeleteMarker != target.IsDeleteMarker {
		t.Fatalf("DeleteVersion(%s@%s) = %+v, want deleted=true dm=%v", key, target.VersionID, out, target.IsDeleteMarker)
	}
	next := slices.Delete(slices.Clone(versions), idx, idx+1)
	if len(next) == 0 {
		delete(m.model.History, key)
	} else {
		m.model.History[key] = next
	}
}

func (m *versioningMachine) GetAndVerify(t *rapid.T) {
	key := rapid.SampledFrom(versionPropKeys).Draw(t, "key")
	versions := m.model.History[key]
	m.verifyUnversionedGet(t, key, versions)
	if len(versions) > 0 {
		idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
		m.verifyExplicitVersionGet(t, key, versions[idx], idx == 0)
	}
}

func (m *versioningMachine) verifyUnversionedGet(t *rapid.T, key string, versions []VersionEntry) {
	got, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{Bucket: m.model.Bucket, Key: key})
	switch {
	case len(versions) == 0:
		if !errors.Is(err, storage.ErrNoSuchKey) || errors.Is(err, storage.ErrDeleteMarker) {
			t.Fatalf("GetObject(%s) empty err = %v, want plain ErrNoSuchKey", key, err)
		}
	case versions[0].IsDeleteMarker:
		assertDeleteMarkerErr(t, err, storage.ErrNoSuchKey, versions[0].VersionID, false)
	default:
		if err != nil {
			t.Fatalf("GetObject(%s): %v", key, err)
		}
		body := readRapidBody(t, got.Body)
		if !bytes.Equal(body, versions[0].Data) || got.Object.VersionID != versions[0].VersionID {
			t.Fatalf("GetObject(%s) mismatch: ver=%q want %q", key, got.Object.VersionID, versions[0].VersionID)
		}
	}
}

func (m *versioningMachine) verifyExplicitVersionGet(t *rapid.T, key string, target VersionEntry, isLatest bool) {
	got, err := m.inst.Backend.GetObject(m.inst.Ctx, storage.GetObjectInput{
		Bucket:    m.model.Bucket,
		Key:       key,
		VersionID: target.VersionID,
	})
	if target.IsDeleteMarker {
		assertDeleteMarkerErr(t, err, storage.ErrMethodNotAllowed, target.VersionID, true)
		return
	}
	if err != nil {
		t.Fatalf("GetObject(%s@%s): %v", key, target.VersionID, err)
	}
	body := readRapidBody(t, got.Body)
	if !bytes.Equal(body, target.Data) || got.Object.IsLatest != isLatest {
		t.Fatalf("GetObject(%s@%s) mismatch: latest=%v want %v", key, target.VersionID, got.Object.IsLatest, isLatest)
	}
	if isLatest != (got.Object.NoncurrentSince == nil) {
		t.Fatalf("GetObject(%s@%s) NoncurrentSince=%v inconsistent with isLatest=%v", key, target.VersionID, got.Object.NoncurrentSince, isLatest)
	}
}

func assertDeleteMarkerErr(t *rapid.T, err, wantSentinel error, wantVerID string, wantMethodNotAllowed bool) {
	t.Helper()
	var dmErr *storage.DeleteMarkerError
	if !errors.As(err, &dmErr) || !errors.Is(err, wantSentinel) ||
		dmErr.VersionID != wantVerID || dmErr.MethodNotAllowed != wantMethodNotAllowed {
		t.Fatalf("err = %v, want DeleteMarkerError(ver=%q, 405=%v, sentinel=%v)", err, wantVerID, wantMethodNotAllowed, wantSentinel)
	}
}

func (m *versioningMachine) Check(t *rapid.T) {
	m.checkFast(t)
	m.checkSteps++
	if m.checkSteps%RapidFullCheckInterval == 0 {
		m.checkFullBody(t)
	}
}

func (m *versioningMachine) checkFast(t *rapid.T) {
	bkt, err := m.inst.Backend.GetBucket(m.inst.Ctx, m.model.Bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	var wantBytes, wantCount int64
	for _, vers := range m.model.History {
		for _, v := range vers {
			wantCount++
			if !v.IsDeleteMarker {
				wantBytes += int64(len(v.Data))
			}
		}
	}
	if bkt.LogicalBytes != wantBytes || bkt.ObjectCount != wantCount {
		t.Fatalf("quota mismatch: got (%dB, %d objs), want (%dB, %d objs)", bkt.LogicalBytes, bkt.ObjectCount, wantBytes, wantCount)
	}
}

func (m *versioningMachine) checkFull(t *rapid.T) {
	m.checkFast(t)
	m.checkFullBody(t)
}

func (m *versioningMachine) checkFullBody(t *rapid.T) {
	wantLive, wantEntries := expectedVersionListings(m.model.History)
	m.verifyLiveKeys(t, wantLive)
	m.verifyPaginatedVersions(t, wantEntries)
	if m.inst.CheckFull != nil {
		m.inst.CheckFull(t, m.model)
	}
}

func expectedVersionListings(history map[string][]VersionEntry) ([]string, []string) {
	var wantLive, wantEntries []string
	for _, k := range slices.Sorted(maps.Keys(history)) {
		vers := history[k]
		if len(vers) > 0 && !vers[0].IsDeleteMarker {
			wantLive = append(wantLive, k)
		}
		for idx, v := range vers {
			kind := "V:"
			if v.IsDeleteMarker {
				kind = "D:"
			}
			wantEntries = append(wantEntries, kind+k+":"+v.VersionID+":"+boolBit(idx == 0))
		}
	}
	return wantLive, wantEntries
}

func (m *versioningMachine) verifyLiveKeys(t *rapid.T, wantLive []string) {
	lv2, err := m.inst.Backend.ListObjectsV2(m.inst.Ctx, storage.ListObjectsInput{Bucket: m.model.Bucket})
	if err != nil {
		t.Fatalf("ListObjectsV2: %v", err)
	}
	gotLive := make([]string, 0, len(lv2.Contents))
	for _, o := range lv2.Contents {
		gotLive = append(gotLive, o.Key)
	}
	if !slices.Equal(gotLive, wantLive) {
		t.Fatalf("ListObjectsV2 keys = %v, want %v", gotLive, wantLive)
	}
}

func (m *versioningMachine) verifyPaginatedVersions(t *rapid.T, wantEntries []string) {
	two := 2
	var gotEntries []string
	keyMarker, verMarker := "", ""
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("ListObjectVersions pagination loop")
		}
		out, err := m.inst.Backend.ListObjectVersions(m.inst.Ctx, storage.ListObjectVersionsInput{
			Bucket:          m.model.Bucket,
			KeyMarker:       keyMarker,
			VersionIDMarker: verMarker,
			MaxKeys:         &two,
		})
		if err != nil {
			t.Fatalf("ListObjectVersions: %v", err)
		}
		for _, v := range out.Versions {
			gotEntries = append(gotEntries, "V:"+v.Key+":"+v.VersionID+":"+boolBit(v.IsLatest))
		}
		for _, dm := range out.DeleteMarkers {
			gotEntries = append(gotEntries, "D:"+dm.Key+":"+dm.VersionID+":"+boolBit(dm.IsLatest))
		}
		if !out.IsTruncated {
			break
		}
		keyMarker, verMarker = out.NextKeyMarker, out.NextVersionIDMarker
	}
	slices.Sort(gotEntries)
	wantSorted := slices.Clone(wantEntries)
	slices.Sort(wantSorted)
	if !slices.Equal(gotEntries, wantSorted) {
		t.Fatalf("ListObjectVersions mismatch:\n got: %v\nwant: %v", gotEntries, wantSorted)
	}
}

func boolBit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
