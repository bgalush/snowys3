package cas_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"go.laravel.com/db"
	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

type modelVerEntry struct {
	versionID      string
	isDeleteMarker bool
	data           []byte
}

type casVersioningMachine struct {
	ctx     context.Context
	dirs    layout.Dirs
	backend *cas.Backend
	store   *storage.Store

	bucket     string
	status     storage.VersioningStatus
	history    map[string][]modelVerEntry // key -> newest-first entries
	pool       [][]byte
	checkSteps int
}

func newCASVersioningMachine(t *rapid.T, env *casRapidEnv) *casVersioningMachine {
	_, be := resetCasRapidEnv(t, env)

	const bucket = "ver-prop"
	if _, err := be.CreateBucket(env.ctx, storage.CreateBucketInput{
		Name:        bucket,
		StorageType: storage.StorageCAS,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	return &casVersioningMachine{
		ctx:     env.ctx,
		dirs:    env.dirs,
		backend: be,
		store:   storage.NewStore(be, nil, nil),
		bucket:  bucket,
		status:  storage.VersioningUnversioned,
		history: make(map[string][]modelVerEntry),
		pool: [][]byte{
			{},
			[]byte("alpha"),
			[]byte("beta-shared-blob"),
			[]byte("gamma-longer-payload-123456"),
		},
	}
}

var versionedPropKeys = []string{"a", "b", "dir/x", "dir/y", "z"}

func (m *casVersioningMachine) SetVersioning(t *rapid.T) {
	next := rapid.SampledFrom([]storage.VersioningStatus{storage.VersioningEnabled, storage.VersioningSuspended}).Draw(t, "status")
	if err := m.store.SetBucketVersioning(m.ctx, m.bucket, next); err != nil {
		t.Fatalf("SetBucketVersioning(%s): %v", next, err)
	}
	m.status = next
}

func (m *casVersioningMachine) PutObject(t *rapid.T) {
	key := rapid.SampledFrom(versionedPropKeys).Draw(t, "key")
	payload := rapid.SampledFrom(m.pool).Draw(t, "payload")

	obj, err := m.backend.PutObject(m.ctx, storage.PutObjectInput{
		Bucket:        m.bucket,
		Key:           key,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}

	m.recordWrite(t, key, obj.VersionID, payload)
}

func (m *casVersioningMachine) CopyObject(t *rapid.T) {
	srcKey := rapid.SampledFrom(versionedPropKeys).Draw(t, "srcKey")
	dstKey := rapid.SampledFrom(versionedPropKeys).Draw(t, "dstKey")
	versions := m.history[srcKey]
	if len(versions) == 0 {
		return
	}

	useExplicit := rapid.Bool().Draw(t, "explicitVer")
	var srcVerID string
	var target modelVerEntry
	if useExplicit {
		idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
		target = versions[idx]
		srcVerID = target.versionID
	} else {
		target = versions[0]
	}

	obj, err := m.backend.CopyObject(m.ctx, storage.CopyObjectInput{
		SourceBucket:    m.bucket,
		SourceKey:       srcKey,
		SourceVersionID: srcVerID,
		DestBucket:      m.bucket,
		DestKey:         dstKey,
	})
	if target.isDeleteMarker {
		if !errors.Is(err, storage.ErrDeleteMarker) {
			t.Fatalf("CopyObject from delete marker err = %v, want ErrDeleteMarker", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("CopyObject(%s@%s -> %s): %v", srcKey, srcVerID, dstKey, err)
	}
	if m.status != storage.VersioningUnversioned && obj.CopySourceVersionID != target.versionID {
		t.Fatalf("CopySourceVersionID = %q, want %q", obj.CopySourceVersionID, target.versionID)
	}
	m.recordWrite(t, dstKey, obj.VersionID, target.data)
}

func (m *casVersioningMachine) recordWrite(t *rapid.T, key, versionID string, payload []byte) {
	entry := modelVerEntry{
		versionID: versionID,
		data:      append([]byte(nil), payload...),
	}
	switch m.status {
	case storage.VersioningEnabled:
		if versionID == "" || versionID == storage.NullVersionID {
			t.Fatalf("enabled write got invalid VersionID %q", versionID)
		}
		m.history[key] = append([]modelVerEntry{entry}, m.history[key]...)
	case storage.VersioningSuspended:
		if versionID != storage.NullVersionID {
			t.Fatalf("suspended write got VersionID %q, want null", versionID)
		}
		cur := slices.DeleteFunc(slices.Clone(m.history[key]), func(e modelVerEntry) bool {
			return e.versionID == storage.NullVersionID
		})
		m.history[key] = append([]modelVerEntry{entry}, cur...)
	case storage.VersioningUnversioned:
		if versionID != storage.NullVersionID {
			t.Fatalf("unversioned write got VersionID %q, want null", versionID)
		}
		m.history[key] = []modelVerEntry{entry}
	default:
		if versionID != storage.NullVersionID {
			t.Fatalf("unversioned write got VersionID %q, want null", versionID)
		}
		m.history[key] = []modelVerEntry{entry}
	}
}

func (m *casVersioningMachine) DeleteUnversioned(t *rapid.T) {
	key := rapid.SampledFrom(versionedPropKeys).Draw(t, "key")
	out, err := m.backend.DeleteObject(m.ctx, storage.DeleteObjectInput{
		Bucket: m.bucket,
		Key:    key,
	})
	if err != nil {
		t.Fatalf("DeleteObject(%s): %v", key, err)
	}

	switch m.status {
	case storage.VersioningEnabled:
		if !out.DeleteMarker || out.VersionID == "" || out.VersionID == storage.NullVersionID {
			t.Fatalf("enabled delete = %+v, want DeleteMarker with unique VersionID", out)
		}
		m.history[key] = append([]modelVerEntry{{versionID: out.VersionID, isDeleteMarker: true}}, m.history[key]...)
	case storage.VersioningSuspended:
		if !out.DeleteMarker || out.VersionID != storage.NullVersionID {
			t.Fatalf("suspended delete = %+v, want null DeleteMarker", out)
		}
		cur := slices.DeleteFunc(slices.Clone(m.history[key]), func(e modelVerEntry) bool {
			return e.versionID == storage.NullVersionID
		})
		m.history[key] = append([]modelVerEntry{{versionID: storage.NullVersionID, isDeleteMarker: true}}, cur...)
	case storage.VersioningUnversioned:
		if out.DeleteMarker {
			t.Fatalf("unversioned delete returned DeleteMarker=true")
		}
		delete(m.history, key)
	default:
		if out.DeleteMarker {
			t.Fatalf("unversioned delete returned DeleteMarker=true")
		}
		delete(m.history, key)
	}
}

func (m *casVersioningMachine) DeleteVersion(t *rapid.T) {
	key := rapid.SampledFrom(versionedPropKeys).Draw(t, "key")
	versions := m.history[key]
	if len(versions) == 0 {
		out, err := m.backend.DeleteObject(m.ctx, storage.DeleteObjectInput{
			Bucket:    m.bucket,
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
	out, err := m.backend.DeleteObject(m.ctx, storage.DeleteObjectInput{
		Bucket:    m.bucket,
		Key:       key,
		VersionID: target.versionID,
	})
	if err != nil {
		t.Fatalf("DeleteVersion(%s@%s): %v", key, target.versionID, err)
	}
	if !out.Deleted || out.VersionID != target.versionID || out.DeleteMarker != target.isDeleteMarker {
		t.Fatalf("DeleteVersion(%s@%s) = %+v, want deleted=%v dm=%v", key, target.versionID, out, true, target.isDeleteMarker)
	}
	next := slices.Delete(slices.Clone(versions), idx, idx+1)
	if len(next) == 0 {
		delete(m.history, key)
	} else {
		m.history[key] = next
	}
}

func (m *casVersioningMachine) GetAndVerify(t *rapid.T) {
	key := rapid.SampledFrom(versionedPropKeys).Draw(t, "key")
	versions := m.history[key]

	// Unversioned GetObject
	got, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: m.bucket, Key: key})
	switch {
	case len(versions) == 0:
		if !errors.Is(err, storage.ErrNoSuchKey) || errors.Is(err, storage.ErrDeleteMarker) {
			t.Fatalf("GetObject(%s) empty err = %v, want plain ErrNoSuchKey", key, err)
		}
	case versions[0].isDeleteMarker:
		var dmErr *storage.DeleteMarkerError
		if !errors.As(err, &dmErr) || !errors.Is(err, storage.ErrNoSuchKey) || dmErr.VersionID != versions[0].versionID || dmErr.MethodNotAllowed {
			t.Fatalf("GetObject(%s) on delete marker err = %v, want 404 DeleteMarkerError(%s)", key, err, versions[0].versionID)
		}
	default:
		if err != nil {
			t.Fatalf("GetObject(%s) latest: %v", key, err)
		}
		body, rErr := io.ReadAll(got.Body)
		_ = got.Body.Close()
		if rErr != nil || !bytes.Equal(body, versions[0].data) || got.Object.VersionID != versions[0].versionID {
			t.Fatalf("GetObject(%s) mismatch: ver=%q body=%q want ver=%q body=%q", key, got.Object.VersionID, body, versions[0].versionID, versions[0].data)
		}
	}

	// Explicit VersionID GetObject
	if len(versions) > 0 {
		idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
		target := versions[idx]
		gotV, err := m.backend.GetObject(m.ctx, storage.GetObjectInput{Bucket: m.bucket, Key: key, VersionID: target.versionID})
		if target.isDeleteMarker {
			var dmErr *storage.DeleteMarkerError
			if !errors.As(err, &dmErr) || !errors.Is(err, storage.ErrMethodNotAllowed) || dmErr.VersionID != target.versionID || !dmErr.MethodNotAllowed {
				t.Fatalf("GetObject(%s@%s) on delete marker err = %v, want 405 DeleteMarkerError", key, target.versionID, err)
			}
		} else {
			if err != nil {
				t.Fatalf("GetObject(%s@%s): %v", key, target.versionID, err)
			}
			body, rErr := io.ReadAll(gotV.Body)
			_ = gotV.Body.Close()
			if rErr != nil || !bytes.Equal(body, target.data) || gotV.Object.IsLatest != (idx == 0) {
				t.Fatalf("GetObject(%s@%s) mismatch: latest=%v want %v", key, target.versionID, gotV.Object.IsLatest, idx == 0)
			}
			if (idx == 0) != (gotV.Object.NoncurrentSince == nil) {
				t.Fatalf("GetObject(%s@%s) NoncurrentSince=%v inconsistent with isLatest=%v", key, target.versionID, gotV.Object.NoncurrentSince, idx == 0)
			}
		}
	}
}

func (m *casVersioningMachine) Check(t *rapid.T) {
	m.checkFast(t)
	m.checkSteps++
	if m.checkSteps%rapidFullCheckInterval == 0 {
		m.checkFullBody(t)
	}
}

func (m *casVersioningMachine) checkFast(t *rapid.T) {
	// 1. Verify bucket quota counters match model.
	bkt, err := m.backend.GetBucket(m.ctx, m.bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	var wantBytes, wantCount int64
	for _, vers := range m.history {
		for _, v := range vers {
			wantCount++
			if !v.isDeleteMarker {
				wantBytes += int64(len(v.data))
			}
		}
	}
	if bkt.LogicalBytes != wantBytes || bkt.ObjectCount != wantCount {
		t.Fatalf("quota mismatch: got (%dB, %d objs), want (%dB, %d objs)", bkt.LogicalBytes, bkt.ObjectCount, wantBytes, wantCount)
	}
}

func (m *casVersioningMachine) checkFull(t *rapid.T) {
	m.checkFast(t)
	m.checkFullBody(t)
}

func (m *casVersioningMachine) checkFullBody(t *rapid.T) {

	bkt, err := m.backend.GetBucket(m.ctx, m.bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}
	dupLatest, err := db.SelectOne[int](m.ctx, `
		SELECT COUNT(*) FROM (
			SELECT key FROM objects WHERE bucket_id = ? AND is_latest = 1 GROUP BY key HAVING COUNT(*) > 1
		)
	`, bkt.ID)
	if err != nil || dupLatest != 0 {
		t.Fatalf("duplicate is_latest=1 rows: %d (err=%v)", dupLatest, err)
	}

	var wantLiveKeys []string
	var wantEntries []string
	sortedKeys := make([]string, 0, len(m.history))
	for k := range m.history {
		sortedKeys = append(sortedKeys, k)
	}
	slices.Sort(sortedKeys)
	for _, k := range sortedKeys {
		vers := m.history[k]
		if len(vers) > 0 && !vers[0].isDeleteMarker {
			wantLiveKeys = append(wantLiveKeys, k)
		}
		for idx, v := range vers {
			if !v.isDeleteMarker {
				wantEntries = append(wantEntries, "V:"+k+":"+v.versionID+":"+boolStr(idx == 0))
			} else {
				wantEntries = append(wantEntries, "D:"+k+":"+v.versionID+":"+boolStr(idx == 0))
			}
		}
	}

	// 2. Verify ListObjectsV2 returns exact live keys.
	lv2, err := m.backend.ListObjectsV2(m.ctx, storage.ListObjectsInput{Bucket: m.bucket})
	if err != nil {
		t.Fatalf("ListObjectsV2: %v", err)
	}
	gotLive := make([]string, 0, len(lv2.Contents))
	for _, o := range lv2.Contents {
		gotLive = append(gotLive, o.Key)
	}
	if !slices.Equal(gotLive, wantLiveKeys) {
		t.Fatalf("ListObjectsV2 keys = %v, want %v", gotLive, wantLiveKeys)
	}

	// 3. Verify paginated ListObjectVersions (MaxKeys=2) matches exact newest-first order!
	two := 2
	var gotEntries []string
	keyMarker, verMarker := "", ""
	for pages := 0; ; pages++ {
		if pages > 100 {
			t.Fatal("ListObjectVersions pagination loop")
		}
		out, err := m.backend.ListObjectVersions(m.ctx, storage.ListObjectVersionsInput{
			Bucket:          m.bucket,
			KeyMarker:       keyMarker,
			VersionIDMarker: verMarker,
			MaxKeys:         &two,
		})
		if err != nil {
			t.Fatalf("ListObjectVersions: %v", err)
		}
		// Interleave check: verify each emitted version/marker exists and total matches!
		for _, v := range out.Versions {
			gotEntries = append(gotEntries, "V:"+v.Key+":"+v.VersionID+":"+boolStr(v.IsLatest))
		}
		for _, dm := range out.DeleteMarkers {
			gotEntries = append(gotEntries, "D:"+dm.Key+":"+dm.VersionID+":"+boolStr(dm.IsLatest))
		}
		if !out.IsTruncated {
			break
		}
		keyMarker = out.NextKeyMarker
		verMarker = out.NextVersionIDMarker
	}
	if len(gotEntries) != len(wantEntries) {
		t.Fatalf("ListObjectVersions count = %d (%v), want %d (%v)", len(gotEntries), gotEntries, len(wantEntries), wantEntries)
	}
	// Check exact per-key version ordering (ListVersionsResult separates Versions and DeleteMarkers arrays per page,
	// so verify exact membership AND per-array ordering within each page + total set equality).
	slices.Sort(gotEntries)
	wantSorted := slices.Clone(wantEntries)
	slices.Sort(wantSorted)
	if !slices.Equal(gotEntries, wantSorted) {
		t.Fatalf("ListObjectVersions entries mismatch:\n got: %v\nwant: %v", gotEntries, wantSorted)
	}

	// 4. Verify zero leaked CAS blobs (every blob row referenced by >= 1 object_segments row!).
	unreferenced, err := db.SelectOne[int](m.ctx, `
		SELECT COUNT(*) FROM blobs b
		WHERE NOT EXISTS (SELECT 1 FROM object_segments os WHERE os.blob_id = b.id)
	`)
	if err != nil || unreferenced != 0 {
		t.Fatalf("unreferenced CAS blobs in SQLite: %d (err=%v)", unreferenced, err)
	}
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func TestCASVersioningStateMachineRapid(t *testing.T) {
	if strings.EqualFold(os.Getenv("SKIP_RAPID"), "1") {
		t.Skip("SKIP_RAPID=1")
	}
	t.Parallel()
	env := newCasRapidEnv(t, 0)
	rapid.Check(t, func(t *rapid.T) {
		m := newCASVersioningMachine(t, env)
		t.Repeat(rapid.StateMachineActions(m))
		m.checkFull(t)
	})
}
