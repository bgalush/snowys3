package memory

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
)

type memModelVerEntry struct {
	versionID      string
	isDeleteMarker bool
	data           []byte
}

type memVersioningSM struct {
	ctx     context.Context
	backend *Backend
	bucket  string
	status  storage.VersioningStatus
	history map[string][]memModelVerEntry
	pool    [][]byte
}

var memVerKeys = []string{"a", "b", "dir/x", "dir/y", "z"}

func newMemVersioningSM(t *rapid.T) *memVersioningSM {
	ctx := context.Background()
	b := New(nil, quota.NewManager(quota.Config{}))
	const bucket = "mem-ver-prop"
	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        bucket,
		StorageType: storage.StorageMemory,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	return &memVersioningSM{
		ctx:     ctx,
		backend: b,
		bucket:  bucket,
		status:  storage.VersioningUnversioned,
		history: make(map[string][]memModelVerEntry),
		pool: [][]byte{
			{},
			[]byte("alpha"),
			[]byte("beta-shared-blob"),
			[]byte("gamma-longer-payload-123456"),
		},
	}
}

func (sm *memVersioningSM) SetVersioning(t *rapid.T) {
	next := rapid.SampledFrom([]storage.VersioningStatus{storage.VersioningEnabled, storage.VersioningSuspended}).Draw(t, "status")
	if err := sm.backend.SetBucketVersioning(sm.ctx, sm.bucket, next); err != nil {
		t.Fatalf("SetBucketVersioning(%s): %v", next, err)
	}
	sm.status = next
}

func (sm *memVersioningSM) PutObject(t *rapid.T) {
	key := rapid.SampledFrom(memVerKeys).Draw(t, "key")
	payload := rapid.SampledFrom(sm.pool).Draw(t, "payload")

	obj, err := sm.backend.PutObject(sm.ctx, storage.PutObjectInput{
		Bucket:        sm.bucket,
		Key:           key,
		ContentLength: int64(len(payload)),
		Body:          bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("PutObject(%s): %v", key, err)
	}
	sm.recordWrite(t, key, obj.VersionID, payload)
}

func (sm *memVersioningSM) CopyObject(t *rapid.T) {
	srcKey := rapid.SampledFrom(memVerKeys).Draw(t, "srcKey")
	dstKey := rapid.SampledFrom(memVerKeys).Draw(t, "dstKey")
	versions := sm.history[srcKey]
	if len(versions) == 0 {
		return
	}
	useExplicit := rapid.Bool().Draw(t, "explicitVer")
	var srcVerID string
	var target memModelVerEntry
	if useExplicit {
		idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
		target = versions[idx]
		srcVerID = target.versionID
	} else {
		target = versions[0]
	}

	obj, err := sm.backend.CopyObject(sm.ctx, storage.CopyObjectInput{
		SourceBucket:    sm.bucket,
		SourceKey:       srcKey,
		SourceVersionID: srcVerID,
		DestBucket:      sm.bucket,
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
	if sm.status != storage.VersioningUnversioned && obj.CopySourceVersionID != target.versionID {
		t.Fatalf("CopySourceVersionID = %q, want %q", obj.CopySourceVersionID, target.versionID)
	}
	sm.recordWrite(t, dstKey, obj.VersionID, target.data)
}

func (sm *memVersioningSM) recordWrite(t *rapid.T, key, versionID string, payload []byte) {
	entry := memModelVerEntry{versionID: versionID, data: append([]byte(nil), payload...)}
	switch sm.status {
	case storage.VersioningEnabled:
		if versionID == "" || versionID == storage.NullVersionID {
			t.Fatalf("enabled write got invalid VersionID %q", versionID)
		}
		sm.history[key] = append([]memModelVerEntry{entry}, sm.history[key]...)
	case storage.VersioningSuspended:
		if versionID != storage.NullVersionID {
			t.Fatalf("suspended write got VersionID %q, want null", versionID)
		}
		cur := slices.DeleteFunc(slices.Clone(sm.history[key]), func(e memModelVerEntry) bool {
			return e.versionID == storage.NullVersionID
		})
		sm.history[key] = append([]memModelVerEntry{entry}, cur...)
	case storage.VersioningUnversioned:
		sm.history[key] = []memModelVerEntry{entry}
	}
}

func (sm *memVersioningSM) DeleteUnversioned(t *rapid.T) {
	key := rapid.SampledFrom(memVerKeys).Draw(t, "key")
	out, err := sm.backend.DeleteObject(sm.ctx, storage.DeleteObjectInput{Bucket: sm.bucket, Key: key})
	if err != nil {
		t.Fatalf("DeleteObject(%s): %v", key, err)
	}
	switch sm.status {
	case storage.VersioningEnabled:
		if !out.DeleteMarker || out.VersionID == "" || out.VersionID == storage.NullVersionID {
			t.Fatalf("enabled delete = %+v", out)
		}
		sm.history[key] = append([]memModelVerEntry{{versionID: out.VersionID, isDeleteMarker: true}}, sm.history[key]...)
	case storage.VersioningSuspended:
		if !out.DeleteMarker || out.VersionID != storage.NullVersionID {
			t.Fatalf("suspended delete = %+v", out)
		}
		cur := slices.DeleteFunc(slices.Clone(sm.history[key]), func(e memModelVerEntry) bool {
			return e.versionID == storage.NullVersionID
		})
		sm.history[key] = append([]memModelVerEntry{{versionID: storage.NullVersionID, isDeleteMarker: true}}, cur...)
	case storage.VersioningUnversioned:
		delete(sm.history, key)
	}
}

func (sm *memVersioningSM) DeleteVersion(t *rapid.T) {
	key := rapid.SampledFrom(memVerKeys).Draw(t, "key")
	versions := sm.history[key]
	if len(versions) == 0 {
		return
	}
	idx := rapid.IntRange(0, len(versions)-1).Draw(t, "verIdx")
	target := versions[idx]
	out, err := sm.backend.DeleteObject(sm.ctx, storage.DeleteObjectInput{
		Bucket:    sm.bucket,
		Key:       key,
		VersionID: target.versionID,
	})
	if err != nil {
		t.Fatalf("DeleteVersion(%s@%s): %v", key, target.versionID, err)
	}
	if !out.Deleted || out.VersionID != target.versionID || out.DeleteMarker != target.isDeleteMarker {
		t.Fatalf("DeleteVersion = %+v, want deleted=true dm=%v", out, target.isDeleteMarker)
	}
	next := slices.Delete(slices.Clone(versions), idx, idx+1)
	if len(next) == 0 {
		delete(sm.history, key)
	} else {
		sm.history[key] = next
	}
}

func (sm *memVersioningSM) GetAndVerify(t *rapid.T) {
	key := rapid.SampledFrom(memVerKeys).Draw(t, "key")
	versions := sm.history[key]

	got, err := sm.backend.GetObject(sm.ctx, storage.GetObjectInput{Bucket: sm.bucket, Key: key})
	switch {
	case len(versions) == 0:
		if !errors.Is(err, storage.ErrNoSuchKey) || errors.Is(err, storage.ErrDeleteMarker) {
			t.Fatalf("GetObject(%s) empty err = %v", key, err)
		}
	case versions[0].isDeleteMarker:
		var dmErr *storage.DeleteMarkerError
		if !errors.As(err, &dmErr) || !errors.Is(err, storage.ErrNoSuchKey) || dmErr.VersionID != versions[0].versionID || dmErr.MethodNotAllowed {
			t.Fatalf("GetObject(%s) delete marker err = %v", key, err)
		}
	default:
		if err != nil {
			t.Fatalf("GetObject(%s): %v", key, err)
		}
		body, _ := io.ReadAll(got.Body)
		_ = got.Body.Close()
		if !bytes.Equal(body, versions[0].data) || got.Object.VersionID != versions[0].versionID {
			t.Fatalf("GetObject(%s) mismatch", key)
		}
	}
}

func (sm *memVersioningSM) Check(t *rapid.T) {
	bkt, err := sm.backend.GetBucket(sm.ctx, sm.bucket)
	if err != nil {
		t.Fatalf("GetBucket: %v", err)
	}

	var wantBytes, wantCount int64
	var wantLiveKeys []string
	sortedKeys := make([]string, 0, len(sm.history))
	for k := range sm.history {
		sortedKeys = append(sortedKeys, k)
	}
	slices.Sort(sortedKeys)
	for _, k := range sortedKeys {
		vers := sm.history[k]
		if len(vers) > 0 && !vers[0].isDeleteMarker {
			wantLiveKeys = append(wantLiveKeys, k)
		}
		for _, v := range vers {
			wantCount++
			if !v.isDeleteMarker {
				wantBytes += int64(len(v.data))
			}
		}
	}
	if bkt.LogicalBytes != wantBytes || bkt.ObjectCount != wantCount {
		t.Fatalf("memory quota mismatch: got (%dB, %d objs), want (%dB, %d objs)", bkt.LogicalBytes, bkt.ObjectCount, wantBytes, wantCount)
	}

	// Verify ListObjectsV2.
	lv2, err := sm.backend.ListObjectsV2(sm.ctx, storage.ListObjectsInput{Bucket: sm.bucket})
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

	// Verify internal memory invariants: refCounts, globalMemUsed, exact is_latest & NoncurrentSince.
	sm.backend.mu.Lock()
	defer sm.backend.mu.Unlock()

	mb := sm.backend.buckets[sm.bucket]
	var totalSegRefs int64
	for k, vers := range mb.objects {
		if len(vers) == 0 {
			t.Fatalf("empty version slice retained for key %q", k)
		}
		for idx, mo := range vers {
			if mo.obj.IsLatest != (idx == 0) {
				t.Fatalf("key %q idx %d IsLatest=%v, want %v", k, idx, mo.obj.IsLatest, idx == 0)
			}
			if (idx == 0) != (mo.obj.NoncurrentSince == nil) {
				t.Fatalf("key %q idx %d NoncurrentSince=%v inconsistent with IsLatest=%v", k, idx, mo.obj.NoncurrentSince, idx == 0)
			}
			for _, seg := range mo.segments {
				totalSegRefs++
				if sm.backend.blobs[seg.blob.sha256] != seg.blob {
					t.Fatalf("untracked blob %s in key %q", seg.blob.sha256, k)
				}
			}
		}
	}
	var sumRefs, sumBytes int64
	for _, bl := range sm.backend.blobs {
		if bl.refCount <= 0 {
			t.Fatalf("leaked zero-refcount blob %s", bl.sha256)
		}
		sumRefs += bl.refCount
		sumBytes += bl.size
	}
	if sumRefs != totalSegRefs {
		t.Fatalf("blob refCount sum = %d, want %d", sumRefs, totalSegRefs)
	}
	if sm.backend.globalMemUsed != sumBytes {
		t.Fatalf("globalMemUsed = %d, want %d", sm.backend.globalMemUsed, sumBytes)
	}
}

func TestMemoryVersioningStateMachineRapid(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		sm := newMemVersioningSM(t)
		t.Repeat(rapid.StateMachineActions(sm))
	})
}
