package memory

import (
	"bytes"
	"context"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func checkMemoryBlobPoolLocked(t *rapid.T, b *Backend, totalSegRefs, memMax int64) {
	t.Helper()
	var sumRefs, sumBytes int64
	for sha, blob := range b.blobs {
		if blob.refCount <= 0 {
			t.Fatalf("leaked 0-refcount blob %s (refCount=%d)", sha, blob.refCount)
		}
		sumRefs += blob.refCount
		sumBytes += blob.size
	}
	if sumRefs != totalSegRefs {
		t.Fatalf("blob refCount sum = %d, want total segment count %d", sumRefs, totalSegRefs)
	}
	if b.globalMemUsed != sumBytes {
		t.Fatalf("globalMemUsed = %d, want sumBlobBytes %d", b.globalMemUsed, sumBytes)
	}
	if memMax > 0 && b.globalMemUsed > memMax {
		t.Fatalf("globalMemUsed %d exceeded memoryMaxBytes %d", b.globalMemUsed, memMax)
	}
}

func verifyMemSegmentsLocked(t *rapid.T, b *Backend, label string, segs []memSegment, wantData []byte) int64 {
	t.Helper()
	var buf bytes.Buffer
	for _, seg := range segs {
		if seg.blob == nil || b.blobs[seg.blob.sha256] != seg.blob {
			t.Fatalf("%s references untracked blob", label)
		}
		if wantData != nil && seg.size > 0 {
			buf.Write(seg.blob.data[seg.blobOffset : seg.blobOffset+seg.size])
		}
	}
	if wantData != nil && !bytes.Equal(buf.Bytes(), wantData) {
		t.Fatalf("%s byte mismatch: got %d bytes, want %d", label, buf.Len(), len(wantData))
	}
	return int64(len(segs))
}

func checkMemoryCoreInvariants(t *rapid.T, b *Backend, memMax int64, model *storagetest.CoreModel) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.buckets) != len(model.Buckets) {
		t.Fatalf("bucket count mismatch: backend=%d model=%d", len(b.buckets), len(model.Buckets))
	}

	var totalSegRefs int64
	for bName, mbModel := range model.Buckets {
		mbActual, ok := b.buckets[bName]
		if !ok {
			t.Fatalf("missing bucket %q in backend", bName)
		}
		if len(mbActual.objects) != len(mbModel.Objects) {
			t.Fatalf("bucket %q objects len = %d, want %d", bName, len(mbActual.objects), len(mbModel.Objects))
		}
		for key, mObj := range mbModel.Objects {
			versions := mbActual.objects[key]
			if len(versions) == 0 {
				t.Fatalf("bucket %q missing object %q", bName, key)
			}
			totalSegRefs += verifyMemSegmentsLocked(t, b, bName+"/"+key, versions[0].segments, mObj.Data)
		}
		totalSegRefs += checkMemoryBucketUploadsLocked(t, b, bName, mbActual, model.Uploads)
	}
	checkMemoryBlobPoolLocked(t, b, totalSegRefs, memMax)
}

func checkMemoryBucketUploadsLocked(t *rapid.T, b *Backend, bName string, mbActual *memBucket, uploads map[string]*storagetest.CoreUpload) int64 {
	t.Helper()
	var totalSegRefs int64
	var expectedCount int
	for upID, mUp := range uploads {
		if mUp.Bucket != bName {
			continue
		}
		expectedCount++
		upActual, ok := mbActual.uploads[upID]
		if !ok {
			t.Fatalf("bucket %q missing upload %q", bName, upID)
		}
		for _, mp := range upActual.parts {
			totalSegRefs += verifyMemSegmentsLocked(t, b, bName+"/up/"+upID, mp.segments, nil)
		}
		if upActual.upload.StagedBytes != mUp.StagedBytes() {
			t.Fatalf("bucket %q upload %q StagedBytes = %d, want %d", bName, upID, upActual.upload.StagedBytes, mUp.StagedBytes())
		}
	}
	if len(mbActual.uploads) != expectedCount {
		t.Fatalf("bucket %q uploads len = %d, want %d", bName, len(mbActual.uploads), expectedCount)
	}
	return totalSegRefs
}

func checkMemoryVersioningInvariants(t *rapid.T, b *Backend, model *storagetest.VersioningModel) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()

	mb := b.buckets[model.Bucket]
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
			totalSegRefs += verifyMemSegmentsLocked(t, b, k, mo.segments, nil)
		}
	}
	checkMemoryBlobPoolLocked(t, b, totalSegRefs, 0)
}

func TestMemoryBackendStateMachine(t *testing.T) {
	t.Parallel()
	storagetest.RunCoreStateMachine(t, storagetest.CoreHooks{
		Kind:              storage.StorageMemory,
		Keys:              []string{"a/1", "a/2", "a0", "b/x/y", "c.bin", "dir/", "a//b"},
		ListPrefixes:      []string{"", "a/", "b/"},
		DynamicBuckets:    []string{"mem-alpha", "mem-beta", "mem-gamma"},
		DynamicMaxBytes:   192 * 1024,
		DynamicMaxObjects: 10,
		NewInstance: func(rt *rapid.T, _ int) storagetest.CoreInstance {
			var memMax, initMaxBytes, initMaxObjs int64
			if !rapid.Bool().Draw(rt, "unlimitedMem") {
				memMax = rapid.Int64Range(0, 256*1024).Draw(rt, "memoryMaxBytes")
				initMaxBytes = rapid.Int64Range(0, 192*1024).Draw(rt, "initMaxBytes")
				initMaxObjs = rapid.Int64Range(0, 12).Draw(rt, "initMaxObjects")
			}
			qm := quota.NewManager(quota.Config{MemoryMaxBytes: memMax})
			be := New(nil, qm, WithMinMultipartPartSize(storagetest.RapidMinMultipartPartSize))
			return storagetest.CoreInstance{
				Ctx:           context.Background(),
				Backend:       be,
				Quota:         qm,
				MemoryMaxByte: memMax,
				GlobalMemUsed: be.CommittedMemoryBytes,
				Buckets: []storage.CreateBucketInput{
					{
						Name:        "mem-alpha",
						StorageType: storage.StorageMemory,
						MaxBytes:    initMaxBytes,
						MaxObjects:  initMaxObjs,
					},
				},
				CheckFast: func(rt *rapid.T, model *storagetest.CoreModel) {
					checkMemoryCoreInvariants(rt, be, memMax, model)
				},
			}
		},
	})
}

func TestMemoryVersioningStateMachineRapid(t *testing.T) {
	t.Parallel()
	storagetest.RunVersioningStateMachine(t, storagetest.VersioningHooks{
		Kind: storage.StorageMemory,
		NewInstance: func(_ *rapid.T, _ int) storagetest.VersioningInstance {
			be := New(nil, quota.NewManager(quota.Config{}))
			return storagetest.VersioningInstance{
				Ctx:     context.Background(),
				Backend: be,
				Config:  be,
				Bucket:  "mem-ver-prop",
				CheckFull: func(rt *rapid.T, model *storagetest.VersioningModel) {
					checkMemoryVersioningInvariants(rt, be, model)
				},
			}
		},
	})
}

func TestMemoryObjectLockRapidProperties(t *testing.T) {
	t.Parallel()
	storagetest.RunObjectLockStateMachine(t, storagetest.ObjectLockHooks{
		Kind:         storage.StorageMemory,
		BucketPrefix: "mem-lock-prop",
		NewInstance: func(_ *rapid.T, _ *storagetest.DBEnv, _ int) storagetest.ObjectLockInstance {
			be := New(nil, nil)
			return storagetest.ObjectLockInstance{
				Backend: be,
				Config:  be,
				Lock:    be,
			}
		},
	})
}
