package storage_test

import (
	"errors"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestPublicAccessBlockJSONAndHelpers(t *testing.T) {
	t.Parallel()
	var nilPAB *storage.PublicAccessBlock
	if nilPAB.Clone() != nil {
		t.Fatal("nil Clone() must return nil")
	}
	if nilPAB.BlocksPublicPolicy() || nilPAB.RestrictsPublicBuckets() {
		t.Fatal("nil PublicAccessBlock must not block or restrict")
	}

	encoded, err := storage.EncodePublicAccessBlockJSON(nil)
	if err != nil || encoded != "" {
		t.Fatalf("EncodePublicAccessBlockJSON(nil) = (%q, %v), want ('', nil)", encoded, err)
	}
	decoded, err := storage.DecodePublicAccessBlockJSON("   ")
	if err != nil || decoded != nil {
		t.Fatalf("DecodePublicAccessBlockJSON(whitespace) = (%+v, %v), want (nil, nil)", decoded, err)
	}

	all := storage.BlockAllPublicAccess()
	if !all.BlockPublicAcls || !all.IgnorePublicAcls || !all.BlockPublicPolicy || !all.RestrictPublicBuckets {
		t.Fatalf("BlockAllPublicAccess() = %+v, want all true", all)
	}
	if !all.BlocksPublicPolicy() || !all.RestrictsPublicBuckets() {
		t.Fatal("BlockAllPublicAccess must both block public policy and restrict public buckets")
	}

	cp := all.Clone()
	cp.BlockPublicPolicy = false
	if !all.BlockPublicPolicy {
		t.Fatal("Clone() mutated original struct")
	}

	raw, err := storage.EncodePublicAccessBlockJSON(cp)
	if err != nil {
		t.Fatalf("EncodePublicAccessBlockJSON: %v", err)
	}
	roundTripped, err := storage.DecodePublicAccessBlockJSON(raw)
	if err != nil || roundTripped == nil || *roundTripped != *cp {
		t.Fatalf("DecodePublicAccessBlockJSON(%q) = (%+v, %v), want %+v", raw, roundTripped, err, cp)
	}

	if _, err := storage.DecodePublicAccessBlockJSON("{invalid"); err == nil {
		t.Fatal("expected error decoding invalid JSON")
	}
}

func TestStorePublicAccessBlockAcrossBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageFiletree, storage.StorageMemory} {
		t.Run(string(kind), func(t *testing.T) {
			name := "pab-" + string(kind)
			bkt, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:        name,
				StorageType: kind,
			})
			if err != nil {
				t.Fatalf("CreateBucket(%s): %v", name, err)
			}
			if bkt.PublicAccessBlock != nil {
				t.Fatalf("new bucket PublicAccessBlock = %+v, want nil", bkt.PublicAccessBlock)
			}

			if _, err := h.store.GetPublicAccessBlock(h.ctx, name); !errors.Is(err, storage.ErrNoSuchPublicAccessBlockConfiguration) {
				t.Fatalf("GetPublicAccessBlock(unset) err = %v, want ErrNoSuchPublicAccessBlockConfiguration", err)
			}

			want := storage.PublicAccessBlock{
				BlockPublicAcls:       true,
				IgnorePublicAcls:      false,
				BlockPublicPolicy:     true,
				RestrictPublicBuckets: true,
			}
			if err := h.store.PutPublicAccessBlock(h.ctx, name, want); err != nil {
				t.Fatalf("PutPublicAccessBlock: %v", err)
			}
			got, err := h.store.GetPublicAccessBlock(h.ctx, name)
			if err != nil {
				t.Fatalf("GetPublicAccessBlock: %v", err)
			}
			if got != want {
				t.Fatalf("GetPublicAccessBlock = %+v, want %+v", got, want)
			}

			fetched, err := h.store.GetBucket(h.ctx, name)
			if err != nil {
				t.Fatalf("GetBucket: %v", err)
			}
			if fetched.PublicAccessBlock == nil || *fetched.PublicAccessBlock != want {
				t.Fatalf("GetBucket().PublicAccessBlock = %+v, want %+v", fetched.PublicAccessBlock, want)
			}

			// BlockPublicPolicy enforces rejection of public/download anonymous_access updates.
			for _, access := range []storage.AnonymousAccess{storage.AccessDownload, storage.AccessPublic} {
				a := access
				if _, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
					Name:            name,
					AnonymousAccess: &a,
				}); !errors.Is(err, storage.ErrPublicPolicyBlocked) {
					t.Fatalf("UpdateBucket(%s, %s) with BlockPublicPolicy err = %v, want ErrPublicPolicyBlocked", name, access, err)
				}
			}

			// DeletePublicAccessBlock clears idempotently and unblocks UpdateBucket.
			if err := h.store.DeletePublicAccessBlock(h.ctx, name); err != nil {
				t.Fatalf("DeletePublicAccessBlock: %v", err)
			}
			if err := h.store.DeletePublicAccessBlock(h.ctx, name); err != nil {
				t.Fatalf("DeletePublicAccessBlock (idempotent second call): %v", err)
			}
			if _, err := h.store.GetPublicAccessBlock(h.ctx, name); !errors.Is(err, storage.ErrNoSuchPublicAccessBlockConfiguration) {
				t.Fatalf("GetPublicAccessBlock after delete err = %v, want ErrNoSuchPublicAccessBlockConfiguration", err)
			}

			pub := storage.AccessPublic
			if _, err := h.store.UpdateBucket(h.ctx, storage.UpdateBucketInput{
				Name:            name,
				AnonymousAccess: &pub,
			}); err != nil {
				t.Fatalf("UpdateBucket(public) after DeletePublicAccessBlock: %v", err)
			}

			// CreateBucket with default BlockAllPublicAccess persists all 4 flags and rejects public access.
			defName := "pab-def-" + string(kind)
			if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:              defName,
				StorageType:       kind,
				AnonymousAccess:   storage.AccessPublic,
				PublicAccessBlock: storage.BlockAllPublicAccess(),
			}); !errors.Is(err, storage.ErrPublicPolicyBlocked) {
				t.Fatalf("CreateBucket(public + BlockAll) err = %v, want ErrPublicPolicyBlocked", err)
			}

			defBkt, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
				Name:              defName,
				StorageType:       kind,
				PublicAccessBlock: storage.BlockAllPublicAccess(),
			})
			if err != nil {
				t.Fatalf("CreateBucket(private + BlockAll): %v", err)
			}
			if defBkt.PublicAccessBlock == nil || *defBkt.PublicAccessBlock != *storage.BlockAllPublicAccess() {
				t.Fatalf("CreateBucket(BlockAll).PublicAccessBlock = %+v, want all true", defBkt.PublicAccessBlock)
			}
		})
	}

	// Non-existent bucket returns ErrNoSuchBucket.
	if _, err := h.store.GetPublicAccessBlock(h.ctx, "missing-pab-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("GetPublicAccessBlock(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if err := h.store.PutPublicAccessBlock(h.ctx, "missing-pab-bucket", storage.PublicAccessBlock{}); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("PutPublicAccessBlock(missing) err = %v, want ErrNoSuchBucket", err)
	}
	if err := h.store.DeletePublicAccessBlock(h.ctx, "missing-pab-bucket"); !errors.Is(err, storage.ErrNoSuchBucket) {
		t.Fatalf("DeletePublicAccessBlock(missing) err = %v, want ErrNoSuchBucket", err)
	}
}
