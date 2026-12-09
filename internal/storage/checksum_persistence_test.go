package storage_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func allBackendBuckets(t *testing.T, h *testHarness, prefix string) []struct {
	name string
	kind storage.StorageType
} {
	t.Helper()
	defs := []struct {
		name string
		kind storage.StorageType
	}{
		{name: prefix + "-cas", kind: storage.StorageCAS},
		{name: prefix + "-ft", kind: storage.StorageFiletree},
		{name: prefix + "-mem", kind: storage.StorageMemory},
	}
	for _, d := range defs {
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        d.name,
			StorageType: d.kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", d.name, err)
		}
	}
	return defs
}

func TestPutObjectAndCopyObjectChecksumPersistenceAcrossBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)
	bkts := allBackendBuckets(t, h, "cs-put")
	payload := []byte("123456789")

	algs := []struct {
		alg  storage.ChecksumAlgorithm
		want string
	}{
		{storage.ChecksumCRC32, "y/Q5Jg=="},
		{storage.ChecksumCRC32C, "4waSgw=="},
		{storage.ChecksumSHA1, "98O8HYCOBHMq32eZZczDTKeuNEE="},
		{storage.ChecksumSHA256, "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU="},
		{storage.ChecksumCRC64NVME, "rosUhgp5mIg="},
	}

	for _, bkt := range bkts {
		t.Run(string(bkt.kind), func(t *testing.T) {
			// 1. PutObject persists all 5 checksum algorithms as FULL_OBJECT.
			for _, tc := range algs {
				key := "obj-" + strings.ToLower(string(tc.alg)) + ".bin"
				putObj, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
					Bucket:        bkt.name,
					Key:           key,
					ContentLength: int64(len(payload)),
					Body:          bytes.NewReader(payload),
					Checksum:      storage.ChecksumSpec{Algorithm: tc.alg},
				})
				if err != nil {
					t.Fatalf("PutObject(%s/%s): %v", bkt.name, key, err)
				}
				wantCS := storage.ChecksumValues{
					Algorithm: tc.alg,
					Type:      storage.ChecksumTypeFullObject,
					Value:     tc.want,
				}
				if putObj.Checksum != wantCS {
					t.Fatalf("PutObject(%s) checksum = %+v, want %+v", tc.alg, putObj.Checksum, wantCS)
				}

				headObj, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.name, Key: key})
				if err != nil {
					t.Fatalf("HeadObject(%s/%s): %v", bkt.name, key, err)
				}
				if headObj.Checksum != wantCS || headObj.PartsCount != 0 {
					t.Fatalf("HeadObject(%s) = checksum:%+v parts:%d, want checksum:%+v parts:0", tc.alg, headObj.Checksum, headObj.PartsCount, wantCS)
				}

				getOut, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bkt.name, Key: key})
				if err != nil {
					t.Fatalf("GetObject(%s/%s): %v", bkt.name, key, err)
				}
				_ = getOut.Body.Close()
				if getOut.Object.Checksum != wantCS {
					t.Fatalf("GetObject(%s) checksum = %+v, want %+v", tc.alg, getOut.Object.Checksum, wantCS)
				}
			}

			// 2. Unchecksummed PutObject leaves checksum empty; overwriting checksummed clears it.
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bkt.name,
				Key:           "obj-crc32.bin",
				ContentLength: int64(len(payload)),
				Body:          bytes.NewReader(payload),
			}); err != nil {
				t.Fatalf("overwrite unchecksummed: %v", err)
			}
			cleared, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.name, Key: "obj-crc32.bin"})
			if err != nil {
				t.Fatalf("HeadObject cleared: %v", err)
			}
			if cleared.Checksum != (storage.ChecksumValues{}) {
				t.Fatalf("overwritten unchecksummed object checksum = %+v, want empty", cleared.Checksum)
			}

			// 3. CopyObject preserves source checksum when ChecksumAlgorithm is empty.
			cpPreserved, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket: bkt.name,
				SourceKey:    "obj-crc64nvme.bin",
				DestBucket:   bkt.name,
				DestKey:      "copied-preserved.bin",
			})
			if err != nil {
				t.Fatalf("CopyObject preserve: %v", err)
			}
			wantPreserved := storage.ChecksumValues{
				Algorithm: storage.ChecksumCRC64NVME,
				Type:      storage.ChecksumTypeFullObject,
				Value:     "rosUhgp5mIg=",
			}
			if cpPreserved.Checksum != wantPreserved || cpPreserved.PartsCount != 0 {
				t.Fatalf("CopyObject preserved = checksum:%+v parts:%d, want %+v", cpPreserved.Checksum, cpPreserved.PartsCount, wantPreserved)
			}

			// 4. CopyObject with explicit ChecksumAlgorithm computes new FULL_OBJECT checksum.
			cpExplicit, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket:      bkt.name,
				SourceKey:         "obj-crc64nvme.bin",
				DestBucket:        bkt.name,
				DestKey:           "copied-sha256.bin",
				ChecksumAlgorithm: storage.ChecksumSHA256,
			})
			if err != nil {
				t.Fatalf("CopyObject explicit SHA256: %v", err)
			}
			wantSHA256 := storage.ChecksumValues{
				Algorithm: storage.ChecksumSHA256,
				Type:      storage.ChecksumTypeFullObject,
				Value:     "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=",
			}
			if cpExplicit.Checksum != wantSHA256 {
				t.Fatalf("CopyObject explicit SHA256 checksum = %+v, want %+v", cpExplicit.Checksum, wantSHA256)
			}
			headExplicit, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.name, Key: "copied-sha256.bin"})
			if err != nil || headExplicit.Checksum != wantSHA256 {
				t.Fatalf("HeadObject explicit copy = %+v (err=%v), want %+v", headExplicit.Checksum, err, wantSHA256)
			}

			// 5. Same-key CopyObject with explicit ChecksumAlgorithm recomputes in place.
			cpSelf, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
				SourceBucket:      bkt.name,
				SourceKey:         "copied-sha256.bin",
				DestBucket:        bkt.name,
				DestKey:           "copied-sha256.bin",
				ReplaceMetadata:   true,
				ContentType:       "text/plain",
				ChecksumAlgorithm: storage.ChecksumCRC32C,
			})
			if err != nil {
				t.Fatalf("CopyObject self CRC32C: %v", err)
			}
			wantCRC32C := storage.ChecksumValues{
				Algorithm: storage.ChecksumCRC32C,
				Type:      storage.ChecksumTypeFullObject,
				Value:     "4waSgw==",
			}
			if cpSelf.Checksum != wantCRC32C {
				t.Fatalf("CopyObject self CRC32C = %+v, want %+v", cpSelf.Checksum, wantCRC32C)
			}
		})
	}

	// 6. Cross-kind CopyObject (cas -> filetree -> memory) preserves & recomputes checksums.
	cpFT, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket: bkts[0].name,
		SourceKey:    "obj-crc64nvme.bin",
		DestBucket:   bkts[1].name,
		DestKey:      "cross-kind-preserved.bin",
	})
	if err != nil {
		t.Fatalf("cross-kind CopyObject preserve: %v", err)
	}
	if cpFT.Checksum.Algorithm != storage.ChecksumCRC64NVME || cpFT.Checksum.Type != storage.ChecksumTypeFullObject || cpFT.Checksum.Value != "rosUhgp5mIg=" {
		t.Fatalf("cross-kind preserved checksum = %+v", cpFT.Checksum)
	}
	cpMem, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
		SourceBucket:      bkts[1].name,
		SourceKey:         "cross-kind-preserved.bin",
		DestBucket:        bkts[2].name,
		DestKey:           "cross-kind-sha1.bin",
		ChecksumAlgorithm: storage.ChecksumSHA1,
	})
	if err != nil {
		t.Fatalf("cross-kind CopyObject explicit SHA1: %v", err)
	}
	if cpMem.Checksum.Algorithm != storage.ChecksumSHA1 || cpMem.Checksum.Value != "98O8HYCOBHMq32eZZczDTKeuNEE=" {
		t.Fatalf("cross-kind explicit SHA1 = %+v", cpMem.Checksum)
	}
}

func TestMultipartChecksumsCompositeFullObjectAndPartsAcrossBackends(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)
	bkts := allBackendBuckets(t, h, "cs-mp")

	part1 := bytes.Repeat([]byte("A"), storage.MinMultipartPartSize)
	part2 := bytes.Repeat([]byte("B"), storage.MinMultipartPartSize+17)
	part3 := []byte("tail-part-three-xyz")
	fullPayload := make([]byte, 0, len(part1)+len(part2)+len(part3))
	fullPayload = append(fullPayload, part1...)
	fullPayload = append(fullPayload, part2...)
	fullPayload = append(fullPayload, part3...)

	for _, bkt := range bkts {
		t.Run(string(bkt.kind), func(t *testing.T) {
			// Seed a source object for UploadPartCopy testing.
			if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
				Bucket:        bkt.name,
				Key:           "seed-src.bin",
				ContentLength: int64(len(part2)),
				Body:          bytes.NewReader(part2),
				Checksum:      storage.ChecksumSpec{Algorithm: storage.ChecksumCRC64NVME},
			}); err != nil {
				t.Fatalf("seed PutObject: %v", err)
			}

			// Invalid CreateMultipartUpload checksum-type matrix must return ErrInvalidRequest.
			invalidCreates := []struct {
				alg storage.ChecksumAlgorithm
				typ storage.ChecksumType
			}{
				{storage.ChecksumNone, storage.ChecksumTypeFullObject},
				{storage.ChecksumNone, storage.ChecksumTypeComposite},
				{storage.ChecksumCRC64NVME, storage.ChecksumTypeComposite},
				{storage.ChecksumSHA1, storage.ChecksumTypeFullObject},
				{storage.ChecksumSHA256, storage.ChecksumTypeFullObject},
			}
			for _, tc := range invalidCreates {
				if _, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
					Bucket:            bkt.name,
					Key:               "invalid.bin",
					ChecksumAlgorithm: tc.alg,
					ChecksumType:      tc.typ,
				}); !errors.Is(err, storage.ErrInvalidRequest) {
					t.Fatalf("CreateMultipartUpload(%s, %s) err = %v, want ErrInvalidRequest", tc.alg, tc.typ, err)
				}
			}

			// A. Zero-copy FULL_OBJECT CRC64NVME multipart upload with UploadPart + UploadPartCopy + non-contiguous part numbers [2, 5, 9].
			t.Run("FULL_OBJECT_CRC64NVME", func(t *testing.T) {
				up, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
					Bucket:            bkt.name,
					Key:               "mp-full-crc64.bin",
					ChecksumAlgorithm: storage.ChecksumCRC64NVME,
				})
				if err != nil {
					t.Fatalf("CreateMultipartUpload(CRC64NVME): %v", err)
				}
				if up.ChecksumAlgorithm != storage.ChecksumCRC64NVME || up.ChecksumType != storage.ChecksumTypeFullObject {
					t.Fatalf("upload checksum config = (%q, %q), want (CRC64NVME, FULL_OBJECT)", up.ChecksumAlgorithm, up.ChecksumType)
				}

				// Mismatched algorithm on UploadPart must fail with ErrInvalidRequest.
				if _, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-full-crc64.bin",
					UploadID:      up.UploadID,
					PartNumber:    1,
					ContentLength: 3,
					Body:          strings.NewReader("abc"),
					Checksum:      storage.ChecksumSpec{Algorithm: storage.ChecksumCRC32},
				}); !errors.Is(err, storage.ErrInvalidRequest) {
					t.Fatalf("UploadPart mismatched algorithm err = %v, want ErrInvalidRequest", err)
				}

				// Part 2: UploadPart without explicit checksum header -> backend computes CRC64NVME automatically.
				p2, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-full-crc64.bin",
					UploadID:      up.UploadID,
					PartNumber:    2,
					ContentLength: int64(len(part1)),
					Body:          bytes.NewReader(part1),
				})
				if err != nil {
					t.Fatalf("UploadPart 2: %v", err)
				}
				wantP2CS, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, part1)
				if p2.Checksum.Algorithm != storage.ChecksumCRC64NVME || p2.Checksum.Value != wantP2CS {
					t.Fatalf("part 2 checksum = %+v, want {CRC64NVME %s}", p2.Checksum, wantP2CS)
				}

				// Part 5: UploadPartCopy -> computes/reuses CRC64NVME for copied part.
				p5, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
					SourceBucket: bkt.name,
					SourceKey:    "seed-src.bin",
					DestBucket:   bkt.name,
					DestKey:      "mp-full-crc64.bin",
					UploadID:     up.UploadID,
					PartNumber:   5,
				})
				if err != nil {
					t.Fatalf("UploadPartCopy 5: %v", err)
				}
				wantP5CS, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, part2)
				if p5.Checksum.Algorithm != storage.ChecksumCRC64NVME || p5.Checksum.Value != wantP5CS {
					t.Fatalf("part 5 checksum = %+v, want {CRC64NVME %s}", p5.Checksum, wantP5CS)
				}

				// Part 9: UploadPart with explicit CRC64NVME expectation.
				wantP9CS, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, part3)
				p9, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-full-crc64.bin",
					UploadID:      up.UploadID,
					PartNumber:    9,
					ContentLength: int64(len(part3)),
					Body:          bytes.NewReader(part3),
					Checksum: storage.ChecksumSpec{
						Algorithm: storage.ChecksumCRC64NVME,
						Expected:  wantP9CS,
					},
				})
				if err != nil {
					t.Fatalf("UploadPart 9: %v", err)
				}

				// ListParts returns ChecksumAlgorithm, ChecksumType, and per-part checksums.
				lp, err := h.store.ListParts(h.ctx, storage.ListPartsInput{
					Bucket:   bkt.name,
					Key:      "mp-full-crc64.bin",
					UploadID: up.UploadID,
				})
				if err != nil {
					t.Fatalf("ListParts: %v", err)
				}
				if lp.ChecksumAlgorithm != storage.ChecksumCRC64NVME || lp.ChecksumType != storage.ChecksumTypeFullObject || len(lp.Parts) != 3 {
					t.Fatalf("ListParts header = alg:%q type:%q count:%d", lp.ChecksumAlgorithm, lp.ChecksumType, len(lp.Parts))
				}
				if lp.Parts[0].Checksum.Value != wantP2CS || lp.Parts[1].Checksum.Value != wantP5CS || lp.Parts[2].Checksum.Value != wantP9CS {
					t.Fatalf("ListParts checksums mismatch: %+v", lp.Parts)
				}

				// CompleteMultipartUpload rejects bad per-part checksum without committing.
				if _, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
					Bucket:   bkt.name,
					Key:      "mp-full-crc64.bin",
					UploadID: up.UploadID,
					Parts: []storage.CompletePart{
						{PartNumber: 2, ETag: p2.ETag, ChecksumAlgorithm: storage.ChecksumCRC64NVME, ChecksumValue: "AAAAAAAAAAA="},
						{PartNumber: 5, ETag: p5.ETag},
						{PartNumber: 9, ETag: p9.ETag},
					},
				}); !errors.Is(err, storage.ErrBadDigest) {
					t.Fatalf("CompleteMultipartUpload bad part checksum err = %v, want ErrBadDigest", err)
				}

				// CompleteMultipartUpload rejects wrong top-level ExpectedChecksum without committing.
				if _, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
					Bucket:                    bkt.name,
					Key:                       "mp-full-crc64.bin",
					UploadID:                  up.UploadID,
					ExpectedChecksumAlgorithm: storage.ChecksumCRC64NVME,
					ExpectedChecksumType:      storage.ChecksumTypeFullObject,
					ExpectedChecksum:          "AAAAAAAAAAA=",
					Parts: []storage.CompletePart{
						{PartNumber: 2, ETag: p2.ETag},
						{PartNumber: 5, ETag: p5.ETag},
						{PartNumber: 9, ETag: p9.ETag},
					},
				}); !errors.Is(err, storage.ErrBadDigest) {
					t.Fatalf("CompleteMultipartUpload bad object checksum err = %v, want ErrBadDigest", err)
				}

				// CompleteMultipartUpload succeeds with exact GF(2) combined FULL_OBJECT CRC64NVME!
				wantFullCS, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, fullPayload)
				obj, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
					Bucket:                    bkt.name,
					Key:                       "mp-full-crc64.bin",
					UploadID:                  up.UploadID,
					ExpectedChecksumAlgorithm: storage.ChecksumCRC64NVME,
					ExpectedChecksumType:      storage.ChecksumTypeFullObject,
					ExpectedChecksum:          wantFullCS,
					Parts: []storage.CompletePart{
						{PartNumber: 2, ETag: p2.ETag, ChecksumAlgorithm: storage.ChecksumCRC64NVME, ChecksumValue: wantP2CS},
						{PartNumber: 5, ETag: p5.ETag, ChecksumAlgorithm: storage.ChecksumCRC64NVME, ChecksumValue: wantP5CS},
						{PartNumber: 9, ETag: p9.ETag, ChecksumAlgorithm: storage.ChecksumCRC64NVME, ChecksumValue: wantP9CS},
					},
				})
				if err != nil {
					t.Fatalf("CompleteMultipartUpload(CRC64NVME): %v", err)
				}
				if obj.Checksum.Algorithm != storage.ChecksumCRC64NVME || obj.Checksum.Type != storage.ChecksumTypeFullObject || obj.Checksum.Value != wantFullCS {
					t.Fatalf("completed CRC64NVME checksum = %+v, want {CRC64NVME FULL_OBJECT %s}", obj.Checksum, wantFullCS)
				}
				if obj.PartsCount != 3 {
					t.Fatalf("completed PartsCount = %d, want 3", obj.PartsCount)
				}

				// Filetree MUST NOT create any sidecar files inside the bucket directory!
				if bkt.kind == storage.StorageFiletree {
					entries, rErr := os.ReadDir(filepath.Join(h.dirs.BucketsDir, bkt.name))
					if rErr != nil {
						t.Fatalf("ReadDir filetree bucket: %v", rErr)
					}
					for _, ent := range entries {
						if strings.HasSuffix(ent.Name(), ".parts") || strings.Contains(ent.Name(), "sidecar") || (strings.HasPrefix(ent.Name(), ".") && ent.Name() != ".snowy-staging") {
							t.Fatalf("unexpected sidecar entry in filetree bucket: %q", ent.Name())
						}
					}
				}

				// Verify sequential 1..3 object_parts via ListObjectParts pagination (max-parts=2).
				page1, err := h.store.ListObjectParts(h.ctx, storage.ListObjectPartsInput{
					Bucket:   bkt.name,
					Key:      "mp-full-crc64.bin",
					MaxParts: 2,
				})
				if err != nil {
					t.Fatalf("ListObjectParts page 1: %v", err)
				}
				if page1.TotalPartsCount != 3 || !page1.IsTruncated || page1.NextPartNumberMarker != 2 || len(page1.Parts) != 2 {
					t.Fatalf("ListObjectParts page 1 = %+v", page1)
				}
				if page1.Parts[0].PartNumber != 1 || page1.Parts[0].ByteOffset != 0 || page1.Parts[0].Size != int64(len(part1)) || page1.Parts[0].ChecksumValue != wantP2CS {
					t.Fatalf("object_parts[1] = %+v", page1.Parts[0])
				}
				if page1.Parts[1].PartNumber != 2 || page1.Parts[1].ByteOffset != int64(len(part1)) || page1.Parts[1].Size != int64(len(part2)) || page1.Parts[1].ChecksumValue != wantP5CS {
					t.Fatalf("object_parts[2] = %+v", page1.Parts[1])
				}

				page2, err := h.store.ListObjectParts(h.ctx, storage.ListObjectPartsInput{
					Bucket:           bkt.name,
					Key:              "mp-full-crc64.bin",
					MaxParts:         2,
					PartNumberMarker: page1.NextPartNumberMarker,
				})
				if err != nil {
					t.Fatalf("ListObjectParts page 2: %v", err)
				}
				if page2.TotalPartsCount != 3 || page2.IsTruncated || page2.NextPartNumberMarker != 0 || len(page2.Parts) != 1 {
					t.Fatalf("ListObjectParts page 2 = %+v", page2)
				}
				if page2.Parts[0].PartNumber != 3 || page2.Parts[0].ByteOffset != int64(len(part1)+len(part2)) || page2.Parts[0].Size != int64(len(part3)) || page2.Parts[0].ChecksumValue != wantP9CS {
					t.Fatalf("object_parts[3] = %+v", page2.Parts[0])
				}

				// Verify GET/HEAD ?partNumber=1,2,3 and error cases (Range conflict, out-of-bounds).
				partPayloads := [][]byte{part1, part2, part3}
				partChecksums := []string{wantP2CS, wantP5CS, wantP9CS}
				var wantOffset int64
				for i, wantData := range partPayloads {
					pn := i + 1
					headP, hErr := h.store.HeadObject(h.ctx, storage.HeadObjectInput{
						Bucket:     bkt.name,
						Key:        "mp-full-crc64.bin",
						PartNumber: pn,
					})
					if hErr != nil {
						t.Fatalf("HeadObject(partNumber=%d): %v", pn, hErr)
					}
					if headP.PartsCount != 3 || headP.PartChecksumValue != partChecksums[i] || headP.PartRange == nil ||
						headP.PartRange.Start != wantOffset || headP.PartRange.Length != int64(len(wantData)) || headP.PartRange.Total != int64(len(fullPayload)) {
						t.Fatalf("HeadObject(partNumber=%d) = count:%d cs:%q range:%+v", pn, headP.PartsCount, headP.PartChecksumValue, headP.PartRange)
					}

					getP, gErr := h.store.GetObject(h.ctx, storage.GetObjectInput{
						Bucket:     bkt.name,
						Key:        "mp-full-crc64.bin",
						PartNumber: pn,
					})
					if gErr != nil {
						t.Fatalf("GetObject(partNumber=%d): %v", pn, gErr)
					}
					gotData, _ := io.ReadAll(getP.Body)
					_ = getP.Body.Close()
					if getP.StatusCode != http.StatusPartialContent || getP.ContentRange == nil ||
						getP.ContentRange.Start != wantOffset || getP.ContentRange.Length != int64(len(wantData)) ||
						getP.Object.PartsCount != 3 || getP.Object.PartChecksumValue != partChecksums[i] ||
						!bytes.Equal(gotData, wantData) {
						t.Fatalf("GetObject(partNumber=%d) mismatch: status=%d range=%+v len=%d", pn, getP.StatusCode, getP.ContentRange, len(gotData))
					}
					wantOffset += int64(len(wantData))
				}

				// Out-of-bounds partNumber -> ErrInvalidRange.
				if _, err := h.store.GetObject(h.ctx, storage.GetObjectInput{Bucket: bkt.name, Key: "mp-full-crc64.bin", PartNumber: 4}); !errors.Is(err, storage.ErrInvalidRange) {
					t.Fatalf("GetObject(partNumber=4) err = %v, want ErrInvalidRange", err)
				}
				if _, err := h.store.HeadObject(h.ctx, storage.HeadObjectInput{Bucket: bkt.name, Key: "mp-full-crc64.bin", PartNumber: 4}); !errors.Is(err, storage.ErrInvalidRange) {
					t.Fatalf("HeadObject(partNumber=4) err = %v, want ErrInvalidRange", err)
				}
				// Simultaneous Range + PartNumber -> ErrInvalidRequest.
				if _, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
					Bucket:     bkt.name,
					Key:        "mp-full-crc64.bin",
					PartNumber: 1,
					Range:      &storage.ByteRange{Start: 0, End: 10},
				}); !errors.Is(err, storage.ErrInvalidRequest) {
					t.Fatalf("GetObject(Range+PartNumber) err = %v, want ErrInvalidRequest", err)
				}
			})

			// B. COMPOSITE SHA256 multipart upload + FULL_OBJECT CRC32C multipart upload.
			t.Run("COMPOSITE_SHA256_and_FULL_OBJECT_CRC32C", func(t *testing.T) {
				// COMPOSITE SHA256 (default type).
				upSHA, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
					Bucket:            bkt.name,
					Key:               "mp-comp-sha256.bin",
					ChecksumAlgorithm: storage.ChecksumSHA256,
				})
				if err != nil {
					t.Fatalf("CreateMultipartUpload(SHA256): %v", err)
				}
				if upSHA.ChecksumType != storage.ChecksumTypeComposite {
					t.Fatalf("SHA256 default type = %q, want COMPOSITE", upSHA.ChecksumType)
				}
				sp1, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-comp-sha256.bin",
					UploadID:      upSHA.UploadID,
					PartNumber:    1,
					ContentLength: int64(len(part1)),
					Body:          bytes.NewReader(part1),
				})
				if err != nil {
					t.Fatalf("UploadPart SHA256 1: %v", err)
				}
				sp2, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-comp-sha256.bin",
					UploadID:      upSHA.UploadID,
					PartNumber:    2,
					ContentLength: int64(len(part3)),
					Body:          bytes.NewReader(part3),
				})
				if err != nil {
					t.Fatalf("UploadPart SHA256 2: %v", err)
				}
				wantComp, err := storage.CombineCompositeChecksum(storage.ChecksumSHA256, []string{sp1.Checksum.Value, sp2.Checksum.Value})
				if err != nil {
					t.Fatalf("CombineCompositeChecksum: %v", err)
				}
				objSHA, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
					Bucket:                    bkt.name,
					Key:                       "mp-comp-sha256.bin",
					UploadID:                  upSHA.UploadID,
					ExpectedChecksumAlgorithm: storage.ChecksumSHA256,
					ExpectedChecksumType:      storage.ChecksumTypeComposite,
					ExpectedChecksum:          wantComp,
					Parts: []storage.CompletePart{
						{PartNumber: 1, ETag: sp1.ETag, ChecksumAlgorithm: storage.ChecksumSHA256, ChecksumValue: sp1.Checksum.Value},
						{PartNumber: 2, ETag: sp2.ETag, ChecksumAlgorithm: storage.ChecksumSHA256, ChecksumValue: sp2.Checksum.Value},
					},
				})
				if err != nil {
					t.Fatalf("CompleteMultipartUpload(SHA256): %v", err)
				}
				if objSHA.Checksum.Algorithm != storage.ChecksumSHA256 || objSHA.Checksum.Type != storage.ChecksumTypeComposite || objSHA.Checksum.Value != wantComp {
					t.Fatalf("completed SHA256 = %+v, want %q", objSHA.Checksum, wantComp)
				}

				// FULL_OBJECT CRC32C (explicit override of default COMPOSITE).
				up32C, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
					Bucket:            bkt.name,
					Key:               "mp-full-crc32c.bin",
					ChecksumAlgorithm: storage.ChecksumCRC32C,
					ChecksumType:      storage.ChecksumTypeFullObject,
				})
				if err != nil {
					t.Fatalf("CreateMultipartUpload(CRC32C FULL_OBJECT): %v", err)
				}
				cp1, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-full-crc32c.bin",
					UploadID:      up32C.UploadID,
					PartNumber:    1,
					ContentLength: int64(len(part1)),
					Body:          bytes.NewReader(part1),
				})
				if err != nil {
					t.Fatalf("UploadPart CRC32C 1: %v", err)
				}
				cp2, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
					Bucket:        bkt.name,
					Key:           "mp-full-crc32c.bin",
					UploadID:      up32C.UploadID,
					PartNumber:    2,
					ContentLength: int64(len(part3)),
					Body:          bytes.NewReader(part3),
				})
				if err != nil {
					t.Fatalf("UploadPart CRC32C 2: %v", err)
				}
				obj32C, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
					Bucket:   bkt.name,
					Key:      "mp-full-crc32c.bin",
					UploadID: up32C.UploadID,
					Parts: []storage.CompletePart{
						{PartNumber: 1, ETag: cp1.ETag},
						{PartNumber: 2, ETag: cp2.ETag},
					},
				})
				if err != nil {
					t.Fatalf("CompleteMultipartUpload(CRC32C FULL_OBJECT): %v", err)
				}
				joined13 := append(append([]byte(nil), part1...), part3...)
				want32C, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, joined13)
				if obj32C.Checksum.Algorithm != storage.ChecksumCRC32C || obj32C.Checksum.Type != storage.ChecksumTypeFullObject || obj32C.Checksum.Value != want32C {
					t.Fatalf("completed CRC32C FULL_OBJECT = %+v, want %q", obj32C.Checksum, want32C)
				}
			})

			// C. Single-part ?partNumber=1 (non-empty and 0-byte) & overwrite clears object_parts.
			t.Run("SinglePartAndOverwriteClearsObjectParts", func(t *testing.T) {
				if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
					Bucket:        bkt.name,
					Key:           "single-nonempty.bin",
					ContentLength: 5,
					Body:          strings.NewReader("hello"),
					Checksum:      storage.ChecksumSpec{Algorithm: storage.ChecksumCRC32},
				}); err != nil {
					t.Fatalf("PutObject single-nonempty: %v", err)
				}
				got1, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
					Bucket:     bkt.name,
					Key:        "single-nonempty.bin",
					PartNumber: 1,
				})
				if err != nil {
					t.Fatalf("GetObject single partNumber=1: %v", err)
				}
				b1, _ := io.ReadAll(got1.Body)
				_ = got1.Body.Close()
				if got1.StatusCode != http.StatusPartialContent || got1.ContentRange == nil || got1.ContentRange.ContentRangeHeader() != "bytes 0-4/5" || string(b1) != "hello" || got1.Object.PartsCount != 0 {
					t.Fatalf("single partNumber=1 = status:%d range:%+v body:%q parts:%d", got1.StatusCode, got1.ContentRange, b1, got1.Object.PartsCount)
				}
				if _, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
					Bucket:     bkt.name,
					Key:        "single-nonempty.bin",
					PartNumber: 2,
				}); !errors.Is(err, storage.ErrInvalidRange) {
					t.Fatalf("single partNumber=2 err = %v, want ErrInvalidRange", err)
				}

				if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
					Bucket:        bkt.name,
					Key:           "single-empty.bin",
					ContentLength: 0,
					Body:          bytes.NewReader(nil),
				}); err != nil {
					t.Fatalf("PutObject single-empty: %v", err)
				}
				gotEmpty, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
					Bucket:     bkt.name,
					Key:        "single-empty.bin",
					PartNumber: 1,
				})
				if err != nil {
					t.Fatalf("GetObject empty partNumber=1: %v", err)
				}
				bEmpty, _ := io.ReadAll(gotEmpty.Body)
				_ = gotEmpty.Body.Close()
				if gotEmpty.StatusCode != http.StatusOK || gotEmpty.ContentRange != nil || len(bEmpty) != 0 {
					t.Fatalf("empty partNumber=1 = status:%d range:%+v len:%d", gotEmpty.StatusCode, gotEmpty.ContentRange, len(bEmpty))
				}

				// Overwrite completed multipart object with single-part PutObject -> object_parts cleared!
				if _, err := h.store.PutObject(h.ctx, storage.PutObjectInput{
					Bucket:        bkt.name,
					Key:           "mp-comp-sha256.bin",
					ContentLength: 4,
					Body:          strings.NewReader("over"),
				}); err != nil {
					t.Fatalf("overwrite multipart with PutObject: %v", err)
				}
				lpAfter, err := h.store.ListObjectParts(h.ctx, storage.ListObjectPartsInput{
					Bucket: bkt.name,
					Key:    "mp-comp-sha256.bin",
				})
				if err != nil {
					t.Fatalf("ListObjectParts after overwrite: %v", err)
				}
				if lpAfter.TotalPartsCount != 0 || len(lpAfter.Parts) != 0 || lpAfter.Object.Checksum != (storage.ChecksumValues{}) {
					t.Fatalf("after overwrite: parts=%d checksum=%+v, want 0 and empty", lpAfter.TotalPartsCount, lpAfter.Object.Checksum)
				}
			})
		})
	}
}

func TestListObjectPartsAndCopyPartsVersioningDeleteMarkersAndMultiSegment(t *testing.T) {
	t.Parallel()
	h := newRouterHarness(t)

	for _, kind := range []storage.StorageType{storage.StorageCAS, storage.StorageMemory} {
		bktName := "ver-parts-" + string(kind)
		if _, err := h.store.CreateBucket(h.ctx, storage.CreateBucketInput{
			Name:        bktName,
			StorageType: kind,
		}); err != nil {
			t.Fatalf("CreateBucket(%s): %v", bktName, err)
		}
		if err := h.store.SetBucketVersioning(h.ctx, bktName, storage.VersioningEnabled); err != nil {
			t.Fatalf("SetBucketVersioning(%s): %v", bktName, err)
		}

		// Create a 2-part multipart object (v1) with CRC32 FULL_OBJECT.
		p1Data := bytes.Repeat([]byte("X"), storage.MinMultipartPartSize)
		p2Data := []byte("Y-suffix")
		up1, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
			Bucket:            bktName,
			Key:               "doc.bin",
			ChecksumAlgorithm: storage.ChecksumCRC32,
			ChecksumType:      storage.ChecksumTypeFullObject,
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", kind, err)
		}
		upP1, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket: bktName, Key: "doc.bin", UploadID: up1.UploadID, PartNumber: 1,
			ContentLength: int64(len(p1Data)), Body: bytes.NewReader(p1Data),
		})
		if err != nil {
			t.Fatalf("UploadPart 1: %v", err)
		}
		upP2, err := h.store.UploadPart(h.ctx, storage.UploadPartInput{
			Bucket: bktName, Key: "doc.bin", UploadID: up1.UploadID, PartNumber: 2,
			ContentLength: int64(len(p2Data)), Body: bytes.NewReader(p2Data),
		})
		if err != nil {
			t.Fatalf("UploadPart 2: %v", err)
		}
		v1, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
			Bucket: bktName, Key: "doc.bin", UploadID: up1.UploadID,
			Parts: []storage.CompletePart{
				{PartNumber: 1, ETag: upP1.ETag},
				{PartNumber: 2, ETag: upP2.ETag},
			},
		})
		if err != nil {
			t.Fatalf("CompleteMultipartUpload v1: %v", err)
		}

		// Multi-segment UploadPartCopy: copy the entire 2-segment v1 object into part 1 of a new upload!
		upMulti, err := h.store.CreateMultipartUpload(h.ctx, storage.CreateMultipartUploadInput{
			Bucket:            bktName,
			Key:               "multi-seg-copy.bin",
			ChecksumAlgorithm: storage.ChecksumCRC32C,
			ChecksumType:      storage.ChecksumTypeFullObject,
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload multi-seg: %v", err)
		}
		copiedPart, err := h.store.UploadPartCopy(h.ctx, storage.UploadPartCopyInput{
			SourceBucket:    bktName,
			SourceKey:       "doc.bin",
			SourceVersionID: v1.VersionID,
			DestBucket:      bktName,
			DestKey:         "multi-seg-copy.bin",
			UploadID:        upMulti.UploadID,
			PartNumber:      1,
		})
		if err != nil {
			t.Fatalf("UploadPartCopy multi-seg: %v", err)
		}
		multiObj, err := h.store.CompleteMultipartUpload(h.ctx, storage.CompleteMultipartUploadInput{
			Bucket: bktName, Key: "multi-seg-copy.bin", UploadID: upMulti.UploadID,
			Parts: []storage.CompletePart{{PartNumber: 1, ETag: copiedPart.ETag}},
		})
		if err != nil {
			t.Fatalf("CompleteMultipartUpload multi-seg: %v", err)
		}
		// Part 1 spans both underlying segments yet object_parts has exact 1 logical part!
		wantMultiFull := append(append([]byte(nil), p1Data...), p2Data...)
		wantMultiCRC32C, _ := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, wantMultiFull)
		if multiObj.PartsCount != 1 || multiObj.Checksum.Value != wantMultiCRC32C {
			t.Fatalf("multi-seg obj = parts:%d checksum:%+v, want parts:1 val:%s", multiObj.PartsCount, multiObj.Checksum, wantMultiCRC32C)
		}
		getMultiP1, err := h.store.GetObject(h.ctx, storage.GetObjectInput{
			Bucket: bktName, Key: "multi-seg-copy.bin", PartNumber: 1,
		})
		if err != nil {
			t.Fatalf("GetObject multi-seg part 1: %v", err)
		}
		gotMultiBytes, _ := io.ReadAll(getMultiP1.Body)
		_ = getMultiP1.Body.Close()
		if !bytes.Equal(gotMultiBytes, wantMultiFull) {
			t.Fatalf("multi-seg part 1 bytes len=%d, want %d", len(gotMultiBytes), len(wantMultiFull))
		}

		// Intra-store CopyObject of multipart v1 preserves object_parts zero-copy.
		copiedMP, err := h.store.CopyObject(h.ctx, storage.CopyObjectInput{
			SourceBucket:    bktName,
			SourceKey:       "doc.bin",
			SourceVersionID: v1.VersionID,
			DestBucket:      bktName,
			DestKey:         "doc-clone.bin",
		})
		if err != nil {
			t.Fatalf("CopyObject multipart clone: %v", err)
		}
		if copiedMP.PartsCount != 2 || copiedMP.Checksum != v1.Checksum {
			t.Fatalf("CopyObject multipart clone = parts:%d cs:%+v, want parts:2 cs:%+v", copiedMP.PartsCount, copiedMP.Checksum, v1.Checksum)
		}

		// Insert delete marker on doc.bin -> ListObjectParts unversioned returns DeleteMarkerError (404), explicit versionId returns DeleteMarkerError (405), and v1 remains readable!
		dmOut, err := h.store.DeleteObject(h.ctx, storage.DeleteObjectInput{Bucket: bktName, Key: "doc.bin"})
		if err != nil || !dmOut.DeleteMarker {
			t.Fatalf("DeleteObject delete marker: out=%+v err=%v", dmOut, err)
		}

		var dmErr *storage.DeleteMarkerError
		_, err = h.store.ListObjectParts(h.ctx, storage.ListObjectPartsInput{Bucket: bktName, Key: "doc.bin"})
		if !errors.As(err, &dmErr) || dmErr.MethodNotAllowed || !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("ListObjectParts(unversioned dm) err = %v, want 404 DeleteMarkerError", err)
		}

		dmErr = nil
		_, err = h.store.ListObjectParts(h.ctx, storage.ListObjectPartsInput{Bucket: bktName, Key: "doc.bin", VersionID: dmOut.VersionID})
		if !errors.As(err, &dmErr) || !dmErr.MethodNotAllowed || !errors.Is(err, storage.ErrMethodNotAllowed) {
			t.Fatalf("ListObjectParts(explicit dm) err = %v, want 405 DeleteMarkerError", err)
		}

		// Explicit v1 remains accessible via ListObjectParts and GetObject ?partNumber=2!
		v1Parts, err := h.store.ListObjectParts(h.ctx, storage.ListObjectPartsInput{
			Bucket: bktName, Key: "doc.bin", VersionID: v1.VersionID,
		})
		if err != nil || v1Parts.TotalPartsCount != 2 || len(v1Parts.Parts) != 2 {
			t.Fatalf("ListObjectParts(v1) = %+v (err=%v)", v1Parts, err)
		}
	}
}
