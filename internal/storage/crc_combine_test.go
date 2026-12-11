package storage_test

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- S3 Additional Checksums specification requires SHA-1
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"hash/crc64"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

var (
	testCRC32CTable    = crc32.MakeTable(crc32.Castagnoli)
	testCRC64NVMETable = crc64.MakeTable(0x9a6c9329ac4bc9b5)
)

func TestCombineCRCKnownVectorsAndEdgeCases(t *testing.T) {
	t.Parallel()
	full := []byte("123456789")
	wantCRC32 := crc32.ChecksumIEEE(full)
	wantCRC32C := crc32.Checksum(full, testCRC32CTable)
	wantCRC64 := crc64.Checksum(full, testCRC64NVMETable)

	for split := 0; split <= len(full); split++ {
		a, b := full[:split], full[split:]
		if got := storage.CombineCRC32(crc32.ChecksumIEEE(a), crc32.ChecksumIEEE(b), int64(len(b))); got != wantCRC32 {
			t.Fatalf("split=%d CombineCRC32 = 0x%08x, want 0x%08x", split, got, wantCRC32)
		}
		if got := storage.CombineCRC32C(crc32.Checksum(a, testCRC32CTable), crc32.Checksum(b, testCRC32CTable), int64(len(b))); got != wantCRC32C {
			t.Fatalf("split=%d CombineCRC32C = 0x%08x, want 0x%08x", split, got, wantCRC32C)
		}
		if got := storage.CombineCRC64NVME(crc64.Checksum(a, testCRC64NVMETable), crc64.Checksum(b, testCRC64NVMETable), int64(len(b))); got != wantCRC64 {
			t.Fatalf("split=%d CombineCRC64NVME = 0x%016x, want 0x%016x", split, got, wantCRC64)
		}
	}

	if got := storage.CombineCRC32(0x12345678, 0, 0); got != 0x12345678 {
		t.Fatalf("CombineCRC32(len2=0) = 0x%08x", got)
	}
	if got := storage.CombineCRC32C(0x87654321, 0, -5); got != 0x87654321 {
		t.Fatalf("CombineCRC32C(len2=-5) = 0x%08x", got)
	}
	if got := storage.CombineCRC64NVME(0xdeadbeefcafebabe, 0, 0); got != 0xdeadbeefcafebabe {
		t.Fatalf("CombineCRC64NVME(len2=0) = 0x%016x", got)
	}

	bigA := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3, 0x7e}, 300_003)
	bigB := bytes.Repeat([]byte{0x11, 0x22, 0x33}, 700_001)
	bigFull := append(append([]byte(nil), bigA...), bigB...)
	if got, want := storage.CombineCRC32(crc32.ChecksumIEEE(bigA), crc32.ChecksumIEEE(bigB), int64(len(bigB))), crc32.ChecksumIEEE(bigFull); got != want {
		t.Fatalf("large CombineCRC32 = 0x%08x, want 0x%08x", got, want)
	}
	if got, want := storage.CombineCRC32C(crc32.Checksum(bigA, testCRC32CTable), crc32.Checksum(bigB, testCRC32CTable), int64(len(bigB))), crc32.Checksum(bigFull, testCRC32CTable); got != want {
		t.Fatalf("large CombineCRC32C = 0x%08x, want 0x%08x", got, want)
	}
	if got, want := storage.CombineCRC64NVME(crc64.Checksum(bigA, testCRC64NVMETable), crc64.Checksum(bigB, testCRC64NVMETable), int64(len(bigB))), crc64.Checksum(bigFull, testCRC64NVMETable); got != want {
		t.Fatalf("large CombineCRC64NVME = 0x%016x, want 0x%016x", got, want)
	}
}

func drawCRCRapidPart(t *rapid.T) []byte {
	switch rapid.IntRange(0, 3).Draw(t, "sizeChoice") {
	case 0:
		return nil
	case 1:
		return rapid.SliceOfN(rapid.Byte(), 1, 1).Draw(t, "singleByte")
	case 2:
		return rapid.SliceOfN(rapid.Byte(), 2, 64).Draw(t, "smallPart")
	default:
		return rapid.SliceOfN(rapid.Byte(), 65, 4096).Draw(t, "medPart")
	}
}

func assertFullObjectCombine(t *rapid.T, alg storage.ChecksumAlgorithm, parts [][]byte, concat []byte) {
	t.Helper()
	inputs := make([]storage.PartChecksumInput, len(parts))
	for i, p := range parts {
		val, err := storage.ComputeChecksumBase64(alg, p)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(%s): %v", alg, err)
		}
		inputs[i] = storage.PartChecksumInput{ChecksumValue: val, Size: int64(len(p))}
	}
	want, err := storage.ComputeChecksumBase64(alg, concat)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64(%s concat): %v", alg, err)
	}
	got, err := storage.CombineFullObjectChecksum(alg, inputs)
	if err != nil || got != want {
		t.Fatalf("CombineFullObjectChecksum(%s) = (%q, %v), want %q", alg, got, err, want)
	}
}

func TestCombineCRCPropertyRapid(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		numParts := rapid.IntRange(1, 8).Draw(rt, "numParts")
		parts := make([][]byte, numParts)
		var concat []byte
		for i := range numParts {
			parts[i] = drawCRCRapidPart(rt)
			concat = append(concat, parts[i]...)
		}
		for _, alg := range []storage.ChecksumAlgorithm{
			storage.ChecksumCRC32,
			storage.ChecksumCRC32C,
			storage.ChecksumCRC64NVME,
		} {
			assertFullObjectCombine(rt, alg, parts, concat)
		}
	})
}

func manualCompositeDigest(t *testing.T, alg storage.ChecksumAlgorithm, joined []byte) []byte {
	t.Helper()
	switch alg {
	case storage.ChecksumCRC32:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], crc32.ChecksumIEEE(joined))
		return b[:]
	case storage.ChecksumCRC32C:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], crc32.Checksum(joined, testCRC32CTable))
		return b[:]
	case storage.ChecksumSHA1:
		sum := sha1.Sum(joined) // #nosec G401 -- S3 Additional Checksums specification requires SHA-1
		return sum[:]
	case storage.ChecksumSHA256:
		sum := sha256.Sum256(joined)
		return sum[:]
	case storage.ChecksumNone, storage.ChecksumCRC64NVME:
		t.Fatalf("unexpected composite algorithm %q", alg)
		return nil
	default:
		t.Fatalf("unexpected composite algorithm %q", alg)
		return nil
	}
}

func TestCombineCompositeChecksumAndValidationMatrix(t *testing.T) {
	t.Parallel()

	t.Run("composite_algorithms", func(t *testing.T) {
		p1, p2 := []byte("hello "), []byte("world!")
		for _, alg := range []storage.ChecksumAlgorithm{
			storage.ChecksumCRC32, storage.ChecksumCRC32C, storage.ChecksumSHA1, storage.ChecksumSHA256,
		} {
			d1, err1 := storage.ComputeChecksumBase64(alg, p1)
			d2, err2 := storage.ComputeChecksumBase64(alg, p2)
			got, err3 := storage.CombineCompositeChecksum(alg, []string{d1, d2})
			if err1 != nil || err2 != nil || err3 != nil {
				t.Fatalf("composite(%s) errs: %v %v %v", alg, err1, err2, err3)
			}
			raw1, _ := base64.StdEncoding.DecodeString(d1)
			raw2, _ := base64.StdEncoding.DecodeString(d2)
			want := base64.StdEncoding.EncodeToString(manualCompositeDigest(t, alg, append(raw1, raw2...))) + "-2"
			if got != want {
				t.Fatalf("CombineCompositeChecksum(%s) = %q, want %q", alg, got, want)
			}
		}
	})

	t.Run("rejections", func(t *testing.T) {
		_, err := storage.CombineCompositeChecksum(storage.ChecksumCRC64NVME, []string{"rosUhgp5mIg="})
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRequest, "CRC64NVME composite")
		_, err = storage.CombineFullObjectChecksum(storage.ChecksumSHA256, []storage.PartChecksumInput{{ChecksumValue: "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=", Size: 9}})
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRequest, "SHA256 full_object")
		_, err = storage.CombineFullObjectChecksum(storage.ChecksumSHA1, []storage.PartChecksumInput{{ChecksumValue: "98O8HYCOBHMq32eZZczDTKeuNEE=", Size: 9}})
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRequest, "SHA1 full_object")
		_, err = storage.CombineCompositeChecksum(storage.ChecksumCRC32, nil)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidPart, "empty composite")
		_, err = storage.CombineFullObjectChecksum(storage.ChecksumCRC32, nil)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidPart, "empty full_object")
	})

	t.Run("validate_matrix", func(t *testing.T) {
		matrix := []struct {
			alg     storage.ChecksumAlgorithm
			typ     storage.ChecksumType
			want    storage.ChecksumType
			wantErr error
		}{
			{storage.ChecksumNone, storage.ChecksumTypeNone, storage.ChecksumTypeNone, nil},
			{storage.ChecksumNone, storage.ChecksumTypeFullObject, storage.ChecksumTypeNone, storage.ErrInvalidRequest},
			{storage.ChecksumNone, storage.ChecksumTypeComposite, storage.ChecksumTypeNone, storage.ErrInvalidRequest},
			{storage.ChecksumCRC64NVME, storage.ChecksumTypeNone, storage.ChecksumTypeFullObject, nil},
			{storage.ChecksumCRC64NVME, storage.ChecksumTypeFullObject, storage.ChecksumTypeFullObject, nil},
			{storage.ChecksumCRC64NVME, storage.ChecksumTypeComposite, storage.ChecksumTypeNone, storage.ErrInvalidRequest},
			{storage.ChecksumCRC32, storage.ChecksumTypeNone, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumCRC32, storage.ChecksumTypeComposite, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumCRC32, storage.ChecksumTypeFullObject, storage.ChecksumTypeFullObject, nil},
			{storage.ChecksumCRC32C, storage.ChecksumTypeNone, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumCRC32C, storage.ChecksumTypeComposite, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumCRC32C, storage.ChecksumTypeFullObject, storage.ChecksumTypeFullObject, nil},
			{storage.ChecksumSHA1, storage.ChecksumTypeNone, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumSHA1, storage.ChecksumTypeComposite, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumSHA1, storage.ChecksumTypeFullObject, storage.ChecksumTypeNone, storage.ErrInvalidRequest},
			{storage.ChecksumSHA256, storage.ChecksumTypeNone, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumSHA256, storage.ChecksumTypeComposite, storage.ChecksumTypeComposite, nil},
			{storage.ChecksumSHA256, storage.ChecksumTypeFullObject, storage.ChecksumTypeNone, storage.ErrInvalidRequest},
			{"MD5", storage.ChecksumTypeNone, storage.ChecksumTypeNone, storage.ErrInvalidArgument},
			{storage.ChecksumCRC32, "BOGUS", storage.ChecksumTypeNone, storage.ErrInvalidArgument},
		}
		for _, tc := range matrix {
			got, err := storage.ValidateMultipartChecksumConfig(tc.alg, tc.typ)
			if tc.wantErr != nil {
				storagetest.AssertErrIs(t, err, tc.wantErr, "ValidateMultipartChecksumConfig")
				continue
			}
			if err != nil || got != tc.want {
				t.Fatalf("ValidateMultipartChecksumConfig(%q, %q) = (%q, %v), want %q", tc.alg, tc.typ, got, err, tc.want)
			}
		}
	})
}
