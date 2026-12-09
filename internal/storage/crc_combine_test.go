package storage_test

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- S3 Additional Checksums specification requires SHA-1
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/crc64"
	"testing"

	"pgregory.net/rapid"

	"github.com/bgalush/snowys3/internal/storage"
)

var (
	testCRC32CTable    = crc32.MakeTable(crc32.Castagnoli)
	testCRC64NVMETable = crc64.MakeTable(0x9a6c9329ac4bc9b5)
)

func TestCombineCRCKnownVectorsAndEdgeCases(t *testing.T) {
	t.Parallel()
	// Split "123456789" at every possible boundary and verify all 3 CRC combine functions.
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

	// Negative / zero len2 returns crc1 unchanged.
	if got := storage.CombineCRC32(0x12345678, 0, 0); got != 0x12345678 {
		t.Fatalf("CombineCRC32(len2=0) = 0x%08x, want 0x12345678", got)
	}
	if got := storage.CombineCRC32C(0x87654321, 0, -5); got != 0x87654321 {
		t.Fatalf("CombineCRC32C(len2=-5) = 0x%08x, want 0x87654321", got)
	}
	if got := storage.CombineCRC64NVME(0xdeadbeefcafebabe, 0, 0); got != 0xdeadbeefcafebabe {
		t.Fatalf("CombineCRC64NVME(len2=0) = 0x%016x, want 0xdeadbeefcafebabe", got)
	}

	// Large multi-MiB payloads (non-power-of-two odd sizes).
	bigA := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3, 0x7e}, 300_003) // 1,500,015 bytes
	bigB := bytes.Repeat([]byte{0x11, 0x22, 0x33}, 700_001)             // 2,100,003 bytes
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

func TestCombineCRCPropertyRapid(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(t *rapid.T) {
		numParts := rapid.IntRange(1, 8).Draw(t, "numParts")
		parts := make([][]byte, numParts)
		var concat []byte
		for i := range numParts {
			// Include 0-byte, 1-byte, small, and larger parts.
			sizeChoice := rapid.IntRange(0, 3).Draw(t, "sizeChoice")
			var part []byte
			switch sizeChoice {
			case 0:
				part = nil
			case 1:
				part = rapid.SliceOfN(rapid.Byte(), 1, 1).Draw(t, "singleByte")
			case 2:
				part = rapid.SliceOfN(rapid.Byte(), 2, 64).Draw(t, "smallPart")
			default:
				part = rapid.SliceOfN(rapid.Byte(), 65, 4096).Draw(t, "medPart")
			}
			parts[i] = part
			concat = append(concat, part...)
		}

		var (
			crc32Inputs  = make([]storage.PartChecksumInput, numParts)
			crc32CInputs = make([]storage.PartChecksumInput, numParts)
			crc64Inputs  = make([]storage.PartChecksumInput, numParts)
		)
		for i, p := range parts {
			var b4 [4]byte
			binary.BigEndian.PutUint32(b4[:], crc32.ChecksumIEEE(p))
			crc32Inputs[i] = storage.PartChecksumInput{
				ChecksumValue: base64.StdEncoding.EncodeToString(b4[:]),
				Size:          int64(len(p)),
			}

			binary.BigEndian.PutUint32(b4[:], crc32.Checksum(p, testCRC32CTable))
			crc32CInputs[i] = storage.PartChecksumInput{
				ChecksumValue: base64.StdEncoding.EncodeToString(b4[:]),
				Size:          int64(len(p)),
			}

			var b8 [8]byte
			binary.BigEndian.PutUint64(b8[:], crc64.Checksum(p, testCRC64NVMETable))
			crc64Inputs[i] = storage.PartChecksumInput{
				ChecksumValue: base64.StdEncoding.EncodeToString(b8[:]),
				Size:          int64(len(p)),
			}
		}

		// Verify CombineFullObjectChecksum matches streaming digest of concatenated payload.
		want32, err := storage.ComputeChecksumBase64(storage.ChecksumCRC32, concat)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(CRC32): %v", err)
		}
		got32, err := storage.CombineFullObjectChecksum(storage.ChecksumCRC32, crc32Inputs)
		if err != nil {
			t.Fatalf("CombineFullObjectChecksum(CRC32): %v", err)
		}
		if got32 != want32 {
			t.Fatalf("CRC32 full-object mismatch: got %q, want %q", got32, want32)
		}

		want32C, err := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, concat)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(CRC32C): %v", err)
		}
		got32C, err := storage.CombineFullObjectChecksum(storage.ChecksumCRC32C, crc32CInputs)
		if err != nil {
			t.Fatalf("CombineFullObjectChecksum(CRC32C): %v", err)
		}
		if got32C != want32C {
			t.Fatalf("CRC32C full-object mismatch: got %q, want %q", got32C, want32C)
		}

		want64, err := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, concat)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(CRC64NVME): %v", err)
		}
		got64, err := storage.CombineFullObjectChecksum(storage.ChecksumCRC64NVME, crc64Inputs)
		if err != nil {
			t.Fatalf("CombineFullObjectChecksum(CRC64NVME): %v", err)
		}
		if got64 != want64 {
			t.Fatalf("CRC64NVME full-object mismatch: got %q, want %q", got64, want64)
		}
	})
}

func TestCombineCompositeChecksumAndValidationMatrix(t *testing.T) {
	t.Parallel()
	p1 := []byte("hello ")
	p2 := []byte("world!")

	// Verify composite checksum for all 4 COMPOSITE algorithms against manual raw digest concat.
	for _, alg := range []storage.ChecksumAlgorithm{
		storage.ChecksumCRC32,
		storage.ChecksumCRC32C,
		storage.ChecksumSHA1,
		storage.ChecksumSHA256,
	} {
		d1, err := storage.ComputeChecksumBase64(alg, p1)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(%s, p1): %v", alg, err)
		}
		d2, err := storage.ComputeChecksumBase64(alg, p2)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(%s, p2): %v", alg, err)
		}
		got, err := storage.CombineCompositeChecksum(alg, []string{d1, d2})
		if err != nil {
			t.Fatalf("CombineCompositeChecksum(%s): %v", alg, err)
		}

		raw1, _ := base64.StdEncoding.DecodeString(d1)
		raw2, _ := base64.StdEncoding.DecodeString(d2)
		joined := append(raw1, raw2...)

		var wantRaw []byte
		switch alg {
		case storage.ChecksumCRC32:
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], crc32.ChecksumIEEE(joined))
			wantRaw = b[:]
		case storage.ChecksumCRC32C:
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], crc32.Checksum(joined, testCRC32CTable))
			wantRaw = b[:]
		case storage.ChecksumSHA1:
			sum := sha1.Sum(joined) // #nosec G401 -- S3 Additional Checksums specification requires SHA-1
			wantRaw = sum[:]
		case storage.ChecksumSHA256:
			sum := sha256.Sum256(joined)
			wantRaw = sum[:]
		case storage.ChecksumNone, storage.ChecksumCRC64NVME:
			t.Fatalf("unexpected composite test algorithm %q", alg)
		}
		want := base64.StdEncoding.EncodeToString(wantRaw) + "-2"
		if got != want {
			t.Fatalf("CombineCompositeChecksum(%s) = %q, want %q", alg, got, want)
		}
	}

	// Error cases: CRC64NVME rejects COMPOSITE; SHA1/SHA256 reject FULL_OBJECT.
	if _, err := storage.CombineCompositeChecksum(storage.ChecksumCRC64NVME, []string{"rosUhgp5mIg="}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("CombineCompositeChecksum(CRC64NVME) err = %v, want ErrInvalidRequest", err)
	}
	if _, err := storage.CombineFullObjectChecksum(storage.ChecksumSHA256, []storage.PartChecksumInput{{ChecksumValue: "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=", Size: 9}}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("CombineFullObjectChecksum(SHA256) err = %v, want ErrInvalidRequest", err)
	}
	if _, err := storage.CombineFullObjectChecksum(storage.ChecksumSHA1, []storage.PartChecksumInput{{ChecksumValue: "98O8HYCOBHMq32eZZczDTKeuNEE=", Size: 9}}); !errors.Is(err, storage.ErrInvalidRequest) {
		t.Fatalf("CombineFullObjectChecksum(SHA1) err = %v, want ErrInvalidRequest", err)
	}
	if _, err := storage.CombineCompositeChecksum(storage.ChecksumCRC32, nil); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("CombineCompositeChecksum(empty) err = %v, want ErrInvalidPart", err)
	}
	if _, err := storage.CombineFullObjectChecksum(storage.ChecksumCRC32, nil); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("CombineFullObjectChecksum(empty) err = %v, want ErrInvalidPart", err)
	}

	// ValidateMultipartChecksumConfig full matrix.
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
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateMultipartChecksumConfig(%q, %q) err = %v, want %v", tc.alg, tc.typ, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ValidateMultipartChecksumConfig(%q, %q) unexpected err = %v", tc.alg, tc.typ, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateMultipartChecksumConfig(%q, %q) = %q, want %q", tc.alg, tc.typ, got, tc.want)
		}
	}
}
