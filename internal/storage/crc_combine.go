package storage

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

// PartChecksumInput holds one completed part's base64-encoded checksum digest and byte size
// for zero-copy algebraic FULL_OBJECT CRC combination.
type PartChecksumInput struct {
	ChecksumValue string
	Size          int64
}

// Precomputed GF(2) zero-byte shift matrices: table[k] shifts a CRC state by 2^k zero bytes.
var (
	crc32IEEEShiftTables = buildGF2ShiftTable32(crc32.IEEE)
	crc32CShiftTables    = buildGF2ShiftTable32(crc32.Castagnoli)
	crc64NVMEShiftTables = buildGF2ShiftTable64(crc64NVMEPoly)
)

const maxShiftBits = 63 // int64 non-negative byte lengths use bits 0..62

func buildGF2ShiftTable32(poly uint32) [maxShiftBits][32]uint32 {
	var table [maxShiftBits][32]uint32
	// 1 zero bit shift matrix (reflected LSB-first polynomial).
	var m [32]uint32
	m[0] = poly
	for i := 1; i < 32; i++ {
		m[i] = 1 << (i - 1)
	}
	// Square 3 times: 1 bit -> 2 bits -> 4 bits -> 8 bits (1 zero byte).
	m = gf2Square32(m)
	m = gf2Square32(m)
	m = gf2Square32(m)

	table[0] = m
	for k := 1; k < maxShiftBits; k++ {
		table[k] = gf2Square32(table[k-1])
	}
	return table
}

func gf2Times32(mat *[32]uint32, vec uint32) uint32 {
	var sum uint32
	for i := 0; vec != 0; i++ {
		if vec&1 != 0 {
			sum ^= mat[i]
		}
		vec >>= 1
	}
	return sum
}

func gf2Square32(mat [32]uint32) [32]uint32 {
	var sq [32]uint32
	for i := range 32 {
		sq[i] = gf2Times32(&mat, mat[i])
	}
	return sq
}

func buildGF2ShiftTable64(poly uint64) [maxShiftBits][64]uint64 {
	var table [maxShiftBits][64]uint64
	// 1 zero bit shift matrix (reflected LSB-first polynomial).
	var m [64]uint64
	m[0] = poly
	for i := 1; i < 64; i++ {
		m[i] = 1 << (i - 1)
	}
	// Square 3 times: 1 bit -> 2 bits -> 4 bits -> 8 bits (1 zero byte).
	m = gf2Square64(m)
	m = gf2Square64(m)
	m = gf2Square64(m)

	table[0] = m
	for k := 1; k < maxShiftBits; k++ {
		table[k] = gf2Square64(table[k-1])
	}
	return table
}

func gf2Times64(mat *[64]uint64, vec uint64) uint64 {
	var sum uint64
	for i := 0; vec != 0; i++ {
		if vec&1 != 0 {
			sum ^= mat[i]
		}
		vec >>= 1
	}
	return sum
}

func gf2Square64(mat [64]uint64) [64]uint64 {
	var sq [64]uint64
	for i := range 64 {
		sq[i] = gf2Times64(&mat, mat[i])
	}
	return sq
}

func combineCRC32WithTable(table *[maxShiftBits][32]uint32, crc1, crc2 uint32, len2 int64) uint32 {
	if len2 <= 0 {
		return crc1
	}
	u := uint64(len2)
	for bit := 0; u != 0 && bit < maxShiftBits; bit++ {
		if u&1 != 0 {
			crc1 = gf2Times32(&table[bit], crc1)
		}
		u >>= 1
	}
	return crc1 ^ crc2
}

// CombineCRC32 algebraically computes CRC-32 (IEEE) of A||B given crc(A), crc(B), and len(B)
// in O(log len(B)) GF(2) matrix-vector products without reading A or B.
func CombineCRC32(crc1, crc2 uint32, len2 int64) uint32 {
	return combineCRC32WithTable(&crc32IEEEShiftTables, crc1, crc2, len2)
}

// CombineCRC32C algebraically computes CRC-32C (Castagnoli) of A||B given crc(A), crc(B), and len(B)
// in O(log len(B)) GF(2) matrix-vector products without reading A or B.
func CombineCRC32C(crc1, crc2 uint32, len2 int64) uint32 {
	return combineCRC32WithTable(&crc32CShiftTables, crc1, crc2, len2)
}

// CombineCRC64NVME algebraically computes CRC-64/NVME (Rocksoft reflected 0x9a6c9329ac4bc9b5)
// of A||B given crc(A), crc(B), and len(B) in O(log len(B)) GF(2) matrix-vector products
// without reading A or B.
func CombineCRC64NVME(crc1, crc2 uint64, len2 int64) uint64 {
	if len2 <= 0 {
		return crc1
	}
	u := uint64(len2)
	for bit := 0; u != 0 && bit < maxShiftBits; bit++ {
		if u&1 != 0 {
			crc1 = gf2Times64(&crc64NVMEShiftTables[bit], crc1)
		}
		u >>= 1
	}
	return crc1 ^ crc2
}

// CombineCompositeChecksum computes an S3 COMPOSITE multipart checksum of the form
// "<base64(alg(concat(raw_part_digests)))>-<N>" for CRC32, CRC32C, SHA1, or SHA256.
func CombineCompositeChecksum(alg ChecksumAlgorithm, partBase64Digests []string) (string, error) {
	if len(partBase64Digests) == 0 {
		return "", fmt.Errorf("%w: composite checksum requires at least one part", ErrInvalidPart)
	}
	parsedAlg, err := ParseChecksumAlgorithm(string(alg))
	if err != nil {
		return "", err
	}
	if _, err := ValidateMultipartChecksumConfig(parsedAlg, ChecksumTypeComposite); err != nil {
		return "", err
	}

	h, err := NewChecksumHash(parsedAlg)
	if err != nil {
		return "", err
	}
	wantLen := parsedAlg.digestSize()
	for i, raw := range partBase64Digests {
		digest, decErr := decodeStrictBase64(raw, wantLen)
		if decErr != nil {
			return "", fmt.Errorf("%w: invalid %s checksum on part %d", ErrInvalidDigest, parsedAlg, i+1)
		}
		_, _ = h.Write(digest)
	}
	return fmt.Sprintf("%s-%d", base64.StdEncoding.EncodeToString(h.Sum(nil)), len(partBase64Digests)), nil
}

// CombineFullObjectChecksum algebraically computes an S3 FULL_OBJECT multipart checksum
// for CRC32, CRC32C, or CRC64NVME strictly from each part's base64 digest and byte length.
func CombineFullObjectChecksum(alg ChecksumAlgorithm, parts []PartChecksumInput) (string, error) {
	if len(parts) == 0 {
		return "", fmt.Errorf("%w: full-object checksum requires at least one part", ErrInvalidPart)
	}
	parsedAlg, err := ParseChecksumAlgorithm(string(alg))
	if err != nil {
		return "", err
	}
	if _, err := ValidateMultipartChecksumConfig(parsedAlg, ChecksumTypeFullObject); err != nil {
		return "", err
	}

	switch parsedAlg {
	case ChecksumCRC32, ChecksumCRC32C:
		return combineFullObjectCRC32(parsedAlg, parts)
	case ChecksumCRC64NVME:
		return combineFullObjectCRC64NVME(parts)
	case ChecksumNone, ChecksumSHA1, ChecksumSHA256:
		return "", fmt.Errorf("%w: %s does not support FULL_OBJECT combination", ErrInvalidRequest, parsedAlg)
	default:
		return "", fmt.Errorf("%w: %s does not support FULL_OBJECT combination", ErrInvalidRequest, parsedAlg)
	}
}

func combineFullObjectCRC32(alg ChecksumAlgorithm, parts []PartChecksumInput) (string, error) {
	var acc uint32
	for i, p := range parts {
		if p.Size < 0 {
			return "", fmt.Errorf("%w: negative part size %d on part %d", ErrInvalidArgument, p.Size, i+1)
		}
		raw, err := decodeStrictBase64(p.ChecksumValue, 4)
		if err != nil {
			return "", fmt.Errorf("%w: invalid %s checksum on part %d", ErrInvalidDigest, alg, i+1)
		}
		partCRC := binary.BigEndian.Uint32(raw)
		if i == 0 {
			acc = partCRC
			continue
		}
		if alg == ChecksumCRC32 {
			acc = CombineCRC32(acc, partCRC, p.Size)
		} else {
			acc = CombineCRC32C(acc, partCRC, p.Size)
		}
	}
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], acc)
	return base64.StdEncoding.EncodeToString(out[:]), nil
}

func combineFullObjectCRC64NVME(parts []PartChecksumInput) (string, error) {
	var acc uint64
	for i, p := range parts {
		if p.Size < 0 {
			return "", fmt.Errorf("%w: negative part size %d on part %d", ErrInvalidArgument, p.Size, i+1)
		}
		raw, err := decodeStrictBase64(p.ChecksumValue, 8)
		if err != nil {
			return "", fmt.Errorf("%w: invalid CRC64NVME checksum on part %d", ErrInvalidDigest, i+1)
		}
		partCRC := binary.BigEndian.Uint64(raw)
		if i == 0 {
			acc = partCRC
			continue
		}
		acc = CombineCRC64NVME(acc, partCRC, p.Size)
	}
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], acc)
	return base64.StdEncoding.EncodeToString(out[:]), nil
}
