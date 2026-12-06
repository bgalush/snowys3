package storage

import (
	"crypto/sha1" // #nosec G505 -- S3 Additional Checksums specification requires SHA-1
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"strings"
)

// ChecksumAlgorithm identifies an S3 Additional Checksum algorithm.
type ChecksumAlgorithm string

const (
	ChecksumNone      ChecksumAlgorithm = ""
	ChecksumCRC32     ChecksumAlgorithm = "CRC32"
	ChecksumCRC32C    ChecksumAlgorithm = "CRC32C"
	ChecksumSHA1      ChecksumAlgorithm = "SHA1"
	ChecksumSHA256    ChecksumAlgorithm = "SHA256"
	ChecksumCRC64NVME ChecksumAlgorithm = "CRC64NVME"
)

// crc64NVMEPoly is the reflected CRC-64/NVME (Rocksoft) polynomial used by S3 CRC64NVME checksums.
const crc64NVMEPoly uint64 = 0x9a6c9329ac4bc9b5

var (
	crc32CTable    = crc32.MakeTable(crc32.Castagnoli)
	crc64NVMETable = crc64.MakeTable(crc64NVMEPoly)
)

// ParseChecksumAlgorithm normalizes and validates an S3 checksum algorithm name.
func ParseChecksumAlgorithm(raw string) (ChecksumAlgorithm, error) {
	alg := ChecksumAlgorithm(strings.ToUpper(strings.TrimSpace(raw)))
	switch alg {
	case ChecksumNone:
		return ChecksumNone, nil
	case ChecksumCRC32, ChecksumCRC32C, ChecksumSHA1, ChecksumSHA256, ChecksumCRC64NVME:
		return alg, nil
	default:
		return ChecksumNone, fmt.Errorf("%w: unsupported checksum algorithm %q", ErrInvalidArgument, raw)
	}
}

// Valid reports whether a is a recognized non-empty checksum algorithm.
func (a ChecksumAlgorithm) Valid() bool {
	switch a {
	case ChecksumCRC32, ChecksumCRC32C, ChecksumSHA1, ChecksumSHA256, ChecksumCRC64NVME:
		return true
	case ChecksumNone:
		return false
	default:
		return false
	}
}

func (a ChecksumAlgorithm) digestSize() int {
	switch a {
	case ChecksumCRC32, ChecksumCRC32C:
		return 4
	case ChecksumCRC64NVME:
		return 8
	case ChecksumSHA1:
		return sha1.Size
	case ChecksumSHA256:
		return 32
	case ChecksumNone:
		return 0
	default:
		return 0
	}
}

// ChecksumTrailer supplies an expected additional checksum parsed from aws-chunked trailers
// after the upload body reaches EOF.
type ChecksumTrailer struct {
	Algorithm ChecksumAlgorithm
	Expected  string
}

// ChecksumSpec configures single-pass Content-MD5 and S3 Additional Checksum verification
// for PutObject and UploadPart operations.
type ChecksumSpec struct {
	ContentMD5     string
	Algorithm      ChecksumAlgorithm
	Expected       string
	ResolveTrailer func() (ChecksumTrailer, error)
}

// ChecksumValues holds the computed S3 Additional Checksum for a committed object or part.
type ChecksumValues struct {
	Algorithm ChecksumAlgorithm
	Value     string
}

// ChecksumValidator computes optional additional checksums in a single pass alongside
// each backend's mandatory MD5 and SHA-256 hashes and validates expectations before commit.
type ChecksumValidator struct {
	spec        ChecksumSpec
	expectedMD5 []byte
	expectedAdd []byte
	extraHash   hash.Hash
}

// NewChecksumValidator validates upfront checksum specifications and initializes any
// incremental hash required beyond MD5 and SHA-256.
func NewChecksumValidator(spec ChecksumSpec) (*ChecksumValidator, error) {
	v := &ChecksumValidator{spec: spec}

	if trimmed := strings.TrimSpace(spec.ContentMD5); trimmed != "" {
		decoded, err := decodeStrictBase64(trimmed, 16)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid Content-MD5 header", ErrInvalidDigest)
		}
		v.expectedMD5 = decoded
	}

	if spec.Algorithm != ChecksumNone {
		alg, err := ParseChecksumAlgorithm(string(spec.Algorithm))
		if err != nil {
			return nil, err
		}
		v.spec.Algorithm = alg

		if trimmed := strings.TrimSpace(spec.Expected); trimmed != "" {
			decoded, err := decodeStrictBase64(trimmed, alg.digestSize())
			if err != nil {
				return nil, fmt.Errorf("%w: invalid %s checksum value", ErrInvalidDigest, alg)
			}
			v.expectedAdd = decoded
		}

		v.extraHash = newExtraHash(alg)
	} else if strings.TrimSpace(spec.Expected) != "" {
		return nil, fmt.Errorf("%w: expected checksum value provided without algorithm", ErrInvalidArgument)
	}

	return v, nil
}

func newExtraHash(alg ChecksumAlgorithm) hash.Hash {
	switch alg {
	case ChecksumCRC32:
		return crc32.NewIEEE()
	case ChecksumCRC32C:
		return crc32.New(crc32CTable)
	case ChecksumSHA1:
		return sha1.New() // #nosec G401 -- S3 Additional Checksums specification requires SHA-1
	case ChecksumCRC64NVME:
		// Go's hash/crc64.update already applies crc = ^crc on entry and return ^crc on exit
		// (0xffffffffffffffff init and xorout), matching S3's CRC-64/NVME specification.
		return crc64.New(crc64NVMETable)
	case ChecksumSHA256, ChecksumNone:
		return nil
	default:
		return nil
	}
}

// Writer returns an io.Writer to include in the upload's io.MultiWriter, or nil if no
// extra hash beyond MD5/SHA-256 is required.
func (v *ChecksumValidator) Writer() io.Writer {
	if v == nil || v.extraHash == nil {
		return nil
	}
	return v.extraHash
}

// Verify checks Content-MD5, any upfront additional checksum, and any deferred aws-chunked
// trailer checksum against the streamed payload's computed digests.
func (v *ChecksumValidator) Verify(md5Sum, sha256Sum []byte) (ChecksumValues, error) {
	if v == nil {
		return ChecksumValues{}, nil
	}
	if len(v.expectedMD5) > 0 && subtle.ConstantTimeCompare(md5Sum, v.expectedMD5) != 1 {
		return ChecksumValues{}, fmt.Errorf("%w: Content-MD5 mismatch", ErrBadDigest)
	}

	alg := v.spec.Algorithm
	expected := v.expectedAdd

	if v.spec.ResolveTrailer != nil {
		trailer, err := v.spec.ResolveTrailer()
		if err != nil {
			return ChecksumValues{}, err
		}
		if trailer.Algorithm != ChecksumNone {
			trailerAlg, parseErr := ParseChecksumAlgorithm(string(trailer.Algorithm))
			if parseErr != nil {
				return ChecksumValues{}, fmt.Errorf("%w: invalid trailer checksum algorithm %q", ErrInvalidDigest, trailer.Algorithm)
			}
			if alg != ChecksumNone && trailerAlg != alg {
				return ChecksumValues{}, fmt.Errorf("%w: trailer checksum algorithm %q mismatches declared %q", ErrInvalidDigest, trailerAlg, alg)
			}
			if alg == ChecksumNone {
				return ChecksumValues{}, fmt.Errorf("%w: trailer checksum %q was not declared before streaming", ErrInvalidDigest, trailerAlg)
			}
			decoded, err := decodeStrictBase64(strings.TrimSpace(trailer.Expected), alg.digestSize())
			if err != nil {
				return ChecksumValues{}, fmt.Errorf("%w: invalid trailer %s checksum", ErrInvalidDigest, alg)
			}
			expected = decoded
		}
	}

	if alg == ChecksumNone {
		return ChecksumValues{}, nil
	}

	actual := v.computedSum(alg, sha256Sum)
	if len(expected) > 0 && subtle.ConstantTimeCompare(actual, expected) != 1 {
		return ChecksumValues{}, fmt.Errorf("%w: %s checksum mismatch", ErrBadDigest, alg)
	}

	return ChecksumValues{
		Algorithm: alg,
		Value:     base64.StdEncoding.EncodeToString(actual),
	}, nil
}

func (v *ChecksumValidator) computedSum(alg ChecksumAlgorithm, sha256Sum []byte) []byte {
	if alg == ChecksumSHA256 {
		return sha256Sum
	}
	if v.extraHash != nil {
		return v.extraHash.Sum(nil)
	}
	return nil
}

func decodeStrictBase64(raw string, wantLen int) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(b) != wantLen {
		return nil, ErrInvalidDigest
	}
	return b, nil
}
