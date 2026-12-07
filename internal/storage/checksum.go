package storage

import (
	"crypto/sha1" // #nosec G505 -- S3 Additional Checksums specification requires SHA-1
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
	"net/http"
	"strconv"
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

// ChecksumType identifies whether an S3 object checksum covers the full object
// ("FULL_OBJECT") or is a composite of part checksums ("COMPOSITE").
type ChecksumType string

const (
	ChecksumTypeNone       ChecksumType = ""
	ChecksumTypeFullObject ChecksumType = "FULL_OBJECT"
	ChecksumTypeComposite  ChecksumType = "COMPOSITE"
)

// ParseChecksumType normalizes and validates an S3 checksum type name.
func ParseChecksumType(raw string) (ChecksumType, error) {
	t := ChecksumType(strings.ToUpper(strings.TrimSpace(raw)))
	switch t {
	case ChecksumTypeNone:
		return ChecksumTypeNone, nil
	case ChecksumTypeFullObject, ChecksumTypeComposite:
		return t, nil
	default:
		return ChecksumTypeNone, fmt.Errorf("%w: unsupported checksum type %q", ErrInvalidArgument, raw)
	}
}

// Valid reports whether t is a recognized non-empty checksum type.
func (t ChecksumType) Valid() bool {
	return t == ChecksumTypeFullObject || t == ChecksumTypeComposite
}

// ValidateMultipartChecksumConfig validates an S3 multipart upload's checksum algorithm
// and optional checksum type, returning the resolved ChecksumType according to AWS S3 rules:
//   - ChecksumNone requires empty ChecksumType (else ErrInvalidRequest)
//   - CRC64NVME defaults to FULL_OBJECT and rejects COMPOSITE (ErrInvalidRequest)
//   - CRC32 and CRC32C default to COMPOSITE and allow both COMPOSITE and FULL_OBJECT
//   - SHA1 and SHA256 default to COMPOSITE and reject FULL_OBJECT (ErrInvalidRequest)
func ValidateMultipartChecksumConfig(alg ChecksumAlgorithm, typ ChecksumType) (ChecksumType, error) {
	var err error
	if alg != ChecksumNone {
		alg, err = ParseChecksumAlgorithm(string(alg))
		if err != nil {
			return ChecksumTypeNone, err
		}
	}
	if typ != ChecksumTypeNone {
		typ, err = ParseChecksumType(string(typ))
		if err != nil {
			return ChecksumTypeNone, err
		}
	}

	switch alg {
	case ChecksumNone:
		if typ != ChecksumTypeNone {
			return ChecksumTypeNone, fmt.Errorf("%w: checksum type %q requires a checksum algorithm", ErrInvalidRequest, typ)
		}
		return ChecksumTypeNone, nil
	case ChecksumCRC64NVME:
		if typ == ChecksumTypeComposite {
			return ChecksumTypeNone, fmt.Errorf("%w: CRC64NVME does not support COMPOSITE checksum type", ErrInvalidRequest)
		}
		return ChecksumTypeFullObject, nil
	case ChecksumCRC32, ChecksumCRC32C:
		if typ == ChecksumTypeNone {
			return ChecksumTypeComposite, nil
		}
		return typ, nil
	case ChecksumSHA1, ChecksumSHA256:
		if typ == ChecksumTypeFullObject {
			return ChecksumTypeNone, fmt.Errorf("%w: %s does not support FULL_OBJECT checksum type for multipart uploads", ErrInvalidRequest, alg)
		}
		return ChecksumTypeComposite, nil
	default:
		return ChecksumTypeNone, fmt.Errorf("%w: unsupported checksum algorithm %q", ErrInvalidArgument, alg)
	}
}

// NewChecksumHash returns a fresh hash.Hash implementing alg for any of the 5 S3 Additional Checksums.
func NewChecksumHash(alg ChecksumAlgorithm) (hash.Hash, error) {
	parsed, err := ParseChecksumAlgorithm(string(alg))
	if err != nil {
		return nil, err
	}
	switch parsed {
	case ChecksumCRC32:
		return crc32.NewIEEE(), nil
	case ChecksumCRC32C:
		return crc32.New(crc32CTable), nil
	case ChecksumSHA1:
		return sha1.New(), nil // #nosec G401 -- S3 Additional Checksums specification requires SHA-1
	case ChecksumSHA256:
		return sha256.New(), nil
	case ChecksumCRC64NVME:
		return crc64.New(crc64NVMETable), nil
	case ChecksumNone:
		return nil, fmt.Errorf("%w: checksum algorithm is required", ErrInvalidArgument)
	default:
		return nil, fmt.Errorf("%w: unsupported checksum algorithm %q", ErrInvalidArgument, alg)
	}
}

// ComputeChecksumBase64 computes the base64-encoded S3 checksum of data using alg.
func ComputeChecksumBase64(alg ChecksumAlgorithm, data []byte) (string, error) {
	h, err := NewChecksumHash(alg)
	if err != nil {
		return "", err
	}
	_, _ = h.Write(data)
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// ComputeChecksumReader streams r through alg and returns its base64-encoded S3 checksum.
func ComputeChecksumReader(alg ChecksumAlgorithm, r io.Reader) (string, error) {
	h, err := NewChecksumHash(alg)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// ValidatePartChecksumValue checks an optional base64 part checksum supplied at
// CompleteMultipartUpload against the stored part digest.
func ValidatePartChecksumValue(alg ChecksumAlgorithm, expectedRaw, actualStored string) error {
	trimmed := strings.TrimSpace(expectedRaw)
	if trimmed == "" {
		return nil
	}
	expectedBytes, err := decodeStrictBase64(trimmed, alg.digestSize())
	if err != nil {
		return fmt.Errorf("%w: invalid %s part checksum value", ErrInvalidDigest, alg)
	}
	actualBytes, err := decodeStrictBase64(strings.TrimSpace(actualStored), alg.digestSize())
	if err != nil || subtle.ConstantTimeCompare(expectedBytes, actualBytes) != 1 {
		return fmt.Errorf("%w: %s part checksum mismatch", ErrBadDigest, alg)
	}
	return nil
}

// ValidateCompleteObjectChecksum checks an optional top-level checksum supplied on
// CompleteMultipartUpload against the computed final object checksum.
func ValidateCompleteObjectChecksum(alg ChecksumAlgorithm, typ ChecksumType, expectedRaw, computed string) error {
	trimmed := strings.TrimSpace(expectedRaw)
	if trimmed == "" {
		return nil
	}
	if typ == ChecksumTypeComposite {
		compDigest, compParts, _ := strings.Cut(computed, "-")
		expDigest, expParts, hasDash := strings.Cut(trimmed, "-")
		expectedBytes, err := decodeStrictBase64(expDigest, alg.digestSize())
		if err != nil {
			return fmt.Errorf("%w: invalid %s composite checksum value", ErrInvalidDigest, alg)
		}
		if hasDash {
			n, convErr := strconv.Atoi(expParts)
			if convErr != nil || n < 1 || n > MaxMultipartPartNumber {
				return fmt.Errorf("%w: invalid %s composite checksum part count", ErrInvalidDigest, alg)
			}
		}
		actualBytes, err := decodeStrictBase64(compDigest, alg.digestSize())
		if err != nil || subtle.ConstantTimeCompare(expectedBytes, actualBytes) != 1 {
			return fmt.Errorf("%w: %s composite checksum mismatch", ErrBadDigest, alg)
		}
		if hasDash && expParts != compParts {
			return fmt.Errorf("%w: %s composite checksum part count mismatch", ErrBadDigest, alg)
		}
		return nil
	}

	expectedBytes, err := decodeStrictBase64(trimmed, alg.digestSize())
	if err != nil {
		return fmt.Errorf("%w: invalid %s checksum value", ErrInvalidDigest, alg)
	}
	actualBytes, err := decodeStrictBase64(strings.TrimSpace(computed), alg.digestSize())
	if err != nil || subtle.ConstantTimeCompare(expectedBytes, actualBytes) != 1 {
		return fmt.Errorf("%w: %s checksum mismatch", ErrBadDigest, alg)
	}
	return nil
}

// StoredPartSummary carries a stored multipart part's metadata needed for
// CompleteMultipartUpload checksum verification and final checksum combination.
type StoredPartSummary struct {
	PartNumber    int
	Size          int64
	ChecksumValue string
}

// PrepareUploadPartChecksum validates an UploadPart request's ChecksumSpec against
// the parent multipart upload's configured ChecksumAlgorithm.
func PrepareUploadPartChecksum(uploadAlg ChecksumAlgorithm, spec ChecksumSpec) (ChecksumSpec, error) {
	if spec.Algorithm != ChecksumNone {
		parsed, err := ParseChecksumAlgorithm(string(spec.Algorithm))
		if err != nil {
			return ChecksumSpec{}, err
		}
		spec.Algorithm = parsed
	} else if strings.TrimSpace(spec.Expected) != "" {
		return ChecksumSpec{}, fmt.Errorf("%w: expected checksum value provided without algorithm", ErrInvalidArgument)
	}

	if uploadAlg == ChecksumNone {
		return spec, nil
	}
	if spec.Algorithm != ChecksumNone && spec.Algorithm != uploadAlg {
		return ChecksumSpec{}, fmt.Errorf("%w: part checksum algorithm %q does not match multipart upload algorithm %q", ErrInvalidRequest, spec.Algorithm, uploadAlg)
	}
	spec.Algorithm = uploadAlg
	return spec, nil
}

// ResolveCompleteMultipartChecksum validates per-part and top-level checksum inputs for
// CompleteMultipartUpload and computes the final COMPOSITE or FULL_OBJECT checksum.
func ResolveCompleteMultipartChecksum(
	uploadAlg ChecksumAlgorithm,
	uploadType ChecksumType,
	submitted []CompletePart,
	stored []StoredPartSummary,
	in CompleteMultipartUploadInput,
) (ChecksumValues, error) {
	if uploadAlg == ChecksumNone {
		return ChecksumValues{}, rejectUnexpectedCompleteChecksums(submitted, in)
	}

	resolvedType, err := ValidateMultipartChecksumConfig(uploadAlg, uploadType)
	if err != nil {
		return ChecksumValues{}, err
	}
	if err := validateCompleteChecksumHeaders(uploadAlg, resolvedType, in); err != nil {
		return ChecksumValues{}, err
	}
	if err := validateSubmittedPartChecksums(uploadAlg, submitted, stored); err != nil {
		return ChecksumValues{}, err
	}

	finalVal, err := computeCombinedMultipartChecksum(uploadAlg, resolvedType, stored)
	if err != nil {
		return ChecksumValues{}, err
	}
	if err := ValidateCompleteObjectChecksum(uploadAlg, resolvedType, in.ExpectedChecksum, finalVal); err != nil {
		return ChecksumValues{}, err
	}

	return ChecksumValues{
		Algorithm: uploadAlg,
		Type:      resolvedType,
		Value:     finalVal,
	}, nil
}

func rejectUnexpectedCompleteChecksums(submitted []CompletePart, in CompleteMultipartUploadInput) error {
	if in.ExpectedChecksumAlgorithm != ChecksumNone || strings.TrimSpace(in.ExpectedChecksum) != "" || in.ExpectedChecksumType != ChecksumTypeNone {
		return fmt.Errorf("%w: checksum expectation supplied for multipart upload without checksum algorithm", ErrInvalidRequest)
	}
	for _, sub := range submitted {
		if sub.ChecksumAlgorithm != ChecksumNone || strings.TrimSpace(sub.ChecksumValue) != "" {
			return fmt.Errorf("%w: part checksum supplied for multipart upload without checksum algorithm", ErrInvalidRequest)
		}
	}
	return nil
}

func validateCompleteChecksumHeaders(uploadAlg ChecksumAlgorithm, resolvedType ChecksumType, in CompleteMultipartUploadInput) error {
	if in.ExpectedChecksumAlgorithm != ChecksumNone {
		expAlg, err := ParseChecksumAlgorithm(string(in.ExpectedChecksumAlgorithm))
		if err != nil {
			return err
		}
		if expAlg != uploadAlg {
			return fmt.Errorf("%w: expected checksum algorithm %q does not match upload algorithm %q", ErrInvalidRequest, expAlg, uploadAlg)
		}
	}
	if in.ExpectedChecksumType != ChecksumTypeNone {
		expType, err := ParseChecksumType(string(in.ExpectedChecksumType))
		if err != nil {
			return err
		}
		if expType != resolvedType {
			return fmt.Errorf("%w: expected checksum type %q does not match upload type %q", ErrInvalidRequest, expType, resolvedType)
		}
	}
	return nil
}

func validateSubmittedPartChecksums(uploadAlg ChecksumAlgorithm, submitted []CompletePart, stored []StoredPartSummary) error {
	for i, sub := range submitted {
		if sub.ChecksumAlgorithm != ChecksumNone {
			subAlg, err := ParseChecksumAlgorithm(string(sub.ChecksumAlgorithm))
			if err != nil {
				return err
			}
			if subAlg != uploadAlg {
				return fmt.Errorf("%w: part %d checksum algorithm %q does not match upload algorithm %q", ErrInvalidRequest, sub.PartNumber, subAlg, uploadAlg)
			}
		}
		if err := ValidatePartChecksumValue(uploadAlg, sub.ChecksumValue, stored[i].ChecksumValue); err != nil {
			return err
		}
	}
	return nil
}

func computeCombinedMultipartChecksum(uploadAlg ChecksumAlgorithm, resolvedType ChecksumType, stored []StoredPartSummary) (string, error) {
	if resolvedType == ChecksumTypeComposite {
		digests := make([]string, len(stored))
		for i, sp := range stored {
			digests[i] = sp.ChecksumValue
		}
		return CombineCompositeChecksum(uploadAlg, digests)
	}
	inputs := make([]PartChecksumInput, len(stored))
	for i, sp := range stored {
		inputs[i] = PartChecksumInput{
			ChecksumValue: sp.ChecksumValue,
			Size:          sp.Size,
		}
	}
	return CombineFullObjectChecksum(uploadAlg, inputs)
}

// ValidatePartNumber validates an optional completed-object partNumber parameter (0 = unset, 1..10000).
func ValidatePartNumber(partNumber int, hasRange bool) error {
	if partNumber == 0 {
		return nil
	}
	if hasRange {
		return fmt.Errorf("%w: cannot specify both Range and partNumber", ErrInvalidRequest)
	}
	if partNumber < 1 || partNumber > MaxMultipartPartNumber {
		return fmt.Errorf("%w: partNumber must be between 1 and %d", ErrInvalidArgument, MaxMultipartPartNumber)
	}
	return nil
}

// ResolveObjectPartSlice resolves a completed-object ?partNumber=N slice against object metadata
// and optional stored object_parts rows.
func ResolveObjectPartSlice(obj Object, parts []ObjectPart, partNumber int) (int, *ResolvedRange, string, error) {
	if partNumber < 1 || partNumber > MaxMultipartPartNumber {
		return 0, nil, "", fmt.Errorf("%w: partNumber must be between 1 and %d", ErrInvalidArgument, MaxMultipartPartNumber)
	}
	if len(parts) == 0 {
		if partNumber > 1 {
			return 0, nil, "", ErrInvalidRange
		}
		if obj.Size == 0 {
			return http.StatusOK, nil, obj.Checksum.Value, nil
		}
		r := &ResolvedRange{
			Start:  0,
			End:    obj.Size - 1,
			Length: obj.Size,
			Total:  obj.Size,
		}
		return http.StatusPartialContent, r, obj.Checksum.Value, nil
	}

	var matched *ObjectPart
	for i := range parts {
		if parts[i].PartNumber == partNumber {
			matched = &parts[i]
			break
		}
	}
	if matched == nil {
		return 0, nil, "", ErrInvalidRange
	}
	if matched.Size == 0 {
		return http.StatusOK, nil, matched.ChecksumValue, nil
	}
	r := &ResolvedRange{
		Start:  matched.ByteOffset,
		End:    matched.ByteOffset + matched.Size - 1,
		Length: matched.Size,
		Total:  obj.Size,
	}
	return http.StatusPartialContent, r, matched.ChecksumValue, nil
}

// NormalizeListObjectPartsInput validates and resolves defaults for ListObjectPartsInput.
func NormalizeListObjectPartsInput(in ListObjectPartsInput) (maxParts, marker int, err error) {
	if in.PartNumberMarker < 0 {
		return 0, 0, fmt.Errorf("%w: part-number-marker must be non-negative", ErrInvalidArgument)
	}
	if in.MaxParts < 0 || in.MaxParts > MaxObjectPartsMaxParts {
		return 0, 0, fmt.Errorf("%w: max-parts must be between 1 and %d", ErrInvalidArgument, MaxObjectPartsMaxParts)
	}
	maxParts = in.MaxParts
	if maxParts == 0 {
		maxParts = DefaultObjectPartsMaxParts
	}
	return maxParts, in.PartNumberMarker, nil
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
	Type      ChecksumType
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
