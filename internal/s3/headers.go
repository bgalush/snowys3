package s3

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
)

// MaxObjectKeyBytes is the maximum UTF-8 byte length permitted for an S3 object key.
const MaxObjectKeyBytes = 1024

// HeaderWebsiteRedirectLocation is the S3 per-object redirect header.
const HeaderWebsiteRedirectLocation = "x-amz-website-redirect-location"

// ParseWebsiteRedirectLocationHeader parses and validates the optional
// x-amz-website-redirect-location header per AWS S3 (must start with "/",
// "http://", or "https://"; <= 2048 bytes; valid UTF-8; no CRLF/control chars).
func ParseWebsiteRedirectLocationHeader(h http.Header) (string, bool, error) {
	vals := headerValuesCI(h, HeaderWebsiteRedirectLocation)
	if len(vals) == 0 {
		return "", false, nil
	}
	if len(vals) > 1 {
		return "", false, invalidArgError("Multiple x-amz-website-redirect-location headers are not allowed.")
	}
	raw := vals[0]
	if raw == "" {
		return "", false, nil
	}
	if err := storage.ValidateWebsiteRedirectLocation(raw); err != nil {
		return "", false, err
	}
	return raw, true, nil
}

// CopySource holds the parsed bucket, key, and optional versionId from x-amz-copy-source.
type CopySource struct {
	Bucket    string
	Key       string
	VersionID string
}

// ParseCopySource strictly parses an S3 x-amz-copy-source header value
// ("[/]<bucket>/<url-encoded-key>[?versionId=<id>]").
// Extra query parameters, invalid percent-encoding, control characters,
// invalid bucket names, invalid UTF-8, NUL bytes, and keys > 1024 bytes are rejected.
func ParseCopySource(raw string) (CopySource, error) {
	if raw == "" {
		return CopySource{}, invalidArgError("x-amz-copy-source header is required.")
	}
	if hasHeaderControlChar(raw) {
		return CopySource{}, invalidArgError("x-amz-copy-source contains invalid control characters.")
	}

	s := strings.TrimPrefix(raw, "/")
	pathPart, queryPart, hasQuery := strings.Cut(s, "?")

	var versionID string
	if hasQuery {
		v, err := parseCopySourceQuery(queryPart)
		if err != nil {
			return CopySource{}, err
		}
		versionID = v
	}

	rawBucket, rawKey, ok := strings.Cut(pathPart, "/")
	if !ok || rawBucket == "" || rawKey == "" {
		return CopySource{}, invalidArgError("x-amz-copy-source must be formatted as bucket/key.")
	}

	bucket, err := url.PathUnescape(rawBucket)
	if err != nil || !naming.ValidBucketName(bucket) {
		return CopySource{}, invalidArgError("x-amz-copy-source specifies an invalid source bucket.")
	}

	key, err := decodeAndValidateObjectKey(rawKey, "x-amz-copy-source")
	if err != nil {
		return CopySource{}, err
	}

	return CopySource{
		Bucket:    bucket,
		Key:       key,
		VersionID: versionID,
	}, nil
}

func parseCopySourceQuery(queryPart string) (string, error) {
	if queryPart == "" {
		return "", invalidArgError("x-amz-copy-source contains an empty query string.")
	}
	var versionID string
	found := false
	for part := range strings.SplitSeq(queryPart, "&") {
		if part == "" {
			return "", invalidArgError("x-amz-copy-source contains a malformed query parameter.")
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq || k != "versionId" || found {
			return "", invalidArgError("x-amz-copy-source only supports a single versionId query parameter.")
		}
		decoded, err := url.PathUnescape(v)
		if err != nil || decoded == "" || !utf8.ValidString(decoded) || hasHeaderControlChar(decoded) || len(decoded) > MaxObjectKeyBytes {
			return "", invalidArgError("x-amz-copy-source specifies an invalid versionId.")
		}
		versionID = decoded
		found = true
	}
	if !found {
		return "", invalidArgError("x-amz-copy-source query is missing versionId.")
	}
	return versionID, nil
}

// ParseRenameSource strictly parses an S3 x-amz-rename-source header value for RenameObject
// within destBucket. It accepts either a URL-encoded key ("dir/file.parquet") or a same-bucket
// leading-slash path ("/<destBucket>/dir/file.parquet"), rejecting cross-bucket sources,
// any "?versionId=" or query string, invalid percent-encoding, NUL bytes, invalid UTF-8,
// and keys exceeding MaxObjectKeyBytes.
func ParseRenameSource(raw, destBucket string) (string, error) {
	if raw == "" || !naming.ValidBucketName(destBucket) {
		return "", invalidArgError("x-amz-rename-source and destination bucket are required.")
	}
	if hasHeaderControlChar(raw) {
		return "", invalidArgError("x-amz-rename-source contains invalid control characters.")
	}
	if strings.Contains(raw, "?") {
		return "", invalidArgError("x-amz-rename-source does not support query parameters or versionId.")
	}

	rawKey := raw
	if strings.HasPrefix(raw, "/") {
		rawBucket, remainder, ok := strings.Cut(raw[1:], "/")
		if !ok || rawBucket == "" || remainder == "" {
			return "", invalidArgError("x-amz-rename-source with leading slash must be formatted as /bucket/key.")
		}
		bucket, err := url.PathUnescape(rawBucket)
		if err != nil || bucket != destBucket {
			return "", invalidArgError("x-amz-rename-source must reference the same bucket as the destination.")
		}
		rawKey = remainder
	}

	return decodeAndValidateObjectKey(rawKey, "x-amz-rename-source")
}

func decodeAndValidateObjectKey(rawKey, headerName string) (string, error) {
	key, err := url.PathUnescape(rawKey)
	if err != nil {
		return "", invalidArgError(fmt.Sprintf("%s contains invalid URL encoding.", headerName))
	}
	if key == "" || !utf8.ValidString(key) || strings.ContainsRune(key, 0) {
		return "", invalidArgError(fmt.Sprintf("%s specifies an invalid source key.", headerName))
	}
	if len(key) > MaxObjectKeyBytes {
		return "", WrapError(http.StatusBadRequest, "KeyTooLongError", "Your key is too long.", ErrKeyTooLong)
	}
	return key, nil
}

// ParseCopySourceRange parses an S3 x-amz-copy-source-range header ("bytes=start-end").
func ParseCopySourceRange(raw string) (storage.ByteRange, error) {
	return storage.ParseCopySourceRange(raw)
}

// ParseHTTPRange parses a strict HTTP Range header ("bytes=start-end", "bytes=start-", or "bytes=-N").
func ParseHTTPRange(raw string) (storage.ByteRange, error) {
	return storage.ParseHTTPRange(raw)
}

// ResolveHTTPRange enforces the "bytes=" unit prefix and delegates resolution against
// objectSize to storage.ParseByteRange.
func ResolveHTTPRange(raw string, objectSize int64) (storage.ResolvedRange, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 6 || !strings.EqualFold(trimmed[:6], "bytes=") {
		return storage.ResolvedRange{}, storage.ErrInvalidRange
	}
	return storage.ParseByteRange(trimmed, objectSize)
}

// ParseMetadataDirective parses x-amz-metadata-directive ("COPY" or "REPLACE").
// Empty defaults to COPY (replace=false).
func ParseMetadataDirective(raw string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "", "COPY":
		return false, nil
	case "REPLACE":
		return true, nil
	default:
		return false, invalidArgError("x-amz-metadata-directive must be COPY or REPLACE.")
	}
}

// ParseHTTPTime parses an HTTP/S3 conditional timestamp header in RFC 9110 formats
// (RFC 1123 GMT, RFC 850, ANSIC) as well as RFC 1123Z and RFC 3339, normalizing to UTC.
func ParseHTTPTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" || hasHeaderControlChar(s) {
		return time.Time{}, invalidArgError("Invalid HTTP date header.")
	}
	if t, err := http.ParseTime(s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC1123Z, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, invalidArgError("Invalid HTTP date header.")
}

// ParsePreconditions parses standard HTTP conditional headers:
// If-Match, If-None-Match, If-Modified-Since, and If-Unmodified-Since.
func ParsePreconditions(h http.Header) (storage.Preconditions, error) {
	return parsePreconditionSet(h, "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since")
}

// ParseCopySourcePreconditions parses S3 copy-source conditional headers:
// x-amz-copy-source-if-match, x-amz-copy-source-if-none-match,
// x-amz-copy-source-if-modified-since, and x-amz-copy-source-if-unmodified-since.
func ParseCopySourcePreconditions(h http.Header) (storage.Preconditions, error) {
	return parsePreconditionSet(
		h,
		"x-amz-copy-source-if-match",
		"x-amz-copy-source-if-none-match",
		"x-amz-copy-source-if-modified-since",
		"x-amz-copy-source-if-unmodified-since",
	)
}

// ParseRenameSourcePreconditions parses S3 rename-source conditional headers:
// x-amz-rename-source-if-match, x-amz-rename-source-if-none-match,
// x-amz-rename-source-if-modified-since, and x-amz-rename-source-if-unmodified-since.
func ParseRenameSourcePreconditions(h http.Header) (storage.Preconditions, error) {
	return parsePreconditionSet(
		h,
		"x-amz-rename-source-if-match",
		"x-amz-rename-source-if-none-match",
		"x-amz-rename-source-if-modified-since",
		"x-amz-rename-source-if-unmodified-since",
	)
}

func parsePreconditionSet(h http.Header, ifMatchHdr, ifNoneMatchHdr, ifModHdr, ifUnmodHdr string) (storage.Preconditions, error) {
	if len(h) == 0 {
		return storage.Preconditions{}, nil
	}

	ifMatch, err := joinHeaderValues(headerValuesCI(h, ifMatchHdr), ifMatchHdr)
	if err != nil {
		return storage.Preconditions{}, err
	}
	ifNoneMatch, err := joinHeaderValues(headerValuesCI(h, ifNoneMatchHdr), ifNoneMatchHdr)
	if err != nil {
		return storage.Preconditions{}, err
	}
	ifModSince, err := parseOptionalHeaderTime(headerValuesCI(h, ifModHdr), ifModHdr)
	if err != nil {
		return storage.Preconditions{}, err
	}
	ifUnmodSince, err := parseOptionalHeaderTime(headerValuesCI(h, ifUnmodHdr), ifUnmodHdr)
	if err != nil {
		return storage.Preconditions{}, err
	}

	return storage.Preconditions{
		IfMatch:           ifMatch,
		IfNoneMatch:       ifNoneMatch,
		IfModifiedSince:   ifModSince,
		IfUnmodifiedSince: ifUnmodSince,
	}, nil
}

func joinHeaderValues(vals []string, headerName string) (string, error) {
	var cleaned []string
	for _, v := range vals {
		if hasHeaderControlChar(v) {
			return "", invalidArgError(fmt.Sprintf("%s contains invalid control characters.", headerName))
		}
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return strings.Join(cleaned, ", "), nil
}

func parseOptionalHeaderTime(vals []string, headerName string) (*time.Time, error) {
	var nonEmpty []string
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	if len(nonEmpty) == 0 {
		return nil, nil
	}
	if len(nonEmpty) > 1 {
		return nil, invalidArgError(fmt.Sprintf("Multiple %s headers are not allowed.", headerName))
	}
	t, err := ParseHTTPTime(nonEmpty[0])
	if err != nil {
		return nil, invalidArgError(fmt.Sprintf("Invalid date in %s header.", headerName))
	}
	return &t, nil
}

// ObjectHTTPHeaders holds the five standard S3 persisted object HTTP headers.
type ObjectHTTPHeaders struct {
	CacheControl       string
	ContentDisposition string
	ContentEncoding    string
	ContentLanguage    string
	Expires            string
}

// ExtractObjectHTTPHeaders extracts Cache-Control, Content-Disposition,
// Content-Encoding, Content-Language, and Expires from h, validating UTF-8 and
// rejecting control characters. When stripAWSChunked is true (for PutObject
// and CreateMultipartUpload, whether streaming or non-streaming), the framing
// token "aws-chunked" is stripped from Content-Encoding before persistence.
func ExtractObjectHTTPHeaders(h http.Header, stripAWSChunked bool) (ObjectHTTPHeaders, error) {
	if len(h) == 0 {
		return ObjectHTTPHeaders{}, nil
	}

	var out ObjectHTTPHeaders
	var err error

	if out.CacheControl, err = joinValidatedHeaderValues(headerValuesCI(h, "Cache-Control"), "Cache-Control"); err != nil {
		return ObjectHTTPHeaders{}, err
	}
	if out.ContentDisposition, err = joinValidatedHeaderValues(headerValuesCI(h, "Content-Disposition"), "Content-Disposition"); err != nil {
		return ObjectHTTPHeaders{}, err
	}
	if out.ContentEncoding, err = extractContentEncodingHeader(headerValuesCI(h, "Content-Encoding"), stripAWSChunked); err != nil {
		return ObjectHTTPHeaders{}, err
	}
	if out.ContentLanguage, err = joinValidatedHeaderValues(headerValuesCI(h, "Content-Language"), "Content-Language"); err != nil {
		return ObjectHTTPHeaders{}, err
	}
	if out.Expires, err = joinValidatedHeaderValues(headerValuesCI(h, "Expires"), "Expires"); err != nil {
		return ObjectHTTPHeaders{}, err
	}
	return out, nil
}

func joinValidatedHeaderValues(vals []string, headerName string) (string, error) {
	var cleaned []string
	for _, v := range vals {
		if !utf8.ValidString(v) || hasHeaderControlChar(v) {
			return "", invalidArgError(fmt.Sprintf("%s contains invalid characters.", headerName))
		}
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return strings.Join(cleaned, ", "), nil
}

func extractContentEncodingHeader(vals []string, stripAWSChunked bool) (string, error) {
	if !stripAWSChunked {
		return joinValidatedHeaderValues(vals, "Content-Encoding")
	}
	return stripAWSChunkedEncoding(vals)
}

func stripAWSChunkedEncoding(vals []string) (string, error) {
	var tokens []string
	for _, v := range vals {
		if !utf8.ValidString(v) || hasHeaderControlChar(v) {
			return "", invalidArgError("Content-Encoding contains invalid characters.")
		}
		for tok := range strings.SplitSeq(v, ",") {
			trimmed := strings.TrimSpace(tok)
			if trimmed == "" || strings.EqualFold(trimmed, "aws-chunked") {
				continue
			}
			tokens = append(tokens, trimmed)
		}
	}
	return strings.Join(tokens, ", "), nil
}

// ParseObjectTaggingHeader parses and validates the optional x-amz-tagging
// request header against object tag limits (at most MaxObjectTags).
func ParseObjectTaggingHeader(h http.Header) (map[string]string, error) {
	vals := headerValuesCI(h, "x-amz-tagging")
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, invalidArgError("Multiple x-amz-tagging headers are not allowed.")
	}
	tags, err := ParseTaggingHeader(vals[0])
	if err != nil {
		return nil, err
	}
	if err := ValidateTagSet(tags, MaxObjectTags); err != nil {
		return nil, err
	}
	return tags, nil
}

// ExtractUserMetadata extracts x-amz-meta-* headers into normalized lowercase keys
// (without the "x-amz-meta-" prefix), joining multi-value headers with ",", rejecting
// invalid control characters or non-UTF-8 values, and enforcing the 2048-byte metadata cap.
func ExtractUserMetadata(h http.Header) (map[string]string, error) {
	if len(h) == 0 {
		return map[string]string{}, nil
	}

	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	raw := make(map[string]string)
	for _, k := range keys {
		lower := strings.ToLower(k)
		metaKey, ok := strings.CutPrefix(lower, "x-amz-meta-")
		if !ok {
			continue
		}
		if metaKey == "" || !isValidHeaderToken(metaKey) {
			return nil, invalidArgError("Invalid x-amz-meta header name.")
		}
		joined, err := joinUserMetadataValues(h[k])
		if err != nil {
			return nil, err
		}
		if existing, exists := raw[metaKey]; exists {
			raw[metaKey] = existing + "," + joined
		} else {
			raw[metaKey] = joined
		}
	}

	return storage.NormalizeAndValidateUserMetadata(raw)
}

func joinUserMetadataValues(vals []string) (string, error) {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		if !utf8.ValidString(v) || hasHeaderControlChar(v) {
			return "", invalidArgError("x-amz-meta header value contains invalid characters.")
		}
		parts = append(parts, strings.TrimSpace(v))
	}
	return strings.Join(parts, ","), nil
}

// ChecksumHeaderName returns the canonical lowercase S3 checksum header name for alg,
// or "" if alg is ChecksumNone or unrecognized.
func ChecksumHeaderName(alg storage.ChecksumAlgorithm) string {
	switch alg {
	case storage.ChecksumCRC32:
		return "x-amz-checksum-crc32"
	case storage.ChecksumCRC32C:
		return "x-amz-checksum-crc32c"
	case storage.ChecksumSHA1:
		return "x-amz-checksum-sha1"
	case storage.ChecksumSHA256:
		return "x-amz-checksum-sha256"
	case storage.ChecksumCRC64NVME:
		return "x-amz-checksum-crc64nvme"
	case storage.ChecksumNone:
		return ""
	default:
		return ""
	}
}

// ChecksumAlgorithmFromHeader maps an S3 checksum header name (case-insensitively)
// to its corresponding storage.ChecksumAlgorithm.
func ChecksumAlgorithmFromHeader(name string) (storage.ChecksumAlgorithm, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x-amz-checksum-crc32":
		return storage.ChecksumCRC32, true
	case "x-amz-checksum-crc32c":
		return storage.ChecksumCRC32C, true
	case "x-amz-checksum-sha1":
		return storage.ChecksumSHA1, true
	case "x-amz-checksum-sha256":
		return storage.ChecksumSHA256, true
	case "x-amz-checksum-crc64nvme":
		return storage.ChecksumCRC64NVME, true
	default:
		return storage.ChecksumNone, false
	}
}

var allChecksumAlgorithms = []storage.ChecksumAlgorithm{
	storage.ChecksumCRC32,
	storage.ChecksumCRC32C,
	storage.ChecksumSHA1,
	storage.ChecksumSHA256,
	storage.ChecksumCRC64NVME,
}

// ParseChecksumHeaders parses Content-MD5, x-amz-checksum-algorithm,
// x-amz-sdk-checksum-algorithm, x-amz-checksum-{crc32,crc32c,sha1,sha256,crc64nvme},
// and x-amz-trailer headers into a validated storage.ChecksumSpec.
func ParseChecksumHeaders(h http.Header) (storage.ChecksumSpec, error) {
	if len(h) == 0 {
		return storage.ChecksumSpec{}, nil
	}

	contentMD5, err := singleOptionalHeader(h, "Content-MD5", storage.ErrInvalidDigest)
	if err != nil {
		return storage.ChecksumSpec{}, err
	}

	declaredAlg, err := parseDeclaredChecksumAlgorithm(h)
	if err != nil {
		return storage.ChecksumSpec{}, err
	}

	headerAlg, expected, err := parseUpfrontChecksumValue(h)
	if err != nil {
		return storage.ChecksumSpec{}, err
	}

	trailerAlg, err := parseChecksumTrailerHeader(h)
	if err != nil {
		return storage.ChecksumSpec{}, err
	}

	finalAlg, err := reconcileChecksumAlgorithms(declaredAlg, headerAlg, trailerAlg)
	if err != nil {
		return storage.ChecksumSpec{}, err
	}

	spec := storage.ChecksumSpec{
		ContentMD5: contentMD5,
		Algorithm:  finalAlg,
		Expected:   expected,
	}
	if _, err := storage.NewChecksumValidator(spec); err != nil {
		return storage.ChecksumSpec{}, err
	}
	return spec, nil
}

// ParseChecksumTypeHeader parses the optional x-amz-checksum-type header.
func ParseChecksumTypeHeader(h http.Header) (storage.ChecksumType, error) {
	raw, err := singleOptionalHeader(h, "x-amz-checksum-type", ErrInvalidArgument)
	if err != nil {
		return storage.ChecksumTypeNone, err
	}
	if raw == "" {
		return storage.ChecksumTypeNone, nil
	}
	typ, err := storage.ParseChecksumType(raw)
	if err != nil {
		return storage.ChecksumTypeNone, invalidArgError("Unsupported checksum type in x-amz-checksum-type.")
	}
	return typ, nil
}

// ParseChecksumModeHeader parses the optional x-amz-checksum-mode header on
// GetObject and HeadObject. Only "ENABLED" (case-insensitive) is accepted.
func ParseChecksumModeHeader(h http.Header) (bool, error) {
	raw, err := singleOptionalHeader(h, "x-amz-checksum-mode", ErrInvalidArgument)
	if err != nil {
		return false, err
	}
	if raw == "" {
		return false, nil
	}
	if strings.EqualFold(raw, "ENABLED") {
		return true, nil
	}
	return false, invalidArgError("Value for x-amz-checksum-mode header is invalid.")
}

// ParseMultipartCreateChecksumHeaders parses and validates x-amz-checksum-algorithm
// and x-amz-checksum-type headers for CreateMultipartUpload.
func ParseMultipartCreateChecksumHeaders(h http.Header) (storage.ChecksumAlgorithm, storage.ChecksumType, error) {
	if len(h) == 0 {
		return storage.ChecksumNone, storage.ChecksumTypeNone, nil
	}
	alg, err := parseDeclaredChecksumAlgorithm(h)
	if err != nil {
		return storage.ChecksumNone, storage.ChecksumTypeNone, err
	}
	typ, err := ParseChecksumTypeHeader(h)
	if err != nil {
		return storage.ChecksumNone, storage.ChecksumTypeNone, err
	}
	resolvedType, err := storage.ValidateMultipartChecksumConfig(alg, typ)
	if err != nil {
		return storage.ChecksumNone, storage.ChecksumTypeNone, err
	}
	return alg, resolvedType, nil
}

// ParseCopyChecksumAlgorithmHeader parses optional x-amz-checksum-algorithm /
// x-amz-sdk-checksum-algorithm headers for CopyObject.
func ParseCopyChecksumAlgorithmHeader(h http.Header) (storage.ChecksumAlgorithm, error) {
	if len(h) == 0 {
		return storage.ChecksumNone, nil
	}
	return parseDeclaredChecksumAlgorithm(h)
}

// ParseCompleteMultipartChecksumHeaders parses optional top-level x-amz-checksum-<alg>
// and x-amz-checksum-type headers for CompleteMultipartUpload.
func ParseCompleteMultipartChecksumHeaders(h http.Header) (storage.ChecksumAlgorithm, string, storage.ChecksumType, error) {
	if len(h) == 0 {
		return storage.ChecksumNone, "", storage.ChecksumTypeNone, nil
	}
	alg, expected, err := parseUpfrontChecksumValue(h)
	if err != nil {
		return storage.ChecksumNone, "", storage.ChecksumTypeNone, err
	}
	typ, err := ParseChecksumTypeHeader(h)
	if err != nil {
		return storage.ChecksumNone, "", storage.ChecksumTypeNone, err
	}
	return alg, expected, typ, nil
}

func parseDeclaredChecksumAlgorithm(h http.Header) (storage.ChecksumAlgorithm, error) {
	algA, err := parseSingleAlgorithmHeader(h, "x-amz-checksum-algorithm")
	if err != nil {
		return storage.ChecksumNone, err
	}
	algB, err := parseSingleAlgorithmHeader(h, "x-amz-sdk-checksum-algorithm")
	if err != nil {
		return storage.ChecksumNone, err
	}
	if algA != storage.ChecksumNone && algB != storage.ChecksumNone && algA != algB {
		return storage.ChecksumNone, invalidArgError("x-amz-checksum-algorithm and x-amz-sdk-checksum-algorithm must match.")
	}
	if algA != storage.ChecksumNone {
		return algA, nil
	}
	return algB, nil
}

func parseSingleAlgorithmHeader(h http.Header, name string) (storage.ChecksumAlgorithm, error) {
	raw, err := singleOptionalHeader(h, name, ErrInvalidArgument)
	if err != nil {
		return storage.ChecksumNone, err
	}
	if raw == "" {
		return storage.ChecksumNone, nil
	}
	alg, err := storage.ParseChecksumAlgorithm(raw)
	if err != nil {
		return storage.ChecksumNone, invalidArgError(fmt.Sprintf("Unsupported checksum algorithm in %s.", name))
	}
	return alg, nil
}

func parseUpfrontChecksumValue(h http.Header) (storage.ChecksumAlgorithm, string, error) {
	var foundAlg storage.ChecksumAlgorithm
	var foundVal string

	for _, alg := range allChecksumAlgorithms {
		hdrName := ChecksumHeaderName(alg)
		val, err := singleOptionalHeader(h, hdrName, storage.ErrInvalidDigest)
		if err != nil {
			return storage.ChecksumNone, "", err
		}
		if val == "" {
			continue
		}
		if foundAlg != storage.ChecksumNone {
			return storage.ChecksumNone, "", invalidArgError("Multiple x-amz-checksum-* value headers are not allowed.")
		}
		foundAlg = alg
		foundVal = val
	}

	return foundAlg, foundVal, nil
}

func parseChecksumTrailerHeader(h http.Header) (storage.ChecksumAlgorithm, error) {
	vals := headerValuesCI(h, "x-amz-trailer")
	if len(vals) == 0 {
		return storage.ChecksumNone, nil
	}

	var found storage.ChecksumAlgorithm
	for _, raw := range vals {
		if hasHeaderControlChar(raw) {
			return storage.ChecksumNone, invalidArgError("x-amz-trailer contains invalid control characters.")
		}
		if strings.TrimSpace(raw) == "" {
			return storage.ChecksumNone, invalidArgError("x-amz-trailer must not be empty.")
		}
		for token := range strings.SplitSeq(raw, ",") {
			name := strings.TrimSpace(token)
			if name == "" {
				return storage.ChecksumNone, invalidArgError("x-amz-trailer contains an empty header name.")
			}
			alg, ok := ChecksumAlgorithmFromHeader(name)
			if !ok {
				return storage.ChecksumNone, invalidArgError("Unsupported x-amz-trailer header.")
			}
			if found != storage.ChecksumNone {
				return storage.ChecksumNone, invalidArgError("Only a single checksum header is supported in x-amz-trailer.")
			}
			found = alg
		}
	}

	return found, nil
}

func reconcileChecksumAlgorithms(declared, header, trailer storage.ChecksumAlgorithm) (storage.ChecksumAlgorithm, error) {
	if header != storage.ChecksumNone && trailer != storage.ChecksumNone {
		return storage.ChecksumNone, invalidArgError("Cannot specify both an x-amz-checksum-* header and an x-amz-trailer checksum.")
	}
	if declared != storage.ChecksumNone && header != storage.ChecksumNone && declared != header {
		return storage.ChecksumNone, invalidArgError("Declared checksum algorithm does not match x-amz-checksum-* header.")
	}
	if declared != storage.ChecksumNone && trailer != storage.ChecksumNone && declared != trailer {
		return storage.ChecksumNone, invalidArgError("Declared checksum algorithm does not match x-amz-trailer header.")
	}
	switch {
	case header != storage.ChecksumNone:
		return header, nil
	case trailer != storage.ChecksumNone:
		return trailer, nil
	default:
		return declared, nil
	}
}

func singleOptionalHeader(h http.Header, name string, errSentinel error) (string, error) {
	vals := headerValuesCI(h, name)
	if len(vals) == 0 {
		return "", nil
	}
	if len(vals) > 1 {
		return "", WrapError(http.StatusBadRequest, MapError(errSentinel).Code, fmt.Sprintf("Multiple %s headers are not allowed.", name), errSentinel)
	}
	if hasHeaderControlChar(vals[0]) {
		return "", WrapError(http.StatusBadRequest, MapError(errSentinel).Code, fmt.Sprintf("%s contains invalid characters.", name), errSentinel)
	}
	trimmed := strings.TrimSpace(vals[0])
	if trimmed == "" {
		return "", WrapError(http.StatusBadRequest, MapError(errSentinel).Code, fmt.Sprintf("%s header must not be empty.", name), errSentinel)
	}
	return trimmed, nil
}

func headerValuesCI(h http.Header, name string) []string {
	var matchingKeys []string
	for k := range h {
		if strings.EqualFold(k, name) {
			matchingKeys = append(matchingKeys, k)
		}
	}
	if len(matchingKeys) == 0 {
		return nil
	}
	sort.Strings(matchingKeys)
	var vals []string
	for _, k := range matchingKeys {
		vals = append(vals, h[k]...)
	}
	return vals
}

func hasHeaderControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

func isValidHeaderToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isHTTPTChar(c) {
			return false
		}
	}
	return true
}

// isHTTPTChar reports whether c is a valid RFC 9110 HTTP token character.
func isHTTPTChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func invalidArgError(msg string) *APIError {
	return WrapError(http.StatusBadRequest, "InvalidArgument", msg, ErrInvalidArgument)
}
