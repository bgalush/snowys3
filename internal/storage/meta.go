package storage

import (
	"crypto/md5" // #nosec G501 -- S3 multipart ETag specification requires MD5
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const (
	DefaultContentType     = "application/octet-stream"
	MaxUserMetadataBytes   = 2048
	MinMultipartPartSize   = 5 << 20 // 5 MiB
	MaxMultipartPartNumber = 10000
	EmptySHA256            = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	EmptyMD5               = "d41d8cd98f00b204e9800998ecf8427e"
	metaHeaderPrefix       = "x-amz-meta-"
)

// NormalizeContentType returns contentType trimmed, defaulting to application/octet-stream.
func NormalizeContentType(contentType string) string {
	trimmed := strings.TrimSpace(contentType)
	if trimmed == "" {
		return DefaultContentType
	}
	return trimmed
}

// NormalizeAndValidateUserMetadata normalizes x-amz-meta-* keys to lowercase without the
// "x-amz-meta-" prefix and enforces the 2048-byte limit across all
// ("x-amz-meta-" + lowercase key + value) pairs.
func NormalizeAndValidateUserMetadata(meta map[string]string) (map[string]string, error) {
	if len(meta) == 0 {
		return map[string]string{}, nil
	}
	out := make(map[string]string, len(meta))
	for rawKey, val := range meta {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		k = strings.TrimPrefix(k, metaHeaderPrefix)
		if k == "" {
			return nil, fmt.Errorf("%w: empty metadata key", ErrInvalidArgument)
		}
		out[k] = val
	}

	totalBytes := 0
	for k, v := range out {
		totalBytes += len(metaHeaderPrefix) + len(k) + len(v)
		if totalBytes > MaxUserMetadataBytes {
			return nil, ErrMetadataTooLarge
		}
	}
	return out, nil
}

// NormalizeETag trims optional whitespace, weak validator prefix ("W/"), and surrounding quotes.
func NormalizeETag(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "W/") {
		s = strings.TrimSpace(s[2:])
	}
	s = strings.TrimPrefix(s, "\"")
	s = strings.TrimSuffix(s, "\"")
	return s
}

// ComputeMultipartETag computes the S3 multipart ETag "<md5-of-raw-part-md5s>-N".
func ComputeMultipartETag(partETags []string) (string, error) {
	if len(partETags) == 0 {
		return "", fmt.Errorf("%w: multipart upload requires at least one part", ErrInvalidPart)
	}
	h := md5.New() // #nosec G401 -- S3 multipart ETag specification requires MD5
	for _, raw := range partETags {
		norm := NormalizeETag(raw)
		digest, err := hex.DecodeString(norm)
		if err != nil || len(digest) != md5.Size {
			return "", fmt.Errorf("%w: invalid part ETag %q", ErrInvalidPart, raw)
		}
		_, _ = h.Write(digest)
	}
	return fmt.Sprintf("%x-%d", h.Sum(nil), len(partETags)), nil
}

// EvaluatePreconditions evaluates HTTP/S3 preconditions in RFC 9110 precedence:
// If-Match -> If-Unmodified-Since -> If-None-Match -> If-Modified-Since.
//
// When isWrite is true (PutObject, CopyObject source/dest, UploadPartCopy source,
// CompleteMultipartUpload, RenameObject), If-Match against a missing target returns
// ErrNoSuchKey (404 per AWS S3 conditional writes), If-Match mismatch returns
// ErrPreconditionFailed (412), and If-None-Match / If-Modified-Since failures return
// ErrPreconditionFailed (412). When isWrite is false (GetObject, HeadObject),
// If-None-Match / If-Modified-Since failures return *NotModifiedError wrapping
// ErrNotModified (304) with the object's validator and HTTP header metadata.
func EvaluatePreconditions(obj *Object, cond Preconditions, isWrite bool) error {
	var objMod time.Time
	if obj != nil {
		objMod = obj.UpdatedAt.UTC().Truncate(time.Second)
	}

	if cond.IfMatch != "" {
		if obj == nil {
			if isWrite {
				return ErrNoSuchKey
			}
			return ErrPreconditionFailed
		}
		if !etagMatchesStrong(cond.IfMatch, obj.ETag) {
			return ErrPreconditionFailed
		}
	} else if cond.IfUnmodifiedSince != nil && obj != nil {
		ius := cond.IfUnmodifiedSince.UTC().Truncate(time.Second)
		if objMod.After(ius) {
			return ErrPreconditionFailed
		}
	}

	if cond.IfNoneMatch != "" {
		if obj != nil && etagMatchesWeak(cond.IfNoneMatch, obj.ETag) {
			if isWrite {
				return ErrPreconditionFailed
			}
			return newNotModifiedError(obj)
		}
	} else if cond.IfModifiedSince != nil && obj != nil {
		ims := cond.IfModifiedSince.UTC().Truncate(time.Second)
		if !objMod.After(ims) {
			if isWrite {
				return ErrPreconditionFailed
			}
			return newNotModifiedError(obj)
		}
	}

	return nil
}

func newNotModifiedError(obj *Object) *NotModifiedError {
	return &NotModifiedError{
		ETag:            obj.ETag,
		LastModified:    obj.UpdatedAt,
		Size:            obj.Size,
		ContentType:     obj.ContentType,
		ContentEncoding: obj.ContentEncoding,
		CacheControl:    obj.CacheControl,
		Expires:         obj.Expires,
	}
}

func isWeakETag(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), "W/")
}

// etagMatchesStrong implements RFC 9110 Section 8.8.3.2 strong comparison for If-Match:
// weak validators (W/"...") never match, while "*" matches any existing representation.
func etagMatchesStrong(headerVal, objETag string) bool {
	objWeak := isWeakETag(objETag)
	objNorm := NormalizeETag(objETag)
	for part := range strings.SplitSeq(headerVal, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if objWeak || isWeakETag(p) {
			continue
		}
		if objNorm != "" && NormalizeETag(p) == objNorm {
			return true
		}
	}
	return false
}

// etagMatchesWeak implements RFC 9110 Section 8.8.3.2 weak comparison for If-None-Match.
func etagMatchesWeak(headerVal, objETag string) bool {
	objNorm := NormalizeETag(objETag)
	for part := range strings.SplitSeq(headerVal, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if objNorm != "" && NormalizeETag(p) == objNorm {
			return true
		}
	}
	return false
}

// PrefixUpperBound returns the smallest byte string strictly greater than every string starting
// with prefix (for SQLite COLLATE BINARY index range scans), or ok=false if all bytes are 0xff.
func PrefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}

// ValidateUpdateBucketInput validates mutable fields on UpdateBucketInput.
func ValidateUpdateBucketInput(in UpdateBucketInput) error {
	if in.Name == "" {
		return ErrInvalidBucketName
	}
	if in.AnonymousAccess != nil && !in.AnonymousAccess.Valid() {
		return fmt.Errorf("%w: invalid anonymous access %q", ErrInvalidArgument, *in.AnonymousAccess)
	}
	if in.MaxBytes != nil && *in.MaxBytes < 0 {
		return fmt.Errorf("%w: max_bytes must be non-negative", ErrInvalidArgument)
	}
	if in.MaxObjects != nil && *in.MaxObjects < 0 {
		return fmt.Errorf("%w: max_objects must be non-negative", ErrInvalidArgument)
	}
	return nil
}

// GenerateVersionID generates a unique, URL-safe, opaque 32-character version ID
// (24 cryptographically random bytes encoded with raw base64url, no '=' padding, never "null").
func GenerateVersionID() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate version id: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(raw[:])
	if id == NullVersionID {
		return "", fmt.Errorf("generated reserved version id")
	}
	return id, nil
}

// ValidateVersioningStatus validates a target bucket versioning status ("enabled" or "suspended").
// Reverting a bucket to "unversioned" is not permitted.
func ValidateVersioningStatus(status VersioningStatus) error {
	switch status {
	case VersioningEnabled, VersioningSuspended:
		return nil
	case VersioningUnversioned:
		return fmt.Errorf("%w: invalid versioning status %q", ErrInvalidArgument, status)
	default:
		return fmt.Errorf("%w: invalid versioning status %q", ErrInvalidArgument, status)
	}
}
