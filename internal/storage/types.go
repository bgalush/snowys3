package storage

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type StorageType string

const (
	StorageCAS      StorageType = "cas"
	StorageFiletree StorageType = "filetree"
	StorageMemory   StorageType = "memory"
)

// Valid reports whether t is a recognized storage backend type.
func (t StorageType) Valid() bool {
	switch t {
	case StorageCAS, StorageFiletree, StorageMemory:
		return true
	default:
		return false
	}
}

// ParseStorageType validates and returns a StorageType or ErrInvalidStorageType.
func ParseStorageType(raw string) (StorageType, error) {
	t := StorageType(strings.ToLower(strings.TrimSpace(raw)))
	if !t.Valid() {
		return "", fmt.Errorf("%w: %q", ErrInvalidStorageType, raw)
	}
	return t, nil
}

type AnonymousAccess string

const (
	AccessPrivate  AnonymousAccess = "private"
	AccessDownload AnonymousAccess = "download"
	AccessPublic   AnonymousAccess = "public"
)

// Valid reports whether a is a recognized anonymous access level.
func (a AnonymousAccess) Valid() bool {
	switch a {
	case AccessPrivate, AccessDownload, AccessPublic:
		return true
	default:
		return false
	}
}

// VersioningStatus represents a bucket's versioning lifecycle state.
type VersioningStatus string

const (
	VersioningUnversioned VersioningStatus = "unversioned"
	VersioningEnabled     VersioningStatus = "enabled"
	VersioningSuspended   VersioningStatus = "suspended"

	// NullVersionID is the canonical S3 version identifier for unversioned and
	// suspended-versioning objects and delete markers.
	NullVersionID = "null"
)

// Valid reports whether s is a recognized bucket versioning status.
func (s VersioningStatus) Valid() bool {
	switch s {
	case VersioningUnversioned, VersioningEnabled, VersioningSuspended:
		return true
	default:
		return false
	}
}

// String returns the canonical wire/SQL string representation of s.
func (s VersioningStatus) String() string {
	return string(s)
}

// BlobEncoding identifies the on-disk/in-RAM encoding of a CAS/memory blob payload.
type BlobEncoding string

const (
	BlobEncodingRaw         BlobEncoding = "raw"
	BlobEncodingAES256GCMV1 BlobEncoding = "aes256gcm-v1"
)

// Valid reports whether e is a recognized blob encoding.
func (e BlobEncoding) Valid() bool {
	switch e {
	case BlobEncodingRaw, BlobEncodingAES256GCMV1:
		return true
	default:
		return false
	}
}

// String returns the canonical wire/SQL string representation of e.
func (e BlobEncoding) String() string {
	return string(e)
}

// ObjectOwnershipBucketOwnerEnforced is SnowyS3's supported S3 object ownership mode.
const ObjectOwnershipBucketOwnerEnforced = "BucketOwnerEnforced"

type Bucket struct {
	ID                  int64
	Name                string
	StorageType         StorageType
	OwnerID             *int64
	AnonymousAccess     AnonymousAccess
	CORSRules           string
	VersioningStatus    VersioningStatus // "unversioned" | "enabled" | "suspended"
	ObjectLockEnabled   bool
	ObjectLockDefault   *ObjectLockDefaultRetention
	DefaultSSEAlgorithm SSEAlgorithm // "" | "AES256"
	PublicAccessBlock   *PublicAccessBlock
	WebsiteConfig       *WebsiteConfig
	NotificationConfig  string
	OwnershipControls   string // "" (unset/deleted) | "BucketOwnerEnforced"
	LifecycleJSON       string
	MaxBytes            int64
	MaxObjects          int64
	LogicalBytes        int64
	ObjectCount         int64
	DirtyScan           bool
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type Object struct {
	ID                      int64
	BucketID                int64
	Key                     string
	VersionID               string // "null" in v1 / unversioned
	IsLatest                bool   // true in v1 / unversioned
	IsDeleteMarker          bool
	NoncurrentSince         *time.Time
	Size                    int64
	ETag                    string // unquoted lowercase hex or "<md5>-<N>"
	SHA256                  *string
	ContentType             string
	CacheControl            string
	ContentDisposition      string
	ContentEncoding         string
	ContentLanguage         string
	Expires                 string
	UserMetadata            map[string]string
	TagCount                int
	FileMtimeNs             *int64
	CorruptedAt             *time.Time
	LastVerifiedAt          *time.Time
	Checksum                ChecksumValues
	PartsCount              int              // 0 for single-part objects; N >= 1 for completed multipart objects
	PartChecksumValue       string           // populated when HeadObject/GetObject specifies PartNumber > 0
	PartRange               *ResolvedRange   // populated when HeadObject/GetObject specifies PartNumber > 0 for non-empty slices
	CopySourceVersionID     string           // populated by CopyObject when source bucket is versioned or suspended
	Retention               *ObjectRetention // nil when unset
	LegalHold               LegalHoldStatus  // "" | "ON" | "OFF"
	SSEAlgorithm            SSEAlgorithm     // "" | "AES256"
	SSECustomerAlgorithm    SSEAlgorithm     // "" | "AES256"
	SSECustomerKeyMD5       string
	WebsiteRedirectLocation string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

// ObjectPart records a completed multipart object's logical 1-based part boundary
// and optional part checksum digest, uniform across cas, filetree, and memory.
type ObjectPart struct {
	PartNumber    int
	ByteOffset    int64
	Size          int64
	ETag          string
	ChecksumValue string
}

type Blob struct {
	ID                int64
	SHA256            string
	Size              int64
	StoredSize        int64
	Encoding          BlobEncoding // "raw" | "aes256gcm-v1"
	StorageKey        string
	WrappedDEK        *string
	ChunkSize         int
	NoncePrefix       *string
	SSECustomerKeyMD5 *string
	SSECustomerKey    []byte // ephemeral in-memory key for SSE-C OpenRange; NEVER persisted
	CorruptedAt       *time.Time
}

type ObjectSegment struct {
	ID         int64
	ObjectID   int64
	Seq        int
	ByteOffset int64
	BlobOffset int64
	Size       int64
	BlobID     int64
}

type Preconditions struct {
	IfMatch           string
	IfNoneMatch       string
	IfModifiedSince   *time.Time
	IfUnmodifiedSince *time.Time
}

// ByteRange represents a single HTTP/S3 byte range request.
// For closed ranges (start-end): Start >= 0, End >= Start, Suffix == 0.
// For open-ended ranges (start-): Start >= 0, End == -1, Suffix == 0.
// For suffix ranges (-N): Suffix > 0.
type ByteRange struct {
	Start  int64
	End    int64
	Suffix int64
}

// ResolvedRange represents a validated, inclusive [Start, End] byte range against Total bytes.
type ResolvedRange struct {
	Start  int64
	End    int64
	Length int64
	Total  int64
}

// ContentRangeHeader formats the HTTP Content-Range header value.
func (r ResolvedRange) ContentRangeHeader() string {
	return fmt.Sprintf("bytes %d-%d/%d", r.Start, r.End, r.Total)
}

// Resolve validates and resolves ByteRange against objectSize, returning ErrInvalidRange on 0-byte
// objects or malformed/unsatisfiable ranges.
func (r ByteRange) Resolve(objectSize int64) (ResolvedRange, error) {
	if objectSize <= 0 {
		return ResolvedRange{}, ErrInvalidRange
	}
	if r.Suffix < 0 {
		return ResolvedRange{}, ErrInvalidRange
	}
	if r.Suffix > 0 {
		start := objectSize - r.Suffix
		if start < 0 {
			start = 0
		}
		end := objectSize - 1
		return ResolvedRange{
			Start:  start,
			End:    end,
			Length: end - start + 1,
			Total:  objectSize,
		}, nil
	}
	if r.Start < 0 || r.Start >= objectSize {
		return ResolvedRange{}, ErrInvalidRange
	}
	if r.End == -1 {
		end := objectSize - 1
		return ResolvedRange{
			Start:  r.Start,
			End:    end,
			Length: end - r.Start + 1,
			Total:  objectSize,
		}, nil
	}
	if r.End < -1 || r.End < r.Start {
		return ResolvedRange{}, ErrInvalidRange
	}
	end := r.End
	if end >= objectSize {
		end = objectSize - 1
	}
	return ResolvedRange{
		Start:  r.Start,
		End:    end,
		Length: end - r.Start + 1,
		Total:  objectSize,
	}, nil
}

// ResolveCopyRange strictly validates and resolves a closed copy-source ByteRange
// ("bytes=start-end") against objectSize without clamping End to objectSize-1.
func (r ByteRange) ResolveCopyRange(objectSize int64) (ResolvedRange, error) {
	if objectSize <= 0 || r.Suffix != 0 || r.Start < 0 || r.End < r.Start || r.End >= objectSize {
		return ResolvedRange{}, ErrInvalidRange
	}
	return ResolvedRange{
		Start:  r.Start,
		End:    r.End,
		Length: r.End - r.Start + 1,
		Total:  objectSize,
	}, nil
}

// ParseByteRange parses a range string ("bytes=start-end", "bytes=start-", "bytes=-N", or the
// bare range spec without the "bytes=" prefix) and resolves it against objectSize.
func ParseByteRange(spec string, objectSize int64) (ResolvedRange, error) {
	s := strings.TrimSpace(spec)
	if len(s) >= 6 && strings.EqualFold(s[:6], "bytes=") {
		s = s[6:]
	}
	br, err := parseRangeSpec(s)
	if err != nil {
		return ResolvedRange{}, err
	}
	return br.Resolve(objectSize)
}

// ParseHTTPRange parses an HTTP Range header ("bytes=start-end", "bytes=start-", or "bytes=-N").
func ParseHTTPRange(header string) (ByteRange, error) {
	s := strings.TrimSpace(header)
	if len(s) < 6 || !strings.EqualFold(s[:6], "bytes=") {
		return ByteRange{}, ErrInvalidRange
	}
	return parseRangeSpec(s[6:])
}

// ParseCopySourceRange parses an S3 x-amz-copy-source-range header ("bytes=start-end").
func ParseCopySourceRange(header string) (ByteRange, error) {
	s := strings.TrimSpace(header)
	if len(s) < 6 || !strings.EqualFold(s[:6], "bytes=") {
		return ByteRange{}, ErrInvalidRange
	}
	br, err := parseRangeSpec(s[6:])
	if err != nil {
		return ByteRange{}, err
	}
	if br.Suffix != 0 || br.End < 0 {
		return ByteRange{}, ErrInvalidRange
	}
	return br, nil
}

func parseRangeSpec(spec string) (ByteRange, error) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, ",") {
		return ByteRange{}, ErrInvalidRange
	}
	dash := strings.IndexByte(s, '-')
	if dash < 0 || strings.IndexByte(s[dash+1:], '-') >= 0 {
		return ByteRange{}, ErrInvalidRange
	}
	startStr := strings.TrimSpace(s[:dash])
	endStr := strings.TrimSpace(s[dash+1:])

	if startStr == "" && endStr == "" {
		return ByteRange{}, ErrInvalidRange
	}
	if startStr == "" {
		n, err := parseNonNegDigits(endStr)
		if err != nil || n <= 0 {
			return ByteRange{}, ErrInvalidRange
		}
		return ByteRange{Suffix: n, End: -1}, nil
	}
	start, err := parseNonNegDigits(startStr)
	if err != nil {
		return ByteRange{}, ErrInvalidRange
	}
	if endStr == "" {
		return ByteRange{Start: start, End: -1}, nil
	}
	end, err := parseNonNegDigits(endStr)
	if err != nil || end < start {
		return ByteRange{}, ErrInvalidRange
	}
	return ByteRange{Start: start, End: end}, nil
}

func parseNonNegDigits(s string) (int64, error) {
	if s == "" {
		return 0, ErrInvalidRange
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrInvalidRange
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, ErrInvalidRange
	}
	return v, nil
}

type CreateBucketInput struct {
	Name              string
	StorageType       StorageType
	OwnerID           *int64
	AnonymousAccess   AnonymousAccess
	CORSRules         string
	MaxBytes          int64
	MaxObjects        int64
	ObjectLockEnabled bool
	PublicAccessBlock *PublicAccessBlock
}

type UpdateBucketInput struct {
	Name            string
	AnonymousAccess *AnonymousAccess
	CORSRules       *string
	MaxBytes        *int64
	MaxObjects      *int64
	SetOwnerID      bool
	OwnerID         *int64
}

type PutObjectInput struct {
	Bucket                                    string
	Key                                       string
	ContentLength                             int64 // >= 0 if known, < 0 if unknown/chunked
	Body                                      io.Reader
	ContentType                               string
	CacheControl                              string
	ContentDisposition                        string
	ContentEncoding                           string
	ContentLanguage                           string
	Expires                                   string
	UserMetadata                              map[string]string
	Tags                                      map[string]string
	Preconditions                             Preconditions
	Checksum                                  ChecksumSpec
	Retention                                 *ObjectRetention
	LegalHold                                 LegalHoldStatus // "" | "ON" | "OFF"
	RequireIntegrityHeaderForDefaultRetention bool
	SSEAlgorithm                              SSEAlgorithm // "" | "AES256"
	SSECustomerAlgorithm                      SSEAlgorithm // "" | "AES256"
	SSECustomerKey                            []byte       // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5                         string
	WebsiteRedirectLocation                   string
}

type GetObjectInput struct {
	Bucket               string
	Key                  string
	VersionID            string
	Range                *ByteRange
	PartNumber           int // optional 1..10000; mutually exclusive with Range
	Preconditions        Preconditions
	SSECustomerAlgorithm SSEAlgorithm
	SSECustomerKey       []byte // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5    string
}

type GetObjectOutput struct {
	Object       Object
	Body         io.ReadCloser
	ContentRange *ResolvedRange
	StatusCode   int // 200 or 206
}

type HeadObjectInput struct {
	Bucket               string
	Key                  string
	VersionID            string
	PartNumber           int // optional 1..10000
	Preconditions        Preconditions
	SSECustomerAlgorithm SSEAlgorithm
	SSECustomerKey       []byte // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5    string
	// SkipSSEValidation bypasses SSE-C/SSE-S3 read key checks for metadata-only
	// S3 operations that do not require customer encryption keys on AWS S3 (e.g. GetObjectAcl/PutObjectAcl).
	SkipSSEValidation bool
}

const (
	// DefaultObjectPartsMaxParts is the default page size for ListObjectParts.
	DefaultObjectPartsMaxParts = 1000
	// MaxObjectPartsMaxParts is the maximum page size for ListObjectParts.
	MaxObjectPartsMaxParts = 1000
)

type ListObjectPartsInput struct {
	Bucket               string
	Key                  string
	VersionID            string
	MaxParts             int // 0 defaults to 1000; 1..1000
	PartNumberMarker     int // >= 0
	SSECustomerAlgorithm SSEAlgorithm
	SSECustomerKey       []byte // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5    string
}

type ListObjectPartsOutput struct {
	Object               Object
	TotalPartsCount      int
	PartNumberMarker     int
	NextPartNumberMarker int
	MaxParts             int
	IsTruncated          bool
	Parts                []ObjectPart
}

// CurrentObjectMatch specifies an optional atomic precondition on unversioned
// DeleteObject calls so background sweeps (such as bucket lifecycle expiration)
// do not delete or mask an object version that was overwritten after scanning.
type CurrentObjectMatch struct {
	VersionID string
	CreatedAt time.Time
	UpdatedAt time.Time
	ETag      string
}

// Matches reports whether a live current object version still matches this precondition.
func (m *CurrentObjectMatch) Matches(versionID string, createdAt, updatedAt time.Time, etag string) bool {
	if m == nil {
		return true
	}
	if m.VersionID != versionID || m.ETag != etag {
		return false
	}
	if !m.CreatedAt.IsZero() && !createdAt.Equal(m.CreatedAt) {
		return false
	}
	if !m.UpdatedAt.IsZero() && !updatedAt.Equal(m.UpdatedAt) {
		return false
	}
	return true
}

type DeleteObjectInput struct {
	Bucket                    string
	Key                       string
	VersionID                 string
	IfCurrentMatch            *CurrentObjectMatch
	BypassGovernanceRetention bool
}

type DeleteObjectOutput struct {
	VersionID    string
	DeleteMarker bool
	Deleted      bool
}

type ListObjectsInput struct {
	Bucket            string
	Prefix            string
	Delimiter         string
	ContinuationToken string
	StartAfter        string
	MaxKeys           *int
}

type CommonPrefix struct {
	Prefix string
}

type ListObjectsOutput struct {
	Name                  string
	Prefix                string
	Delimiter             string
	ContinuationToken     string
	HasContinuationToken  bool
	NextContinuationToken string
	StartAfter            string
	MaxKeys               int
	KeyCount              int
	IsTruncated           bool
	Contents              []Object
	CommonPrefixes        []CommonPrefix
}

type ListObjectVersionsInput struct {
	Bucket          string
	Prefix          string
	Delimiter       string
	KeyMarker       string
	VersionIDMarker string
	MaxKeys         *int
}

type ObjectVersion struct {
	Key          string
	VersionID    string
	IsLatest     bool
	Size         int64
	ETag         string
	LastModified time.Time
	Retention    *ObjectRetention
	LegalHold    LegalHoldStatus
}

type DeleteMarkerEntry struct {
	Key          string
	VersionID    string
	IsLatest     bool
	LastModified time.Time
}

// ListVersionEntry preserves the canonical interleaved (key ASC, newest-first)
// ordering of object versions and delete markers returned by ListObjectVersions.
type ListVersionEntry struct {
	IsDeleteMarker bool
	Version        ObjectVersion
	DeleteMarker   DeleteMarkerEntry
}

type ListObjectVersionsOutput struct {
	Name                string
	Prefix              string
	Delimiter           string
	KeyMarker           string
	VersionIDMarker     string
	NextKeyMarker       string
	NextVersionIDMarker string
	MaxKeys             int
	IsTruncated         bool
	Versions            []ObjectVersion
	DeleteMarkers       []DeleteMarkerEntry
	Entries             []ListVersionEntry
	CommonPrefixes      []CommonPrefix
}

type CopyObjectInput struct {
	SourceBucket                   string
	SourceKey                      string
	SourceVersionID                string
	DestBucket                     string
	DestKey                        string
	ContentType                    string
	CacheControl                   string
	ContentDisposition             string
	ContentEncoding                string
	ContentLanguage                string
	Expires                        string
	UserMetadata                   map[string]string
	ReplaceMetadata                bool
	Tags                           map[string]string
	TaggingDirective               string // "" | "COPY" | "REPLACE"
	ChecksumAlgorithm              ChecksumAlgorithm
	SourcePreconditions            Preconditions
	DestPreconditions              Preconditions
	Retention                      *ObjectRetention
	LegalHold                      LegalHoldStatus // "" | "ON" | "OFF"
	SSEAlgorithm                   SSEAlgorithm    // "" | "AES256"
	SSECustomerAlgorithm           SSEAlgorithm    // "" | "AES256"
	SSECustomerKey                 []byte          // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5              string
	CopySourceSSECustomerAlgorithm SSEAlgorithm
	CopySourceSSECustomerKey       []byte // ephemeral; caller MUST clear via defer clear(...)
	CopySourceSSECustomerKeyMD5    string
	WebsiteRedirectLocation        string
	HasWebsiteRedirectLocation     bool
}

type RenameObjectInput struct {
	Bucket              string
	SourceBucket        string
	SourceKey           string
	SourceVersionID     string
	DestKey             string
	SourcePreconditions Preconditions
	DestPreconditions   Preconditions
}

type CreateMultipartUploadInput struct {
	Bucket                  string
	Key                     string
	ContentType             string
	CacheControl            string
	ContentDisposition      string
	ContentEncoding         string
	ContentLanguage         string
	Expires                 string
	UserMetadata            map[string]string
	Tags                    map[string]string
	ChecksumAlgorithm       ChecksumAlgorithm
	ChecksumType            ChecksumType
	Retention               *ObjectRetention
	LegalHold               LegalHoldStatus // "" | "ON" | "OFF"
	SSEAlgorithm            SSEAlgorithm    // "" | "AES256"
	SSECustomerAlgorithm    SSEAlgorithm    // "" | "AES256"
	SSECustomerKey          []byte          // ephemeral; validated at initiation only, never persisted
	SSECustomerKeyMD5       string
	WebsiteRedirectLocation string
}

type MultipartUpload struct {
	ID                      int64
	UploadID                string
	BucketID                int64
	Bucket                  string
	Key                     string
	ContentType             string
	CacheControl            string
	ContentDisposition      string
	ContentEncoding         string
	ContentLanguage         string
	Expires                 string
	UserMetadata            map[string]string
	Tags                    map[string]string
	ChecksumAlgorithm       ChecksumAlgorithm
	ChecksumType            ChecksumType
	Retention               *ObjectRetention
	LegalHold               LegalHoldStatus // "" | "ON" | "OFF"
	SSEAlgorithm            SSEAlgorithm    // "" | "AES256"
	SSECustomerAlgorithm    SSEAlgorithm    // "" | "AES256"
	SSECustomerKeyMD5       string
	WebsiteRedirectLocation string
	StagedBytes             int64
	ExpiresAt               time.Time
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

type UploadPartInput struct {
	Bucket               string
	Key                  string
	UploadID             string
	PartNumber           int
	ContentLength        int64 // >= 0 if known, < 0 if unknown/chunked
	Body                 io.Reader
	Checksum             ChecksumSpec
	SSECustomerAlgorithm SSEAlgorithm
	SSECustomerKey       []byte // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5    string
}

type UploadPartCopyInput struct {
	SourceBucket                   string
	SourceKey                      string
	SourceVersionID                string
	DestBucket                     string
	DestKey                        string
	UploadID                       string
	PartNumber                     int
	CopySourceRange                *ByteRange
	SourcePreconditions            Preconditions
	SSECustomerAlgorithm           SSEAlgorithm
	SSECustomerKey                 []byte // ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5              string
	CopySourceSSECustomerAlgorithm SSEAlgorithm
	CopySourceSSECustomerKey       []byte // ephemeral; caller MUST clear via defer clear(...)
	CopySourceSSECustomerKeyMD5    string
}

type MultipartPart struct {
	ID                   int64
	MultipartUploadID    int64
	PartNumber           int
	Size                 int64
	ETag                 string
	BlobID               *int64
	BlobOffset           int64
	Checksum             ChecksumValues
	CopySourceVersionID  string // populated by UploadPartCopy when source bucket is versioned or suspended
	SSEAlgorithm         SSEAlgorithm
	SSECustomerAlgorithm SSEAlgorithm
	SSECustomerKeyMD5    string
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

type CompletePart struct {
	PartNumber        int
	ETag              string
	ChecksumAlgorithm ChecksumAlgorithm
	ChecksumValue     string
}

type CompleteMultipartUploadInput struct {
	Bucket                    string
	Key                       string
	UploadID                  string
	Parts                     []CompletePart
	ExpectedChecksumAlgorithm ChecksumAlgorithm
	ExpectedChecksum          string
	ExpectedChecksumType      ChecksumType
	DestinationPreconditions  Preconditions
	SSECustomerAlgorithm      SSEAlgorithm
	SSECustomerKey            []byte // optional ephemeral; caller MUST clear via defer clear(...)
	SSECustomerKeyMD5         string
}

type AbortMultipartUploadInput struct {
	Bucket   string
	Key      string
	UploadID string
}

type ListMultipartUploadsInput struct {
	Bucket         string
	Prefix         string
	Delimiter      string
	KeyMarker      string
	UploadIDMarker string
	MaxUploads     *int
	// IncludeExpired returns un-aborted uploads even after ExpiresAt has elapsed
	// (used by internal lifecycle evaluation; S3 ListMultipartUploads leaves it false).
	IncludeExpired bool
}

type ListMultipartUploadsOutput struct {
	Bucket             string
	Prefix             string
	Delimiter          string
	KeyMarker          string
	UploadIDMarker     string
	NextKeyMarker      string
	NextUploadIDMarker string
	MaxUploads         int
	IsTruncated        bool
	Uploads            []MultipartUpload
	CommonPrefixes     []CommonPrefix
}

type ListPartsInput struct {
	Bucket           string
	Key              string
	UploadID         string
	PartNumberMarker int
	MaxParts         *int
}

type ListPartsOutput struct {
	Bucket               string
	Key                  string
	UploadID             string
	ChecksumAlgorithm    ChecksumAlgorithm
	ChecksumType         ChecksumType
	PartNumberMarker     int
	NextPartNumberMarker int
	MaxParts             int
	IsTruncated          bool
	Parts                []MultipartPart
}

type GetObjectTaggingInput struct {
	Bucket    string
	Key       string
	VersionID string
}

type PutObjectTaggingInput struct {
	Bucket    string
	Key       string
	VersionID string
	Tags      map[string]string
}

type DeleteObjectTaggingInput struct {
	Bucket    string
	Key       string
	VersionID string
}

type ObjectTaggingOutput struct {
	VersionID string
	Tags      map[string]string
}

// DefaultLifecyclePageSize is the fallback key-group page size for ListLifecycleObjectPage
// when Limit <= 0.
const DefaultLifecyclePageSize = 256

// MaxLifecyclePageSize caps the maximum distinct keys returned in a single
// ListLifecycleObjectPage call.
const MaxLifecyclePageSize = 1000

// LifecycleObjectVersion represents a single object version or delete marker
// exposed to the bucket lifecycle evaluator.
type LifecycleObjectVersion struct {
	Key             string
	VersionID       string
	IsLatest        bool
	IsDeleteMarker  bool
	Size            int64
	ETag            string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	NoncurrentSince *time.Time
	Tags            map[string]string
	RetentionMode   LockMode
	RetainUntilDate *time.Time
	LegalHoldStatus LegalHoldStatus
}

// LifecycleKeyGroup groups all versions and delete markers for a single object key
// ordered newest-first (index 0 is always IsLatest=true).
type LifecycleKeyGroup struct {
	Key      string
	Versions []LifecycleObjectVersion
}

// ListLifecycleObjectPageInput requests a bounded page of distinct keys strictly
// greater than AfterKey (in UTF-8 binary order) along with their version histories.
type ListLifecycleObjectPageInput struct {
	Bucket   string
	AfterKey string
	Limit    int
}

// ListLifecycleObjectPageOutput contains up to Limit distinct object keys with all
// of their versions ordered newest-first and a cursor for subsequent pages.
type ListLifecycleObjectPageOutput struct {
	Keys         []LifecycleKeyGroup
	NextAfterKey string
	HasMore      bool
}

// ValidateLifecycleJSON checks that raw is non-empty valid UTF-8 JSON before storing
// it in buckets.lifecycle_json. Full S3 lifecycle schema validation is performed by
// internal/lifecycle prior to persistence.
func ValidateLifecycleJSON(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%w: lifecycle configuration JSON must not be empty", ErrInvalidArgument)
	}
	if !utf8.ValidString(raw) {
		return fmt.Errorf("%w: lifecycle configuration JSON must be valid UTF-8", ErrInvalidArgument)
	}
	if !json.Valid([]byte(raw)) {
		return fmt.Errorf("%w: lifecycle configuration must be valid JSON", ErrInvalidArgument)
	}
	return nil
}

// NormalizeLifecyclePageLimit resolves a bounded page limit for ListLifecycleObjectPage.
func NormalizeLifecyclePageLimit(limit int) int {
	if limit <= 0 {
		return DefaultLifecyclePageSize
	}
	if limit > MaxLifecyclePageSize {
		return MaxLifecyclePageSize
	}
	return limit
}
