package s3

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// DefaultObjectAttributesMaxParts is the AWS S3 default for x-amz-max-parts
	// on GetObjectAttributes requests.
	DefaultObjectAttributesMaxParts = 1000

	// MaxObjectAttributesParts is the AWS S3 upper bound for x-amz-max-parts
	// on GetObjectAttributes requests.
	MaxObjectAttributesParts = 1000

	// DefaultListBucketsMaxBuckets is the AWS S3 default page size when ListBuckets
	// pagination parameters are supplied without max-buckets.
	DefaultListBucketsMaxBuckets = 10000

	// MaxListBucketsMaxBuckets is the AWS S3 upper bound for ListBuckets max-buckets.
	MaxListBucketsMaxBuckets = 10000

	// MaxListBucketsContinuationTokenBytes caps raw ListBuckets continuation-token
	// length per AWS S3's 1024-byte ContinuationToken constraint.
	MaxListBucketsContinuationTokenBytes = 1024

	listBucketsTokenPrefix = "v1:"
)

// ObjectAttributeSet represents the validated set of object attributes requested
// via the GetObjectAttributes x-amz-object-attributes header.
type ObjectAttributeSet struct {
	ETag         bool
	Checksum     bool
	ObjectParts  bool
	StorageClass bool
	ObjectSize   bool
}

// Empty reports whether no attributes are enabled in s.
func (s ObjectAttributeSet) Empty() bool {
	return !s.ETag && !s.Checksum && !s.ObjectParts && !s.StorageClass && !s.ObjectSize
}

// ParseObjectAttributesHeader parses one or more x-amz-object-attributes header
// values (comma-separated and/or repeated headers) into a validated ObjectAttributeSet.
// Supported attribute names are ETag, Checksum, ObjectParts, StorageClass, and
// ObjectSize. Missing, empty, malformed, or unknown attribute names return
// 400 InvalidArgument (*APIError wrapping ErrInvalidArgument).
func ParseObjectAttributesHeader(values []string) (ObjectAttributeSet, error) {
	if len(values) == 0 {
		return ObjectAttributeSet{}, invalidArgError("x-amz-object-attributes header is required.")
	}

	var set ObjectAttributeSet
	for _, raw := range values {
		if !utf8.ValidString(raw) || hasHeaderControlChar(raw) {
			return ObjectAttributeSet{}, invalidArgError("x-amz-object-attributes contains invalid characters.")
		}
		if strings.TrimSpace(raw) == "" {
			return ObjectAttributeSet{}, invalidArgError("x-amz-object-attributes must not be empty.")
		}
		for token := range strings.SplitSeq(raw, ",") {
			name := strings.TrimSpace(token)
			if err := applyObjectAttributeName(&set, name); err != nil {
				return ObjectAttributeSet{}, err
			}
		}
	}

	if set.Empty() {
		return ObjectAttributeSet{}, invalidArgError("x-amz-object-attributes must specify at least one attribute.")
	}
	return set, nil
}

func applyObjectAttributeName(set *ObjectAttributeSet, name string) error {
	switch name {
	case "ETag":
		set.ETag = true
	case "Checksum":
		set.Checksum = true
	case "ObjectParts":
		set.ObjectParts = true
	case "StorageClass":
		set.StorageClass = true
	case "ObjectSize":
		set.ObjectSize = true
	case "":
		return invalidArgError("x-amz-object-attributes contains an empty attribute name.")
	default:
		return invalidArgError(fmt.Sprintf("Invalid x-amz-object-attributes value %q.", name))
	}
	return nil
}

// ParseObjectAttributesPartsHeaders parses optional x-amz-max-parts (integer 1..1000,
// default 1000) and x-amz-part-number-marker (integer >= 0, default 0) headers for
// GetObjectAttributes. Invalid values return 400 InvalidArgument.
func ParseObjectAttributesPartsHeaders(maxPartsRaw, markerRaw string) (maxParts int, marker int, err error) {
	maxParts = DefaultObjectAttributesMaxParts
	if maxPartsRaw != "" {
		n, parseErr := parseHeaderASCIIInt(maxPartsRaw, "x-amz-max-parts")
		if parseErr != nil || n < 1 || n > MaxObjectAttributesParts {
			return 0, 0, invalidArgError(fmt.Sprintf("x-amz-max-parts must be an integer between 1 and %d.", MaxObjectAttributesParts))
		}
		maxParts = n
	}

	if markerRaw != "" {
		n, parseErr := parseHeaderASCIIInt(markerRaw, "x-amz-part-number-marker")
		if parseErr != nil || n < 0 {
			return 0, 0, invalidArgError("x-amz-part-number-marker must be a non-negative integer.")
		}
		marker = n
	}

	return maxParts, marker, nil
}

func parseHeaderASCIIInt(raw, headerName string) (int, error) {
	if !utf8.ValidString(raw) || hasHeaderControlChar(raw) {
		return 0, invalidArgError(fmt.Sprintf("%s contains invalid characters.", headerName))
	}
	trimmed := strings.TrimSpace(raw)
	return parseStrictASCIIInt(trimmed, headerName)
}

func parseStrictASCIIInt(raw, name string) (int, error) {
	if raw == "" {
		return 0, invalidArgError(fmt.Sprintf("%s must be a non-negative integer.", name))
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, invalidArgError(fmt.Sprintf("%s must be a non-negative integer.", name))
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, invalidArgError(fmt.Sprintf("%s must be a non-negative integer.", name))
	}
	return n, nil
}

// GetObjectAttributesChecksumXML represents the <Checksum> element in a
// GetObjectAttributesResponse XML document.
type GetObjectAttributesChecksumXML struct {
	XMLChecksumFields
	ChecksumType string `xml:"ChecksumType,omitempty"`
}

// ObjectAttributePartXML represents a single <Part> element inside <ObjectParts>
// in a GetObjectAttributesResponse XML document.
type ObjectAttributePartXML struct {
	PartNumber int   `xml:"PartNumber"`
	Size       int64 `xml:"Size"`
	XMLChecksumFields
}

// GetObjectAttributesPartsXML represents the <ObjectParts> element in a
// GetObjectAttributesResponse XML document.
//
// Per the AWS S3 REST-XML schema (verified against aws-sdk-go-v2 and botocore),
// the TotalPartsCount member serializes on the wire as <PartsCount>, and
// <ObjectParts> is omitted for single-part (non-multipart) objects.
type GetObjectAttributesPartsXML struct {
	TotalPartsCount      int                      `xml:"PartsCount"`
	PartNumberMarker     int                      `xml:"PartNumberMarker"`
	NextPartNumberMarker int                      `xml:"NextPartNumberMarker,omitempty"`
	MaxParts             int                      `xml:"MaxParts"`
	IsTruncated          bool                     `xml:"IsTruncated"`
	Parts                []ObjectAttributePartXML `xml:"Part"`
}

// GetObjectAttributesOutputXML is the XML response document for S3
// GetObjectAttributes (GET /{bucket}/{key}?attributes).
//
// Per the AWS S3 GetObjectAttributes specification (and unlike HeadObject,
// GetObject, and ListObjects), <ETag> is emitted as the raw unquoted value
// without surrounding double quotes. ObjectSize uses *int64 so 0-byte objects
// emit <ObjectSize>0</ObjectSize> when ObjectSize is requested.
type GetObjectAttributesOutputXML struct {
	XMLName      xml.Name                        `xml:"GetObjectAttributesResponse"`
	XMLNS        string                          `xml:"xmlns,attr"`
	ETag         string                          `xml:"ETag,omitempty"`
	Checksum     *GetObjectAttributesChecksumXML `xml:"Checksum,omitempty"`
	ObjectParts  *GetObjectAttributesPartsXML    `xml:"ObjectParts,omitempty"`
	StorageClass string                          `xml:"StorageClass,omitempty"`
	ObjectSize   *int64                          `xml:"ObjectSize,omitempty"`
}

// BuildGetObjectAttributesChecksumXML constructs a GetObjectAttributesChecksumXML
// for alg, value, and optional checksumType ("FULL_OBJECT" or "COMPOSITE").
// It returns nil when the object has no stored checksum so <Checksum> is omitted.
func BuildGetObjectAttributesChecksumXML(alg storage.ChecksumAlgorithm, value, checksumType string) *GetObjectAttributesChecksumXML {
	trimmedVal := strings.TrimSpace(value)
	if !alg.Valid() || trimmedVal == "" {
		return nil
	}
	return &GetObjectAttributesChecksumXML{
		XMLChecksumFields: buildXMLChecksumFields(storage.ChecksumValues{
			Algorithm: alg,
			Value:     trimmedVal,
		}),
		ChecksumType: strings.TrimSpace(checksumType),
	}
}

// BuildObjectAttributePartXML constructs an ObjectAttributePartXML with optional
// per-part checksum element matching alg.
func BuildObjectAttributePartXML(partNumber int, size int64, alg storage.ChecksumAlgorithm, checksumValue string) ObjectAttributePartXML {
	return ObjectAttributePartXML{
		PartNumber: partNumber,
		Size:       size,
		XMLChecksumFields: buildXMLChecksumFields(storage.ChecksumValues{
			Algorithm: alg,
			Value:     strings.TrimSpace(checksumValue),
		}),
	}
}

// BuildGetObjectAttributesPartsXML paginates allParts according to maxParts and
// marker into a GetObjectAttributesPartsXML. For single-part objects (len(allParts) == 0),
// it returns nil so <ObjectParts> is omitted in accordance with AWS S3.
func BuildGetObjectAttributesPartsXML(allParts []ObjectAttributePartXML, maxParts, marker int) *GetObjectAttributesPartsXML {
	if len(allParts) == 0 {
		return nil
	}
	if maxParts <= 0 {
		maxParts = DefaultObjectAttributesMaxParts
	} else if maxParts > MaxObjectAttributesParts {
		maxParts = MaxObjectAttributesParts
	}
	if marker < 0 {
		marker = 0
	}

	sorted := slices.Clone(allParts)
	slices.SortFunc(sorted, func(a, b ObjectAttributePartXML) int {
		return a.PartNumber - b.PartNumber
	})

	filtered := make([]ObjectAttributePartXML, 0, min(len(sorted), maxParts))
	isTruncated := false
	for _, p := range sorted {
		if p.PartNumber <= marker {
			continue
		}
		if len(filtered) >= maxParts {
			isTruncated = true
			break
		}
		filtered = append(filtered, p)
	}

	nextMarker := 0
	if isTruncated && len(filtered) > 0 {
		nextMarker = filtered[len(filtered)-1].PartNumber
	}

	return &GetObjectAttributesPartsXML{
		TotalPartsCount:      len(sorted),
		PartNumberMarker:     marker,
		NextPartNumberMarker: nextMarker,
		MaxParts:             maxParts,
		IsTruncated:          isTruncated,
		Parts:                filtered,
	}
}

// BuildGetObjectAttributesXML returns a normalized copy of out containing strictly
// the attributes enabled in requested, with the canonical S3 XML namespace,
// unquoted ETag, omitted empty Checksum/ObjectParts, default STANDARD StorageClass,
// and preserved *int64 ObjectSize (including 0).
func BuildGetObjectAttributesXML(out GetObjectAttributesOutputXML, requested ObjectAttributeSet) GetObjectAttributesOutputXML {
	res := GetObjectAttributesOutputXML{
		XMLNS: S3XMLNamespace,
	}
	if requested.ETag {
		// AWS S3 GetObjectAttributes returns raw unquoted ETags (no surrounding quotes).
		res.ETag = storage.NormalizeETag(out.ETag)
	}
	if requested.Checksum && hasGetObjectAttributesChecksum(out.Checksum) {
		c := *out.Checksum
		res.Checksum = &c
	}
	if requested.ObjectParts && out.ObjectParts != nil && out.ObjectParts.TotalPartsCount > 0 {
		p := *out.ObjectParts
		p.Parts = slices.Clone(out.ObjectParts.Parts)
		res.ObjectParts = &p
	}
	if requested.StorageClass {
		sc := strings.TrimSpace(out.StorageClass)
		if sc == "" {
			sc = DefaultStorageClass
		}
		res.StorageClass = sc
	}
	if requested.ObjectSize && out.ObjectSize != nil {
		sz := *out.ObjectSize
		res.ObjectSize = &sz
	}
	return res
}

func hasGetObjectAttributesChecksum(c *GetObjectAttributesChecksumXML) bool {
	if c == nil {
		return false
	}
	return c.ChecksumCRC32 != "" ||
		c.ChecksumCRC32C != "" ||
		c.ChecksumCRC64NVME != "" ||
		c.ChecksumSHA1 != "" ||
		c.ChecksumSHA256 != ""
}

// MarshalGetObjectAttributesXML normalizes out against requested and marshals it
// into a canonical UTF-8 S3 XML payload prefixed with xml.Header.
func MarshalGetObjectAttributesXML(out GetObjectAttributesOutputXML, requested ObjectAttributeSet) ([]byte, error) {
	return MarshalXML(BuildGetObjectAttributesXML(out, requested))
}

// ListBucketsQuery holds the validated query parameters for paginated ListBuckets
// (GET /?max-buckets=&continuation-token=&prefix=).
// ContinuationToken stores the decoded last bucket name cursor (or "" when omitted).
type ListBucketsQuery struct {
	MaxBuckets        int
	HasMaxBuckets     bool
	ContinuationToken string
	Prefix            string
	HasPrefix         bool
}

// EncodeListBucketsToken encodes lastBucketName into an opaque URL-safe base64url
// continuation token for ListBuckets pagination. Returns "" for an empty name.
func EncodeListBucketsToken(lastBucketName string) string {
	if lastBucketName == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(listBucketsTokenPrefix + lastBucketName))
}

// DecodeListBucketsToken validates and decodes an opaque ListBuckets continuation
// token into the last bucket name cursor. Malformed, oversized, non-canonical, or
// invalid-bucket-name tokens return 400 InvalidArgument.
func DecodeListBucketsToken(raw string) (string, error) {
	if raw == "" || len(raw) > MaxListBucketsContinuationTokenBytes || strings.ContainsAny(raw, "\r\n") {
		return "", invalidArgError("Invalid continuation-token.")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return "", invalidArgError("Invalid continuation-token.")
	}
	name, ok := strings.CutPrefix(string(decoded), listBucketsTokenPrefix)
	if !ok || !naming.ValidBucketName(name) {
		return "", invalidArgError("Invalid continuation-token.")
	}
	return name, nil
}

// ParseListBucketsQuery validates and parses max-buckets (1..10000), optional
// opaque continuation-token, and optional prefix from ListBuckets query parameters.
// Invalid values return 400 InvalidArgument.
func ParseListBucketsQuery(q url.Values) (ListBucketsQuery, error) {
	out := ListBucketsQuery{
		MaxBuckets: DefaultListBucketsMaxBuckets,
	}

	if vals, ok := q["max-buckets"]; ok {
		if len(vals) != 1 {
			return ListBucketsQuery{}, invalidArgError("Multiple max-buckets query parameters are not allowed.")
		}
		n, err := parseStrictASCIIInt(vals[0], "max-buckets")
		if err != nil || n < 1 || n > MaxListBucketsMaxBuckets {
			return ListBucketsQuery{}, invalidArgError(fmt.Sprintf("max-buckets must be an integer between 1 and %d.", MaxListBucketsMaxBuckets))
		}
		out.MaxBuckets = n
		out.HasMaxBuckets = true
	}

	if vals, ok := q["continuation-token"]; ok {
		if len(vals) != 1 {
			return ListBucketsQuery{}, invalidArgError("Multiple continuation-token query parameters are not allowed.")
		}
		if vals[0] != "" {
			decoded, err := DecodeListBucketsToken(vals[0])
			if err != nil {
				return ListBucketsQuery{}, err
			}
			out.ContinuationToken = decoded
		}
	}

	if vals, ok := q["prefix"]; ok {
		if len(vals) != 1 {
			return ListBucketsQuery{}, invalidArgError("Multiple prefix query parameters are not allowed.")
		}
		if !utf8.ValidString(vals[0]) || hasHeaderControlChar(vals[0]) {
			return ListBucketsQuery{}, invalidArgError("prefix contains invalid characters.")
		}
		out.Prefix = vals[0]
		out.HasPrefix = true
	}

	return out, nil
}
