package s3

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// S3XMLNamespace is the canonical Amazon S3 XML namespace.
	S3XMLNamespace = "http://s3.amazonaws.com/doc/2006-03-01/"

	// S3TimestampFormat is the ISO-8601 UTC millisecond timestamp format used in S3 XML payloads.
	S3TimestampFormat = "2006-01-02T15:04:05.000Z"

	// MaxBulkXMLBytes caps bulk operation XML bodies (DeleteObjects, CompleteMultipartUpload).
	MaxBulkXMLBytes int64 = 1 << 20

	// MaxConfigXMLBytes caps bucket configuration and policy bodies (CORS, policy, etc.).
	MaxConfigXMLBytes int64 = 64 << 10

	// MaxXMLDepth caps XML element nesting depth to prevent stack/CPU exhaustion.
	MaxXMLDepth = 32

	// MaxCompleteMultipartParts is the S3 upper bound on parts in CompleteMultipartUpload.
	MaxCompleteMultipartParts = storage.MaxMultipartPartNumber

	// MaxDeleteObjects is the S3 upper bound on objects in a single DeleteObjects request.
	MaxDeleteObjects = 1000

	// MaxCORSRules is the S3 upper bound on CORS rules per bucket.
	MaxCORSRules = 100

	// DefaultStorageClass is the storage class emitted in S3 object and multipart XML listings.
	DefaultStorageClass = "STANDARD"
)

// FormatS3Timestamp formats t as an S3 ISO-8601 UTC timestamp.
func FormatS3Timestamp(t time.Time) string {
	return t.UTC().Format(S3TimestampFormat)
}

// QuoteETag formats an unquoted or quoted ETag as a canonical quoted S3 ETag.
func QuoteETag(etag string) string {
	norm := storage.NormalizeETag(etag)
	if norm == "" {
		return ""
	}
	return `"` + norm + `"`
}

// ValidateEncodingType validates an S3 listing encoding-type query parameter.
func ValidateEncodingType(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw == "url" {
		return "url", nil
	}
	return "", WrapError(http.StatusBadRequest, "InvalidArgument", fmt.Sprintf("Invalid Encoding Method specified in Request: %q.", raw), ErrInvalidArgument)
}

// EncodeS3URL percent-encodes keys, prefixes, delimiters, and markers for encoding-type=url.
// Unreserved RFC 3986 characters (A-Z, a-z, 0-9, '-', '_', '.', '~') and '/' remain unencoded;
// all other bytes (including space as %20, '+' as %2B, and control characters) are hex-encoded.
func EncodeS3URL(s string) string {
	const upperHex = "0123456789ABCDEF"

	needsEscape := false
	for i := 0; i < len(s); i++ {
		if !isS3URLSafe(s[i]) {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return s
	}

	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isS3URLSafe(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&0x0f])
	}
	return b.String()
}

func isS3URLSafe(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~' || c == '/'
}

func maybeEncodeS3URL(s string, urlEncode bool) string {
	if !urlEncode {
		return s
	}
	return EncodeS3URL(s)
}

// DecodeXML reads up to maxBytes from r, enforces UTF-8 strict XML syntax, rejects all
// XML directives (<!DOCTYPE, <!ENTITY, etc.), disallows custom entities, enforces element
// nesting depth <= MaxXMLDepth, verifies optional expectedRoot (allowing empty or S3 XML
// namespace), and unmarshals into dst.
func DecodeXML(r io.Reader, maxBytes int64, expectedRoot string, dst any) error {
	if r == nil || maxBytes <= 0 {
		return malformedXMLError("The XML you provided was not well-formed or did not validate against our published schema.")
	}

	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return malformedXMLError("Failed to read XML request body.")
	}
	if int64(len(data)) > maxBytes {
		return malformedXMLError("The XML request body exceeds the maximum allowed size.")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return malformedXMLError("The XML request body must not be empty.")
	}
	if !utf8.Valid(data) {
		return malformedXMLError("The XML request body must be valid UTF-8.")
	}

	if err := validateXMLStream(data, expectedRoot); err != nil {
		return err
	}

	dec := newStrictXMLDecoder(data)
	if err := dec.Decode(dst); err != nil {
		return malformedXMLError("The XML you provided was not well-formed or did not validate against our published schema.")
	}
	return nil
}

func newStrictXMLDecoder(data []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = map[string]string{}
	return dec
}

func validateXMLStream(data []byte, expectedRoot string) error {
	dec := newStrictXMLDecoder(data)
	depth := 0
	rootCount := 0

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return malformedXMLError("The XML you provided was not well-formed or did not validate against our published schema.")
		}

		if err := validateXMLToken(tok, expectedRoot, &depth, &rootCount); err != nil {
			return err
		}
	}

	if rootCount != 1 || depth != 0 {
		return malformedXMLError("The XML document must contain a single root element.")
	}
	return nil
}

func validateXMLToken(tok xml.Token, expectedRoot string, depth, rootCount *int) error {
	switch t := tok.(type) {
	case xml.Directive:
		return malformedXMLError("XML DTD and entity declarations are not allowed.")
	case xml.ProcInst:
		if !strings.EqualFold(t.Target, "xml") {
			return malformedXMLError("Unexpected XML processing instruction.")
		}
	case xml.StartElement:
		*depth++
		if *depth > MaxXMLDepth {
			return malformedXMLError("XML nesting depth exceeds maximum allowed limit.")
		}
		if *depth == 1 {
			*rootCount++
			if *rootCount > 1 {
				return malformedXMLError("XML document must contain only one root element.")
			}
			if err := validateRootElement(t.Name, expectedRoot); err != nil {
				return err
			}
		}
	case xml.EndElement:
		*depth--
	case xml.CharData:
		if *depth == 0 && len(bytes.TrimSpace(t)) > 0 {
			return malformedXMLError("Unexpected character data outside root XML element.")
		}
	case xml.Comment:
	}
	return nil
}

func validateRootElement(name xml.Name, expectedRoot string) error {
	if name.Space != "" && name.Space != S3XMLNamespace {
		return malformedXMLError("Unexpected XML namespace on root element.")
	}
	if expectedRoot != "" && name.Local != expectedRoot {
		return malformedXMLError(fmt.Sprintf("Unexpected XML root element %q.", name.Local))
	}
	return nil
}

func malformedXMLError(msg string) *APIError {
	return WrapError(http.StatusBadRequest, "MalformedXML", msg, ErrMalformedXML)
}

// MarshalXML marshals v into a canonical UTF-8 XML payload prefixed with xml.Header.
func MarshalXML(v any) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	if err := xml.NewEncoder(&buf).Encode(v); err != nil {
		return nil, fmt.Errorf("marshal s3 xml: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteXML marshals v and writes it with Content-Type: application/xml (skipping body on HEAD).
func WriteXML(w http.ResponseWriter, r *http.Request, status int, v any) error {
	body, err := MarshalXML(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/xml")
	if r != nil && r.Method == http.MethodHead {
		w.WriteHeader(status)
		return nil
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
	return nil
}

// --- Request XML Decoders ---

type completeMultipartUploadXML struct {
	XMLName xml.Name          `xml:"CompleteMultipartUpload"`
	Parts   []completePartXML `xml:"Part"`
}

type completePartXML struct {
	PartNumber        *int   `xml:"PartNumber"`
	ETag              string `xml:"ETag"`
	ChecksumCRC32     string `xml:"ChecksumCRC32"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME"`
	ChecksumSHA1      string `xml:"ChecksumSHA1"`
	ChecksumSHA256    string `xml:"ChecksumSHA256"`
}

func extractCompletePartChecksum(p completePartXML) (storage.ChecksumAlgorithm, string, error) {
	candidates := []struct {
		alg storage.ChecksumAlgorithm
		val string
	}{
		{storage.ChecksumCRC32, strings.TrimSpace(p.ChecksumCRC32)},
		{storage.ChecksumCRC32C, strings.TrimSpace(p.ChecksumCRC32C)},
		{storage.ChecksumCRC64NVME, strings.TrimSpace(p.ChecksumCRC64NVME)},
		{storage.ChecksumSHA1, strings.TrimSpace(p.ChecksumSHA1)},
		{storage.ChecksumSHA256, strings.TrimSpace(p.ChecksumSHA256)},
	}
	var foundAlg storage.ChecksumAlgorithm
	var foundVal string
	for _, c := range candidates {
		if c.val == "" {
			continue
		}
		if foundAlg != storage.ChecksumNone {
			return storage.ChecksumNone, "", malformedXMLError("Each Part in CompleteMultipartUpload may specify at most one checksum value.")
		}
		foundAlg = c.alg
		foundVal = c.val
	}
	return foundAlg, foundVal, nil
}

// DecodeCompleteMultipartUpload decodes and validates a CompleteMultipartUpload XML body
// (bounded to 1 MiB, enforcing 1..10000 <Part> elements with valid part numbers and ETags).
func DecodeCompleteMultipartUpload(r io.Reader) ([]storage.CompletePart, error) {
	var doc completeMultipartUploadXML
	if err := DecodeXML(r, MaxBulkXMLBytes, "CompleteMultipartUpload", &doc); err != nil {
		return nil, err
	}
	if len(doc.Parts) < 1 || len(doc.Parts) > MaxCompleteMultipartParts {
		return nil, malformedXMLError(fmt.Sprintf("CompleteMultipartUpload must contain between 1 and %d parts.", MaxCompleteMultipartParts))
	}

	parts := make([]storage.CompletePart, 0, len(doc.Parts))
	for _, p := range doc.Parts {
		if p.PartNumber == nil || *p.PartNumber < 1 || *p.PartNumber > MaxCompleteMultipartParts {
			return nil, malformedXMLError(fmt.Sprintf("PartNumber must be between 1 and %d.", MaxCompleteMultipartParts))
		}
		etag := strings.TrimSpace(p.ETag)
		if etag == "" || storage.NormalizeETag(etag) == "" {
			return nil, malformedXMLError("Each Part must include a non-empty ETag.")
		}
		csAlg, csVal, err := extractCompletePartChecksum(p)
		if err != nil {
			return nil, err
		}
		parts = append(parts, storage.CompletePart{
			PartNumber:        *p.PartNumber,
			ETag:              etag,
			ChecksumAlgorithm: csAlg,
			ChecksumValue:     csVal,
		})
	}
	return parts, nil
}

// DeleteObjectIdentifier identifies a single key (and optional VersionId) in DeleteObjects.
type DeleteObjectIdentifier struct {
	Key       string `xml:"Key"`
	VersionID string `xml:"VersionId,omitempty"`
}

// DeleteObjectsRequest represents a validated S3 DeleteObjects request.
type DeleteObjectsRequest struct {
	Quiet   bool
	Objects []DeleteObjectIdentifier
}

type deleteObjectsXML struct {
	XMLName xml.Name                 `xml:"Delete"`
	Quiet   bool                     `xml:"Quiet"`
	Objects []DeleteObjectIdentifier `xml:"Object"`
}

// DecodeDeleteObjects decodes and validates a DeleteObjects XML body
// (bounded to 1 MiB, enforcing 1..1000 <Object> elements with non-empty UTF-8 keys).
func DecodeDeleteObjects(r io.Reader) (DeleteObjectsRequest, error) {
	var doc deleteObjectsXML
	if err := DecodeXML(r, MaxBulkXMLBytes, "Delete", &doc); err != nil {
		return DeleteObjectsRequest{}, err
	}
	if len(doc.Objects) < 1 || len(doc.Objects) > MaxDeleteObjects {
		return DeleteObjectsRequest{}, malformedXMLError(fmt.Sprintf("Delete request must contain between 1 and %d objects.", MaxDeleteObjects))
	}

	for _, obj := range doc.Objects {
		if obj.Key == "" || !utf8.ValidString(obj.Key) {
			return DeleteObjectsRequest{}, malformedXMLError("Each Delete Object entry must include a valid non-empty Key.")
		}
	}

	return DeleteObjectsRequest{
		Quiet:   doc.Quiet,
		Objects: doc.Objects,
	}, nil
}

// DecodeCORSConfiguration decodes and validates a PutBucketCors CORSConfiguration XML body
// (bounded to 64 KiB) and ensures the resulting rules serialize cleanly within 64 KiB JSON.
func DecodeCORSConfiguration(r io.Reader) ([]CORSRule, error) {
	var doc CORSConfiguration
	if err := DecodeXML(r, MaxConfigXMLBytes, "CORSConfiguration", &doc); err != nil {
		return nil, err
	}
	if err := ValidateCORSRules(doc.Rules); err != nil {
		return nil, malformedXMLError(err.Error())
	}
	if _, err := MarshalCORSRulesJSON(doc.Rules); err != nil {
		return nil, malformedXMLError(err.Error())
	}
	return doc.Rules, nil
}

// --- Response XML Encoders & Types ---

// Owner identifies a bucket or object owner in S3 XML responses.
type Owner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName,omitempty"`
}

// BucketSummary represents a single bucket in ListAllMyBucketsResult.
type BucketSummary struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

// BucketsList wraps Bucket elements so empty lists still render <Buckets></Buckets>.
type BucketsList struct {
	Bucket []BucketSummary `xml:"Bucket"`
}

// ListAllMyBucketsResult is the XML response for S3 ListBuckets (GET /).
type ListAllMyBucketsResult struct {
	XMLName           xml.Name    `xml:"ListAllMyBucketsResult"`
	XMLNS             string      `xml:"xmlns,attr"`
	Owner             Owner       `xml:"Owner"`
	Buckets           BucketsList `xml:"Buckets"`
	ContinuationToken string      `xml:"ContinuationToken,omitempty"`
	Prefix            *string     `xml:"Prefix,omitempty"`
}

// BuildListAllMyBucketsResult builds a namespaced ListAllMyBucketsResult from storage buckets.
func BuildListAllMyBucketsResult(owner Owner, buckets []storage.Bucket) ListAllMyBucketsResult {
	return BuildListAllMyBucketsResultPage(owner, buckets, "", "", false)
}

// BuildListAllMyBucketsResultPage builds a namespaced ListAllMyBucketsResult with
// optional pagination ContinuationToken and Prefix filter values.
func BuildListAllMyBucketsResultPage(owner Owner, buckets []storage.Bucket, continuationToken, prefix string, hasPrefix bool) ListAllMyBucketsResult {
	items := make([]BucketSummary, 0, len(buckets))
	for _, b := range buckets {
		items = append(items, BucketSummary{
			Name:         b.Name,
			CreationDate: FormatS3Timestamp(b.CreatedAt),
		})
	}
	res := ListAllMyBucketsResult{
		XMLNS:             S3XMLNamespace,
		Owner:             owner,
		Buckets:           BucketsList{Bucket: items},
		ContinuationToken: continuationToken,
	}
	if hasPrefix || prefix != "" {
		p := prefix
		res.Prefix = &p
	}
	return res
}

// CommonPrefixXML represents a <CommonPrefixes><Prefix>...</Prefix></CommonPrefixes> element.
type CommonPrefixXML struct {
	Prefix string `xml:"Prefix"`
}

// ObjectSummary represents a <Contents> element in ListBucketResult v1 and v2.
type ObjectSummary struct {
	Key               string `xml:"Key"`
	LastModified      string `xml:"LastModified"`
	ETag              string `xml:"ETag"`
	Size              int64  `xml:"Size"`
	StorageClass      string `xml:"StorageClass"`
	Owner             *Owner `xml:"Owner,omitempty"`
	ChecksumAlgorithm string `xml:"ChecksumAlgorithm,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`
}

// ListBucketResultV1 is the XML response for S3 ListObjects (v1).
type ListBucketResultV1 struct {
	XMLName        xml.Name          `xml:"ListBucketResult"`
	XMLNS          string            `xml:"xmlns,attr"`
	Name           string            `xml:"Name"`
	Prefix         string            `xml:"Prefix"`
	Marker         string            `xml:"Marker"`
	NextMarker     string            `xml:"NextMarker,omitempty"`
	MaxKeys        int               `xml:"MaxKeys"`
	Delimiter      string            `xml:"Delimiter,omitempty"`
	EncodingType   string            `xml:"EncodingType,omitempty"`
	IsTruncated    bool              `xml:"IsTruncated"`
	Contents       []ObjectSummary   `xml:"Contents"`
	CommonPrefixes []CommonPrefixXML `xml:"CommonPrefixes"`
}

// BuildListBucketResultV1 builds a ListObjects v1 XML result, applying encoding-type=url
// to Prefix, Marker, NextMarker, Delimiter, Contents[].Key, and CommonPrefixes[].Prefix.
func BuildListBucketResultV1(out storage.ListObjectsOutput, marker, nextMarker, encodingType string, owner *Owner) ListBucketResultV1 {
	urlEncode := encodingType == "url"
	contents := buildObjectSummaries(out.Contents, urlEncode, owner)
	prefixes := buildCommonPrefixes(out.CommonPrefixes, urlEncode)

	res := ListBucketResultV1{
		XMLNS:          S3XMLNamespace,
		Name:           out.Name,
		Prefix:         maybeEncodeS3URL(out.Prefix, urlEncode),
		Marker:         maybeEncodeS3URL(marker, urlEncode),
		MaxKeys:        out.MaxKeys,
		Delimiter:      maybeEncodeS3URL(out.Delimiter, urlEncode),
		IsTruncated:    out.IsTruncated,
		Contents:       contents,
		CommonPrefixes: prefixes,
	}
	if out.IsTruncated && nextMarker != "" {
		res.NextMarker = maybeEncodeS3URL(nextMarker, urlEncode)
	}
	if urlEncode {
		res.EncodingType = "url"
	}
	return res
}

// ListBucketResultV2 is the XML response for S3 ListObjectsV2.
type ListBucketResultV2 struct {
	XMLName               xml.Name          `xml:"ListBucketResult"`
	XMLNS                 string            `xml:"xmlns,attr"`
	Name                  string            `xml:"Name"`
	Prefix                string            `xml:"Prefix"`
	KeyCount              int               `xml:"KeyCount"`
	MaxKeys               int               `xml:"MaxKeys"`
	Delimiter             string            `xml:"Delimiter,omitempty"`
	EncodingType          string            `xml:"EncodingType,omitempty"`
	ContinuationToken     *string           `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string            `xml:"NextContinuationToken,omitempty"`
	StartAfter            string            `xml:"StartAfter,omitempty"`
	IsTruncated           bool              `xml:"IsTruncated"`
	Contents              []ObjectSummary   `xml:"Contents"`
	CommonPrefixes        []CommonPrefixXML `xml:"CommonPrefixes"`
}

// BuildListBucketResultV2 builds a ListObjectsV2 XML result, applying encoding-type=url
// to Prefix, StartAfter, Delimiter, Contents[].Key, and CommonPrefixes[].Prefix (while
// leaving opaque ContinuationToken values unencoded per S3 specification).
func BuildListBucketResultV2(out storage.ListObjectsOutput, encodingType string, fetchOwner bool, owner *Owner) ListBucketResultV2 {
	urlEncode := encodingType == "url"
	var itemOwner *Owner
	if fetchOwner {
		itemOwner = owner
	}
	contents := buildObjectSummaries(out.Contents, urlEncode, itemOwner)
	prefixes := buildCommonPrefixes(out.CommonPrefixes, urlEncode)

	res := ListBucketResultV2{
		XMLNS:                 S3XMLNamespace,
		Name:                  out.Name,
		Prefix:                maybeEncodeS3URL(out.Prefix, urlEncode),
		KeyCount:              out.KeyCount,
		MaxKeys:               out.MaxKeys,
		Delimiter:             maybeEncodeS3URL(out.Delimiter, urlEncode),
		NextContinuationToken: out.NextContinuationToken,
		StartAfter:            maybeEncodeS3URL(out.StartAfter, urlEncode),
		IsTruncated:           out.IsTruncated,
		Contents:              contents,
		CommonPrefixes:        prefixes,
	}
	if out.ContinuationToken != "" || out.HasContinuationToken {
		tok := out.ContinuationToken
		res.ContinuationToken = &tok
	}
	if urlEncode {
		res.EncodingType = "url"
	}
	return res
}

func buildObjectSummaries(objects []storage.Object, urlEncode bool, owner *Owner) []ObjectSummary {
	out := make([]ObjectSummary, 0, len(objects))
	for _, obj := range objects {
		var ownerCopy *Owner
		if owner != nil {
			o := *owner
			ownerCopy = &o
		}
		out = append(out, ObjectSummary{
			Key:               maybeEncodeS3URL(obj.Key, urlEncode),
			LastModified:      FormatS3Timestamp(obj.UpdatedAt),
			ETag:              QuoteETag(obj.ETag),
			Size:              obj.Size,
			StorageClass:      DefaultStorageClass,
			Owner:             ownerCopy,
			ChecksumAlgorithm: string(obj.Checksum.Algorithm),
			ChecksumType:      string(obj.Checksum.Type),
		})
	}
	return out
}

func buildCommonPrefixes(prefixes []storage.CommonPrefix, urlEncode bool) []CommonPrefixXML {
	out := make([]CommonPrefixXML, 0, len(prefixes))
	for _, cp := range prefixes {
		out = append(out, CommonPrefixXML{
			Prefix: maybeEncodeS3URL(cp.Prefix, urlEncode),
		})
	}
	return out
}

// XMLChecksumFields holds optional S3 Additional Checksum XML elements.
type XMLChecksumFields struct {
	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
}

func buildXMLChecksumFields(c storage.ChecksumValues) XMLChecksumFields {
	if c.Value == "" {
		return XMLChecksumFields{}
	}
	switch c.Algorithm {
	case storage.ChecksumCRC32:
		return XMLChecksumFields{ChecksumCRC32: c.Value}
	case storage.ChecksumCRC32C:
		return XMLChecksumFields{ChecksumCRC32C: c.Value}
	case storage.ChecksumCRC64NVME:
		return XMLChecksumFields{ChecksumCRC64NVME: c.Value}
	case storage.ChecksumSHA1:
		return XMLChecksumFields{ChecksumSHA1: c.Value}
	case storage.ChecksumSHA256:
		return XMLChecksumFields{ChecksumSHA256: c.Value}
	case storage.ChecksumNone:
		return XMLChecksumFields{}
	default:
		return XMLChecksumFields{}
	}
}

// CopyObjectResult is the XML response for S3 CopyObject.
type CopyObjectResult struct {
	XMLName      xml.Name `xml:"CopyObjectResult"`
	XMLNS        string   `xml:"xmlns,attr"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
	XMLChecksumFields
	ChecksumType string `xml:"ChecksumType,omitempty"`
}

// BuildCopyObjectResult constructs a CopyObjectResult from a committed object.
func BuildCopyObjectResult(obj storage.Object) CopyObjectResult {
	res := CopyObjectResult{
		XMLNS:             S3XMLNamespace,
		ETag:              QuoteETag(obj.ETag),
		LastModified:      FormatS3Timestamp(obj.UpdatedAt),
		XMLChecksumFields: buildXMLChecksumFields(obj.Checksum),
	}
	if obj.Checksum.Algorithm.Valid() && obj.Checksum.Value != "" && obj.Checksum.Type.Valid() {
		res.ChecksumType = string(obj.Checksum.Type)
	}
	return res
}

// CopyPartResult is the XML response for S3 UploadPartCopy.
type CopyPartResult struct {
	XMLName      xml.Name `xml:"CopyPartResult"`
	XMLNS        string   `xml:"xmlns,attr"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
	XMLChecksumFields
}

// BuildCopyPartResult constructs a CopyPartResult from a copied multipart part.
func BuildCopyPartResult(part storage.MultipartPart) CopyPartResult {
	return CopyPartResult{
		XMLNS:             S3XMLNamespace,
		ETag:              QuoteETag(part.ETag),
		LastModified:      FormatS3Timestamp(part.UpdatedAt),
		XMLChecksumFields: buildXMLChecksumFields(part.Checksum),
	}
}

// InitiateMultipartUploadResult is the XML response for S3 CreateMultipartUpload.
type InitiateMultipartUploadResult struct {
	XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
	XMLNS    string   `xml:"xmlns,attr"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	UploadID string   `xml:"UploadId"`
}

// BuildInitiateMultipartUploadResult constructs an InitiateMultipartUploadResult.
func BuildInitiateMultipartUploadResult(u storage.MultipartUpload) InitiateMultipartUploadResult {
	return InitiateMultipartUploadResult{
		XMLNS:    S3XMLNamespace,
		Bucket:   u.Bucket,
		Key:      u.Key,
		UploadID: u.UploadID,
	}
}

// CompleteMultipartUploadResult is the XML response for S3 CompleteMultipartUpload.
type CompleteMultipartUploadResult struct {
	XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
	XMLNS    string   `xml:"xmlns,attr"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
	XMLChecksumFields
	ChecksumType string `xml:"ChecksumType,omitempty"`
}

// BuildCompleteMultipartUploadResult constructs a CompleteMultipartUploadResult.
func BuildCompleteMultipartUploadResult(location, bucket string, obj storage.Object) CompleteMultipartUploadResult {
	res := CompleteMultipartUploadResult{
		XMLNS:             S3XMLNamespace,
		Location:          location,
		Bucket:            bucket,
		Key:               obj.Key,
		ETag:              QuoteETag(obj.ETag),
		XMLChecksumFields: buildXMLChecksumFields(obj.Checksum),
	}
	if obj.Checksum.Algorithm.Valid() && obj.Checksum.Value != "" && obj.Checksum.Type.Valid() {
		res.ChecksumType = string(obj.Checksum.Type)
	}
	return res
}

// MultipartUploadSummary represents an <Upload> entry in ListMultipartUploadsResult.
type MultipartUploadSummary struct {
	Key               string `xml:"Key"`
	UploadID          string `xml:"UploadId"`
	Initiator         *Owner `xml:"Initiator,omitempty"`
	Owner             *Owner `xml:"Owner,omitempty"`
	StorageClass      string `xml:"StorageClass"`
	Initiated         string `xml:"Initiated"`
	ChecksumAlgorithm string `xml:"ChecksumAlgorithm,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`
}

// ListMultipartUploadsResult is the XML response for S3 ListMultipartUploads.
type ListMultipartUploadsResult struct {
	XMLName            xml.Name                 `xml:"ListMultipartUploadsResult"`
	XMLNS              string                   `xml:"xmlns,attr"`
	Bucket             string                   `xml:"Bucket"`
	KeyMarker          string                   `xml:"KeyMarker"`
	UploadIDMarker     string                   `xml:"UploadIdMarker"`
	NextKeyMarker      string                   `xml:"NextKeyMarker,omitempty"`
	NextUploadIDMarker string                   `xml:"NextUploadIdMarker,omitempty"`
	Delimiter          string                   `xml:"Delimiter,omitempty"`
	Prefix             string                   `xml:"Prefix,omitempty"`
	EncodingType       string                   `xml:"EncodingType,omitempty"`
	MaxUploads         int                      `xml:"MaxUploads"`
	IsTruncated        bool                     `xml:"IsTruncated"`
	Uploads            []MultipartUploadSummary `xml:"Upload"`
	CommonPrefixes     []CommonPrefixXML        `xml:"CommonPrefixes"`
}

// BuildListMultipartUploadsResult builds a ListMultipartUploadsResult, applying encoding-type=url
// where specified.
func BuildListMultipartUploadsResult(out storage.ListMultipartUploadsOutput, encodingType string, owner *Owner) ListMultipartUploadsResult {
	urlEncode := encodingType == "url"
	uploads := make([]MultipartUploadSummary, 0, len(out.Uploads))
	for _, u := range out.Uploads {
		var initCopy, ownerCopy *Owner
		if owner != nil {
			o1 := *owner
			o2 := *owner
			initCopy = &o1
			ownerCopy = &o2
		}
		uploads = append(uploads, MultipartUploadSummary{
			Key:               maybeEncodeS3URL(u.Key, urlEncode),
			UploadID:          u.UploadID,
			Initiator:         initCopy,
			Owner:             ownerCopy,
			StorageClass:      DefaultStorageClass,
			Initiated:         FormatS3Timestamp(u.CreatedAt),
			ChecksumAlgorithm: string(u.ChecksumAlgorithm),
			ChecksumType:      string(u.ChecksumType),
		})
	}

	res := ListMultipartUploadsResult{
		XMLNS:              S3XMLNamespace,
		Bucket:             out.Bucket,
		KeyMarker:          maybeEncodeS3URL(out.KeyMarker, urlEncode),
		UploadIDMarker:     out.UploadIDMarker,
		NextKeyMarker:      maybeEncodeS3URL(out.NextKeyMarker, urlEncode),
		NextUploadIDMarker: out.NextUploadIDMarker,
		Delimiter:          maybeEncodeS3URL(out.Delimiter, urlEncode),
		Prefix:             maybeEncodeS3URL(out.Prefix, urlEncode),
		MaxUploads:         out.MaxUploads,
		IsTruncated:        out.IsTruncated,
		Uploads:            uploads,
		CommonPrefixes:     buildCommonPrefixes(out.CommonPrefixes, urlEncode),
	}
	if urlEncode {
		res.EncodingType = "url"
	}
	return res
}

// PartSummary represents a <Part> element in ListPartsResult.
type PartSummary struct {
	PartNumber   int    `xml:"PartNumber"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	XMLChecksumFields
}

// ListPartsResult is the XML response for S3 ListParts.
type ListPartsResult struct {
	XMLName              xml.Name      `xml:"ListPartsResult"`
	XMLNS                string        `xml:"xmlns,attr"`
	Bucket               string        `xml:"Bucket"`
	Key                  string        `xml:"Key"`
	UploadID             string        `xml:"UploadId"`
	Initiator            *Owner        `xml:"Initiator,omitempty"`
	Owner                *Owner        `xml:"Owner,omitempty"`
	StorageClass         string        `xml:"StorageClass"`
	PartNumberMarker     int           `xml:"PartNumberMarker"`
	NextPartNumberMarker int           `xml:"NextPartNumberMarker"`
	MaxParts             int           `xml:"MaxParts"`
	IsTruncated          bool          `xml:"IsTruncated"`
	Parts                []PartSummary `xml:"Part"`
	ChecksumAlgorithm    string        `xml:"ChecksumAlgorithm,omitempty"`
	ChecksumType         string        `xml:"ChecksumType,omitempty"`
}

// BuildListPartsResult constructs a ListPartsResult from storage.ListPartsOutput.
func BuildListPartsResult(out storage.ListPartsOutput, owner *Owner) ListPartsResult {
	parts := make([]PartSummary, 0, len(out.Parts))
	for _, p := range out.Parts {
		parts = append(parts, PartSummary{
			PartNumber:        p.PartNumber,
			LastModified:      FormatS3Timestamp(p.UpdatedAt),
			ETag:              QuoteETag(p.ETag),
			Size:              p.Size,
			XMLChecksumFields: buildXMLChecksumFields(p.Checksum),
		})
	}
	var initCopy, ownerCopy *Owner
	if owner != nil {
		o1 := *owner
		o2 := *owner
		initCopy = &o1
		ownerCopy = &o2
	}
	return ListPartsResult{
		XMLNS:                S3XMLNamespace,
		Bucket:               out.Bucket,
		Key:                  out.Key,
		UploadID:             out.UploadID,
		Initiator:            initCopy,
		Owner:                ownerCopy,
		StorageClass:         DefaultStorageClass,
		PartNumberMarker:     out.PartNumberMarker,
		NextPartNumberMarker: out.NextPartNumberMarker,
		MaxParts:             out.MaxParts,
		IsTruncated:          out.IsTruncated,
		Parts:                parts,
		ChecksumAlgorithm:    string(out.ChecksumAlgorithm),
		ChecksumType:         string(out.ChecksumType),
	}
}

// DeletedObject represents a <Deleted> entry in DeleteResult.
type DeletedObject struct {
	Key                   string `xml:"Key"`
	VersionID             string `xml:"VersionId,omitempty"`
	DeleteMarker          bool   `xml:"DeleteMarker,omitempty"`
	DeleteMarkerVersionID string `xml:"DeleteMarkerVersionId,omitempty"`
}

// DeleteError represents an <Error> entry in DeleteResult for partial failures.
type DeleteError struct {
	Key       string `xml:"Key"`
	VersionID string `xml:"VersionId,omitempty"`
	Code      string `xml:"Code"`
	Message   string `xml:"Message"`
}

// DeleteResult is the XML response for S3 DeleteObjects.
type DeleteResult struct {
	XMLName xml.Name        `xml:"DeleteResult"`
	XMLNS   string          `xml:"xmlns,attr"`
	Deleted []DeletedObject `xml:"Deleted"`
	Errors  []DeleteError   `xml:"Error"`
}

// BuildDeleteResult constructs a DeleteResult XML document.
func BuildDeleteResult(deleted []DeletedObject, errs []DeleteError) DeleteResult {
	return DeleteResult{
		XMLNS:   S3XMLNamespace,
		Deleted: deleted,
		Errors:  errs,
	}
}

// LocationConstraint is the XML response for S3 GetBucketLocation.
type LocationConstraint struct {
	XMLName  xml.Name `xml:"LocationConstraint"`
	XMLNS    string   `xml:"xmlns,attr"`
	Location string   `xml:",chardata"`
}

// BuildLocationConstraint constructs a LocationConstraint XML document.
func BuildLocationConstraint(region string) LocationConstraint {
	return LocationConstraint{
		XMLNS:    S3XMLNamespace,
		Location: region,
	}
}

// ObjectOwnershipBucketOwnerEnforced is SnowyS3's supported object ownership mode.
const ObjectOwnershipBucketOwnerEnforced = storage.ObjectOwnershipBucketOwnerEnforced

// OwnershipControlsRule represents a <Rule> in OwnershipControls.
type OwnershipControlsRule struct {
	ObjectOwnership string `xml:"ObjectOwnership"`
}

// OwnershipControls is the XML response for S3 GetBucketOwnershipControls.
type OwnershipControls struct {
	XMLName xml.Name                `xml:"OwnershipControls"`
	XMLNS   string                  `xml:"xmlns,attr"`
	Rules   []OwnershipControlsRule `xml:"Rule"`
}

type ownershipControlsRuleDecodeXML struct {
	ObjectOwnership []string          `xml:"ObjectOwnership"`
	Extra           []extraXMLElement `xml:",any"`
	CharData        string            `xml:",chardata"`
}

type ownershipControlsDecodeXML struct {
	XMLName  xml.Name                         `xml:"OwnershipControls"`
	Rules    []ownershipControlsRuleDecodeXML `xml:"Rule"`
	Extra    []extraXMLElement                `xml:",any"`
	CharData string                           `xml:",chardata"`
}

// ParseOwnershipControlsXML reads and strictly validates an S3 PutBucketOwnershipControls
// <OwnershipControls> XML document bounded to MaxConfigXMLBytes (64 KiB).
// Only BucketOwnerEnforced is accepted; BucketOwnerPreferred and ObjectWriter return
// 501 NotImplemented, and malformed or unknown XML returns 400 MalformedXML.
func ParseOwnershipControlsXML(r io.Reader) (string, error) {
	var doc ownershipControlsDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "OwnershipControls", &doc); err != nil {
		return "", err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return "", malformedXMLError("OwnershipControls contains unsupported XML content.")
	}
	if len(doc.Rules) != 1 {
		return "", malformedXMLError("OwnershipControls must contain exactly one Rule element.")
	}
	rule := doc.Rules[0]
	if len(rule.Extra) > 0 || strings.TrimSpace(rule.CharData) != "" || len(rule.ObjectOwnership) != 1 {
		return "", malformedXMLError("OwnershipControls Rule must contain exactly one ObjectOwnership element.")
	}
	switch rule.ObjectOwnership[0] {
	case ObjectOwnershipBucketOwnerEnforced:
		return ObjectOwnershipBucketOwnerEnforced, nil
	case "BucketOwnerPreferred", "ObjectWriter":
		return "", WrapError(http.StatusNotImplemented, "NotImplemented", "Only BucketOwnerEnforced object ownership is supported.", ErrNotImplemented)
	default:
		return "", malformedXMLError("OwnershipControls ObjectOwnership must be BucketOwnerEnforced, BucketOwnerPreferred, or ObjectWriter.")
	}
}

// BuildBucketOwnerEnforcedControls constructs the BucketOwnerEnforced OwnershipControls XML.
func BuildBucketOwnerEnforcedControls() OwnershipControls {
	return OwnershipControls{
		XMLNS: S3XMLNamespace,
		Rules: []OwnershipControlsRule{
			{ObjectOwnership: ObjectOwnershipBucketOwnerEnforced},
		},
	}
}

// CORSConfiguration is the XML request/response document for S3 GetBucketCors / PutBucketCors.
type CORSConfiguration struct {
	XMLName xml.Name   `xml:"CORSConfiguration"`
	XMLNS   string     `xml:"xmlns,attr"`
	Rules   []CORSRule `xml:"CORSRule"`
}

// BuildCORSConfiguration constructs a CORSConfiguration XML document.
func BuildCORSConfiguration(rules []CORSRule) CORSConfiguration {
	return CORSConfiguration{
		XMLNS: S3XMLNamespace,
		Rules: rules,
	}
}

// VersioningConfiguration is the XML response for S3 GetBucketVersioning.
type VersioningConfiguration struct {
	XMLName xml.Name `xml:"VersioningConfiguration"`
	XMLNS   string   `xml:"xmlns,attr"`
	Status  string   `xml:"Status,omitempty"`
}

// BuildVersioningConfiguration constructs a VersioningConfiguration XML document.
func BuildVersioningConfiguration(status string) VersioningConfiguration {
	return VersioningConfiguration{
		XMLNS:  S3XMLNamespace,
		Status: status,
	}
}
