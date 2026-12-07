package s3

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxObjectTags is the AWS S3 upper bound on tags per object version.
	MaxObjectTags = 10

	// MaxBucketTags is the AWS S3 upper bound on tags per bucket.
	MaxBucketTags = 50

	// MaxTagKeyLength is the AWS S3 upper bound on tag key length in Unicode characters.
	MaxTagKeyLength = 128

	// MaxTagValueLength is the AWS S3 upper bound on tag value length in Unicode characters.
	MaxTagValueLength = 256
)

// Tagging protocol sentinel errors.
var (
	ErrInvalidTag   = errors.New("the tag you provided is not valid")
	ErrNoSuchTagSet = errors.New("the TagSet does not exist")
)

// TagXML represents a single <Tag><Key>...</Key><Value>...</Value></Tag> element.
type TagXML struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

// TagSetXML wraps <Tag> elements so empty tag sets serialize as <TagSet></TagSet>.
type TagSetXML struct {
	Tags []TagXML `xml:"Tag"`
}

// TaggingXML is the S3 XML document for GetObjectTagging, PutObjectTagging,
// GetBucketTagging, and PutBucketTagging.
type TaggingXML struct {
	XMLName xml.Name  `xml:"Tagging"`
	XMLNS   string    `xml:"xmlns,attr"`
	TagSet  TagSetXML `xml:"TagSet"`
}

type extraXMLElement struct {
	XMLName xml.Name
}

type tagDecodeXML struct {
	Keys   []string          `xml:"Key"`
	Values []string          `xml:"Value"`
	Extra  []extraXMLElement `xml:",any"`
}

type tagSetDecodeXML struct {
	Tags  []tagDecodeXML    `xml:"Tag"`
	Extra []extraXMLElement `xml:",any"`
}

type taggingDecodeXML struct {
	XMLName xml.Name          `xml:"Tagging"`
	TagSets []tagSetDecodeXML `xml:"TagSet"`
	Extra   []extraXMLElement `xml:",any"`
}

func invalidTagError(msg string) *APIError {
	return WrapError(http.StatusBadRequest, "InvalidTag", msg, ErrInvalidTag)
}

// ParseTaggingXML reads and parses an S3 <Tagging> XML body bounded to MaxConfigXMLBytes
// (64 KiB). It rejects malformed XML, missing/duplicate <TagSet>, missing/duplicate
// <Key>/<Value> elements, and unknown elements with 400 MalformedXML, and rejects empty
// or duplicate tag keys with 400 InvalidTag (wrapping ErrInvalidTag). An empty <TagSet/>
// returns an empty non-nil map.
func ParseTaggingXML(r io.Reader) (map[string]string, error) {
	var doc taggingDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "Tagging", &doc); err != nil {
		return nil, err
	}
	if len(doc.Extra) > 0 || len(doc.TagSets) != 1 {
		return nil, malformedXMLError("Tagging XML must contain a single TagSet element.")
	}

	tagSet := doc.TagSets[0]
	if len(tagSet.Extra) > 0 {
		return nil, malformedXMLError("TagSet contains unsupported XML elements.")
	}

	tags := make(map[string]string, len(tagSet.Tags))
	for _, entry := range tagSet.Tags {
		if len(entry.Extra) > 0 || len(entry.Keys) != 1 || len(entry.Values) != 1 {
			return nil, malformedXMLError("Each Tag element must contain exactly one Key and one Value element.")
		}
		key := entry.Keys[0]
		val := entry.Values[0]
		if key == "" {
			return nil, invalidTagError("Tag key must not be empty.")
		}
		if _, exists := tags[key]; exists {
			return nil, invalidTagError(fmt.Sprintf("Cannot provide multiple Tags with the same key %q.", key))
		}
		tags[key] = val
	}
	return tags, nil
}

// BuildTaggingXML constructs a deterministic, sorted-by-key TaggingXML document
// with the canonical S3 XML namespace.
func BuildTaggingXML(tags map[string]string) TaggingXML {
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	items := make([]TagXML, 0, len(keys))
	for _, k := range keys {
		items = append(items, TagXML{
			Key:   k,
			Value: tags[k],
		})
	}
	return TaggingXML{
		XMLNS:  S3XMLNamespace,
		TagSet: TagSetXML{Tags: items},
	}
}

// MarshalTaggingXML marshals tags into deterministic, sorted-by-key S3 XML prefixed
// with xml.Header and carrying the canonical S3 XML namespace.
func MarshalTaggingXML(tags map[string]string) ([]byte, error) {
	return MarshalXML(BuildTaggingXML(tags))
}

// ParseTaggingHeader parses a URL-query-encoded x-amz-tagging header value
// ("key1=val1&key2=val2"). An empty string returns an empty non-nil map.
// Malformed percent-encoding, control characters, empty segments, and missing '='
// are rejected with 400 InvalidArgument; empty or duplicate tag keys are rejected
// with 400 InvalidTag (wrapping ErrInvalidTag).
func ParseTaggingHeader(raw string) (map[string]string, error) {
	if raw == "" {
		return map[string]string{}, nil
	}
	if int64(len(raw)) > MaxConfigXMLBytes {
		return nil, invalidArgError("x-amz-tagging header exceeds the maximum allowed size.")
	}
	if !utf8.ValidString(raw) || hasHeaderControlChar(raw) {
		return nil, invalidArgError("x-amz-tagging header contains invalid characters.")
	}

	tags := make(map[string]string)
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			return nil, invalidArgError("x-amz-tagging header contains an empty tag entry.")
		}
		rawKey, rawVal, hasEq := strings.Cut(part, "=")
		if !hasEq {
			return nil, invalidArgError("Each x-amz-tagging entry must be formatted as key=value.")
		}
		key, err := url.QueryUnescape(rawKey)
		if err != nil || !utf8.ValidString(key) {
			return nil, invalidArgError("x-amz-tagging header contains invalid URL encoding in tag key.")
		}
		val, err := url.QueryUnescape(rawVal)
		if err != nil || !utf8.ValidString(val) {
			return nil, invalidArgError("x-amz-tagging header contains invalid URL encoding in tag value.")
		}
		if key == "" {
			return nil, invalidTagError("Tag key must not be empty.")
		}
		if _, exists := tags[key]; exists {
			return nil, invalidTagError(fmt.Sprintf("Cannot provide multiple Tags with the same key %q.", key))
		}
		tags[key] = val
	}
	return tags, nil
}

// ParseTaggingDirective parses x-amz-tagging-directive ("COPY" or "REPLACE").
// Empty defaults to COPY (replace=false).
func ParseTaggingDirective(raw string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "", "COPY":
		return false, nil
	case "REPLACE":
		return true, nil
	default:
		return false, invalidArgError("x-amz-tagging-directive must be COPY or REPLACE.")
	}
}

// ValidateTagSet validates a tag map against AWS S3 tag limits and character rules:
// tag count <= maxTags, key length 1..128 Unicode characters, value length 0..256
// Unicode characters, valid UTF-8, and allowed S3 tag characters (Unicode letters,
// Unicode numbers, Unicode space separators, and +-=._:/@).
func ValidateTagSet(tags map[string]string, maxTags int) error {
	if maxTags < 0 {
		return invalidTagError("Tag limit must not be negative.")
	}
	if len(tags) > maxTags {
		return invalidTagError(fmt.Sprintf("Tag set cannot exceed %d tags.", maxTags))
	}
	if len(tags) == 0 {
		return nil
	}

	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if err := validateTagKey(k); err != nil {
			return err
		}
		if err := validateTagValue(tags[k]); err != nil {
			return err
		}
	}
	return nil
}

func validateTagKey(key string) error {
	if !utf8.ValidString(key) {
		return invalidTagError("Tag key must be valid UTF-8.")
	}
	n := utf8.RuneCountInString(key)
	if n < 1 || n > MaxTagKeyLength {
		return invalidTagError(fmt.Sprintf("Tag key length must be between 1 and %d characters.", MaxTagKeyLength))
	}
	for _, r := range key {
		if !isValidTagRune(r) {
			return invalidTagError(fmt.Sprintf("Tag key %q contains invalid characters.", key))
		}
	}
	return nil
}

func validateTagValue(val string) error {
	if !utf8.ValidString(val) {
		return invalidTagError("Tag value must be valid UTF-8.")
	}
	if utf8.RuneCountInString(val) > MaxTagValueLength {
		return invalidTagError(fmt.Sprintf("Tag value length must not exceed %d characters.", MaxTagValueLength))
	}
	for _, r := range val {
		if !isValidTagRune(r) {
			return invalidTagError("Tag value contains invalid characters.")
		}
	}
	return nil
}

// isValidTagRune reports whether r is permitted in AWS S3 tag keys and values:
// Unicode letters (\p{L}), Unicode numbers (\p{N}), Unicode space separators (\p{Zs}),
// and the ASCII punctuation set + - = . _ : / @.
func isValidTagRune(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.Is(unicode.Zs, r) {
		return true
	}
	switch r {
	case '+', '-', '=', '.', '_', ':', '/', '@':
		return true
	default:
		return false
	}
}
