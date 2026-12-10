package s3

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/storage"
)

// MaxLifecycleXMLBytes caps PutBucketLifecycleConfiguration XML request bodies at 256 KiB.
const MaxLifecycleXMLBytes int64 = 256 << 10

// ErrNoSuchLifecycleConfiguration indicates that a bucket has no lifecycle configuration.
var ErrNoSuchLifecycleConfiguration = storage.ErrNoSuchLifecycleConfiguration

// NoSuchLifecycleConfigurationError returns a canonical S3 404 NoSuchLifecycleConfiguration APIError.
func NoSuchLifecycleConfigurationError() *APIError {
	return WrapError(
		http.StatusNotFound,
		"NoSuchLifecycleConfiguration",
		"The lifecycle configuration does not exist.",
		ErrNoSuchLifecycleConfiguration,
	)
}

// LifecycleConfigurationXML is the canonical S3 XML document for
// GetBucketLifecycleConfiguration and PutBucketLifecycleConfiguration.
type LifecycleConfigurationXML struct {
	XMLName xml.Name           `xml:"LifecycleConfiguration"`
	XMLNS   string             `xml:"xmlns,attr"`
	Rules   []LifecycleRuleXML `xml:"Rule"`
}

// LifecycleRuleXML represents a single S3 Lifecycle v2 <Rule> element.
type LifecycleRuleXML struct {
	ID                             string                            `xml:"ID"`
	Filter                         LifecycleFilterXML                `xml:"Filter"`
	Status                         string                            `xml:"Status"`
	Expiration                     *LifecycleExpirationXML           `xml:"Expiration,omitempty"`
	NoncurrentVersionExpiration    *LifecycleNoncurrentExpirationXML `xml:"NoncurrentVersionExpiration,omitempty"`
	AbortIncompleteMultipartUpload *LifecycleAbortMultipartUploadXML `xml:"AbortIncompleteMultipartUpload,omitempty"`
}

// LifecycleFilterXML represents a canonical S3 Lifecycle v2 <Filter> element.
type LifecycleFilterXML struct {
	Prefix                *string          `xml:"Prefix,omitempty"`
	Tag                   *TagXML          `xml:"Tag,omitempty"`
	ObjectSizeGreaterThan *int64           `xml:"ObjectSizeGreaterThan,omitempty"`
	ObjectSizeLessThan    *int64           `xml:"ObjectSizeLessThan,omitempty"`
	And                   *LifecycleAndXML `xml:"And,omitempty"`
}

// LifecycleAndXML represents an S3 Lifecycle v2 <Filter><And> predicate group.
type LifecycleAndXML struct {
	Prefix                *string  `xml:"Prefix,omitempty"`
	Tags                  []TagXML `xml:"Tag,omitempty"`
	ObjectSizeGreaterThan *int64   `xml:"ObjectSizeGreaterThan,omitempty"`
	ObjectSizeLessThan    *int64   `xml:"ObjectSizeLessThan,omitempty"`
}

// LifecycleExpirationXML represents an S3 Lifecycle <Expiration> action.
type LifecycleExpirationXML struct {
	Days                      *int   `xml:"Days,omitempty"`
	Date                      string `xml:"Date,omitempty"`
	ExpiredObjectDeleteMarker *bool  `xml:"ExpiredObjectDeleteMarker,omitempty"`
}

// LifecycleNoncurrentExpirationXML represents an S3 Lifecycle <NoncurrentVersionExpiration> action.
type LifecycleNoncurrentExpirationXML struct {
	NoncurrentDays          int  `xml:"NoncurrentDays"`
	NewerNoncurrentVersions *int `xml:"NewerNoncurrentVersions,omitempty"`
}

// LifecycleAbortMultipartUploadXML represents an S3 Lifecycle <AbortIncompleteMultipartUpload> action.
type LifecycleAbortMultipartUploadXML struct {
	DaysAfterInitiation int `xml:"DaysAfterInitiation"`
}

// --- Strict Intermediate Decode Structs ---

type lifecycleConfigDecodeXML struct {
	XMLName xml.Name              `xml:"LifecycleConfiguration"`
	Rules   []lifecycleRuleDecode `xml:"Rule"`
	Extra   []extraXMLElement     `xml:",any"`
}

type lifecycleRuleDecode struct {
	IDs                            []string                        `xml:"ID"`
	Prefixes                       []string                        `xml:"Prefix"`
	Filters                        []lifecycleFilterDecode         `xml:"Filter"`
	Statuses                       []string                        `xml:"Status"`
	Expirations                    []lifecycleExpirationDecode     `xml:"Expiration"`
	NoncurrentVersionExpirations   []lifecycleNoncurrentExpDecode  `xml:"NoncurrentVersionExpiration"`
	AbortIncompleteMultipartUpload []lifecycleAbortMultipartDecode `xml:"AbortIncompleteMultipartUpload"`
	Transitions                    []extraXMLElement               `xml:"Transition"`
	NoncurrentVersionTransitions   []extraXMLElement               `xml:"NoncurrentVersionTransition"`
	Extra                          []extraXMLElement               `xml:",any"`
}

type lifecycleFilterDecode struct {
	Prefixes               []string             `xml:"Prefix"`
	Tags                   []tagDecodeXML       `xml:"Tag"`
	ObjectSizeGreaterThans []string             `xml:"ObjectSizeGreaterThan"`
	ObjectSizeLessThans    []string             `xml:"ObjectSizeLessThan"`
	Ands                   []lifecycleAndDecode `xml:"And"`
	Extra                  []extraXMLElement    `xml:",any"`
}

type lifecycleAndDecode struct {
	Prefixes               []string          `xml:"Prefix"`
	Tags                   []tagDecodeXML    `xml:"Tag"`
	ObjectSizeGreaterThans []string          `xml:"ObjectSizeGreaterThan"`
	ObjectSizeLessThans    []string          `xml:"ObjectSizeLessThan"`
	Extra                  []extraXMLElement `xml:",any"`
}

type lifecycleExpirationDecode struct {
	Days                       []string          `xml:"Days"`
	Dates                      []string          `xml:"Date"`
	ExpiredObjectDeleteMarkers []string          `xml:"ExpiredObjectDeleteMarker"`
	Extra                      []extraXMLElement `xml:",any"`
}

type lifecycleNoncurrentExpDecode struct {
	NoncurrentDays          []string          `xml:"NoncurrentDays"`
	NewerNoncurrentVersions []string          `xml:"NewerNoncurrentVersions"`
	Extra                   []extraXMLElement `xml:",any"`
}

type lifecycleAbortMultipartDecode struct {
	DaysAfterInitiation []string          `xml:"DaysAfterInitiation"`
	Extra               []extraXMLElement `xml:",any"`
}

// ParseLifecycleConfigurationXML reads, parses, normalizes, and validates an S3
// PutBucketLifecycleConfiguration XML body bounded to MaxLifecycleXMLBytes (256 KiB).
//
// It supports both S3 Lifecycle v2 (<Filter>) and legacy v1 (top-level <Prefix>) rules,
// normalizing them into canonical lifecycle.Configuration form:
//   - Rejects <Transition> and <NoncurrentVersionTransition> with 501 NotImplemented.
//   - Rejects malformed XML, unknown/duplicate elements, missing/conflicting <Filter>/<Prefix>,
//     invalid <Status>, empty actions, and disallowed filter/action combinations with 400 MalformedXML.
//   - Rejects duplicate rule IDs, rule IDs > 255 bytes, > 1,000 rules, non-positive day counts,
//     non-UTC-midnight dates, and invalid size bounds with 400 InvalidArgument.
//   - Rejects invalid filter tag keys/values with 400 InvalidTag.
func ParseLifecycleConfigurationXML(r io.Reader) (lifecycle.Configuration, error) {
	var doc lifecycleConfigDecodeXML
	if err := DecodeXML(r, MaxLifecycleXMLBytes, "LifecycleConfiguration", &doc); err != nil {
		return lifecycle.Configuration{}, err
	}
	if len(doc.Extra) > 0 {
		return lifecycle.Configuration{}, malformedXMLError("LifecycleConfiguration contains unsupported XML elements.")
	}
	if len(doc.Rules) == 0 {
		return lifecycle.Configuration{}, malformedXMLError("LifecycleConfiguration must contain at least one Rule element.")
	}
	if len(doc.Rules) > lifecycle.MaxRules {
		return lifecycle.Configuration{}, invalidArgError(fmt.Sprintf("LifecycleConfiguration cannot exceed %d rules.", lifecycle.MaxRules))
	}

	rules := make([]lifecycle.Rule, 0, len(doc.Rules))
	for _, rawRule := range doc.Rules {
		rule, err := parseLifecycleRuleXML(rawRule)
		if err != nil {
			return lifecycle.Configuration{}, err
		}
		rules = append(rules, rule)
	}

	cfg, err := (lifecycle.Configuration{Rules: rules}).NormalizeAndValidate()
	if err != nil {
		return lifecycle.Configuration{}, mapLifecycleError(err)
	}
	return cfg, nil
}

func parseLifecycleRuleXML(raw lifecycleRuleDecode) (lifecycle.Rule, error) {
	if len(raw.Transitions) > 0 || len(raw.NoncurrentVersionTransitions) > 0 {
		return lifecycle.Rule{}, WrapError(
			http.StatusNotImplemented,
			"NotImplemented",
			"Storage-class lifecycle transitions (Transition and NoncurrentVersionTransition) are not supported.",
			ErrNotImplemented,
		)
	}
	if len(raw.Extra) > 0 {
		return lifecycle.Rule{}, malformedXMLError("Lifecycle Rule contains unsupported XML elements.")
	}
	if len(raw.IDs) > 1 {
		return lifecycle.Rule{}, malformedXMLError("Lifecycle Rule must contain at most one ID element.")
	}
	if len(raw.Statuses) != 1 {
		return lifecycle.Rule{}, malformedXMLError("Lifecycle Rule must contain exactly one Status element.")
	}

	filter, err := parseRuleScopeXML(raw.Filters, raw.Prefixes)
	if err != nil {
		return lifecycle.Rule{}, err
	}

	exp, err := parseLifecycleExpirationXML(raw.Expirations)
	if err != nil {
		return lifecycle.Rule{}, err
	}
	ncExp, err := parseLifecycleNoncurrentExpXML(raw.NoncurrentVersionExpirations)
	if err != nil {
		return lifecycle.Rule{}, err
	}
	abortMPU, err := parseLifecycleAbortMPUXML(raw.AbortIncompleteMultipartUpload)
	if err != nil {
		return lifecycle.Rule{}, err
	}

	var id string
	if len(raw.IDs) == 1 {
		id = raw.IDs[0]
	}

	return lifecycle.Rule{
		ID:                             id,
		Status:                         lifecycle.Status(raw.Statuses[0]),
		Filter:                         filter,
		Expiration:                     exp,
		NoncurrentVersionExpiration:    ncExp,
		AbortIncompleteMultipartUpload: abortMPU,
	}, nil
}

func parseRuleScopeXML(filters []lifecycleFilterDecode, prefixes []string) (lifecycle.Filter, error) {
	if len(filters) > 1 || len(prefixes) > 1 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Rule must not contain duplicate Filter or Prefix elements.")
	}
	if len(filters) > 0 && len(prefixes) > 0 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Rule cannot specify both Filter and top-level Prefix elements.")
	}
	if len(filters) == 0 && len(prefixes) == 0 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Rule must contain either a Filter or a legacy Prefix element.")
	}
	if len(prefixes) == 1 {
		return lifecycle.Filter{Prefix: prefixes[0]}, nil
	}
	return parseLifecycleFilterXML(filters[0])
}

func parseLifecycleFilterXML(raw lifecycleFilterDecode) (lifecycle.Filter, error) {
	if len(raw.Extra) > 0 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter contains unsupported XML elements.")
	}

	directChildren := len(raw.Prefixes) + len(raw.Tags) + len(raw.ObjectSizeGreaterThans) + len(raw.ObjectSizeLessThans) + len(raw.Ands)
	if directChildren == 0 {
		return lifecycle.Filter{}, nil
	}
	if directChildren > 1 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter with multiple predicates must wrap them inside an And element.")
	}

	if len(raw.Prefixes) == 1 {
		return lifecycle.Filter{Prefix: raw.Prefixes[0]}, nil
	}
	if len(raw.Tags) == 1 {
		tag, err := parseLifecycleTagXML(raw.Tags[0])
		if err != nil {
			return lifecycle.Filter{}, err
		}
		return lifecycle.Filter{Tags: []lifecycle.Tag{tag}}, nil
	}
	if len(raw.ObjectSizeGreaterThans) == 1 {
		v, err := parseLifecycleInt64(raw.ObjectSizeGreaterThans[0], "ObjectSizeGreaterThan")
		if err != nil {
			return lifecycle.Filter{}, err
		}
		return lifecycle.Filter{ObjectSizeGreaterThan: &v}, nil
	}
	if len(raw.ObjectSizeLessThans) == 1 {
		v, err := parseLifecycleInt64(raw.ObjectSizeLessThans[0], "ObjectSizeLessThan")
		if err != nil {
			return lifecycle.Filter{}, err
		}
		return lifecycle.Filter{ObjectSizeLessThan: &v}, nil
	}
	return parseLifecycleAndXML(raw.Ands[0])
}

func parseLifecycleAndXML(raw lifecycleAndDecode) (lifecycle.Filter, error) {
	if len(raw.Extra) > 0 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter And contains unsupported XML elements.")
	}
	if len(raw.Prefixes) > 1 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter And must contain at most one Prefix element.")
	}
	if len(raw.ObjectSizeGreaterThans) > 1 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter And must contain at most one ObjectSizeGreaterThan element.")
	}
	if len(raw.ObjectSizeLessThans) > 1 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter And must contain at most one ObjectSizeLessThan element.")
	}
	totalPredicates := len(raw.Prefixes) + len(raw.Tags) + len(raw.ObjectSizeGreaterThans) + len(raw.ObjectSizeLessThans)
	if totalPredicates == 0 {
		return lifecycle.Filter{}, malformedXMLError("Lifecycle Filter And must contain at least one predicate.")
	}

	var f lifecycle.Filter
	if len(raw.Prefixes) == 1 {
		f.Prefix = raw.Prefixes[0]
	}
	if len(raw.Tags) > 0 {
		f.Tags = make([]lifecycle.Tag, 0, len(raw.Tags))
		for _, rawTag := range raw.Tags {
			tag, err := parseLifecycleTagXML(rawTag)
			if err != nil {
				return lifecycle.Filter{}, err
			}
			f.Tags = append(f.Tags, tag)
		}
	}
	if len(raw.ObjectSizeGreaterThans) == 1 {
		v, err := parseLifecycleInt64(raw.ObjectSizeGreaterThans[0], "ObjectSizeGreaterThan")
		if err != nil {
			return lifecycle.Filter{}, err
		}
		f.ObjectSizeGreaterThan = &v
	}
	if len(raw.ObjectSizeLessThans) == 1 {
		v, err := parseLifecycleInt64(raw.ObjectSizeLessThans[0], "ObjectSizeLessThan")
		if err != nil {
			return lifecycle.Filter{}, err
		}
		f.ObjectSizeLessThan = &v
	}
	return f, nil
}

func parseLifecycleTagXML(raw tagDecodeXML) (lifecycle.Tag, error) {
	if len(raw.Extra) > 0 || len(raw.Keys) != 1 || len(raw.Values) != 1 {
		return lifecycle.Tag{}, malformedXMLError("Each Filter Tag element must contain exactly one Key and one Value element.")
	}
	return lifecycle.Tag{
		Key:   raw.Keys[0],
		Value: raw.Values[0],
	}, nil
}

func parseLifecycleExpirationXML(exps []lifecycleExpirationDecode) (*lifecycle.Expiration, error) {
	if len(exps) == 0 {
		return nil, nil
	}
	if len(exps) > 1 {
		return nil, malformedXMLError("Lifecycle Rule must contain at most one Expiration element.")
	}

	raw := exps[0]
	if len(raw.Extra) > 0 {
		return nil, malformedXMLError("Expiration contains unsupported XML elements.")
	}
	if len(raw.Days) > 1 || len(raw.Dates) > 1 || len(raw.ExpiredObjectDeleteMarkers) > 1 {
		return nil, malformedXMLError("Expiration contains duplicate child elements.")
	}

	exp := &lifecycle.Expiration{}
	if len(raw.Days) == 1 {
		v, err := parseLifecycleInt(raw.Days[0], "Days")
		if err != nil {
			return nil, err
		}
		exp.Days = &v
	}
	if len(raw.Dates) == 1 {
		t, err := parseLifecycleDate(raw.Dates[0])
		if err != nil {
			return nil, err
		}
		exp.Date = &t
	}
	if len(raw.ExpiredObjectDeleteMarkers) == 1 {
		b, err := parseLifecycleBool(raw.ExpiredObjectDeleteMarkers[0], "ExpiredObjectDeleteMarker")
		if err != nil {
			return nil, err
		}
		exp.ExpiredObjectDeleteMarker = &b
	}
	return exp, nil
}

func parseLifecycleNoncurrentExpXML(items []lifecycleNoncurrentExpDecode) (*lifecycle.NoncurrentVersionExpiration, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) > 1 {
		return nil, malformedXMLError("Lifecycle Rule must contain at most one NoncurrentVersionExpiration element.")
	}

	raw := items[0]
	if len(raw.Extra) > 0 {
		return nil, malformedXMLError("NoncurrentVersionExpiration contains unsupported XML elements.")
	}
	if len(raw.NoncurrentDays) != 1 {
		return nil, malformedXMLError("NoncurrentVersionExpiration must contain exactly one NoncurrentDays element.")
	}
	if len(raw.NewerNoncurrentVersions) > 1 {
		return nil, malformedXMLError("NoncurrentVersionExpiration must contain at most one NewerNoncurrentVersions element.")
	}

	days, err := parseLifecycleInt(raw.NoncurrentDays[0], "NoncurrentDays")
	if err != nil {
		return nil, err
	}
	out := &lifecycle.NoncurrentVersionExpiration{
		NoncurrentDays: days,
	}
	if len(raw.NewerNoncurrentVersions) == 1 {
		newer, err := parseLifecycleInt(raw.NewerNoncurrentVersions[0], "NewerNoncurrentVersions")
		if err != nil {
			return nil, err
		}
		out.NewerNoncurrentVersions = &newer
	}
	return out, nil
}

func parseLifecycleAbortMPUXML(items []lifecycleAbortMultipartDecode) (*lifecycle.AbortIncompleteMultipartUpload, error) {
	if len(items) == 0 {
		return nil, nil
	}
	if len(items) > 1 {
		return nil, malformedXMLError("Lifecycle Rule must contain at most one AbortIncompleteMultipartUpload element.")
	}

	raw := items[0]
	if len(raw.Extra) > 0 {
		return nil, malformedXMLError("AbortIncompleteMultipartUpload contains unsupported XML elements.")
	}
	if len(raw.DaysAfterInitiation) != 1 {
		return nil, malformedXMLError("AbortIncompleteMultipartUpload must contain exactly one DaysAfterInitiation element.")
	}

	days, err := parseLifecycleInt(raw.DaysAfterInitiation[0], "DaysAfterInitiation")
	if err != nil {
		return nil, err
	}
	return &lifecycle.AbortIncompleteMultipartUpload{
		DaysAfterInitiation: days,
	}, nil
}

func parseLifecycleInt(raw, field string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, malformedXMLError(fmt.Sprintf("%s must be a valid integer.", field))
	}
	v, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, malformedXMLError(fmt.Sprintf("%s must be a valid integer.", field))
	}
	return int(v), nil
}

func parseLifecycleInt64(raw, field string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, malformedXMLError(fmt.Sprintf("%s must be a valid integer.", field))
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, malformedXMLError(fmt.Sprintf("%s must be a valid integer.", field))
	}
	return v, nil
}

func parseLifecycleBool(raw, field string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, malformedXMLError(fmt.Sprintf("%s must be true or false.", field))
	}
}

func parseLifecycleDate(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, malformedXMLError("Expiration Date must not be empty.")
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, malformedXMLError("Expiration Date must conform to ISO-8601 UTC midnight format (e.g. 2026-12-31T00:00:00Z).")
	}
	if err := lifecycle.ValidateUTCMidnight(parsed); err != nil {
		return time.Time{}, mapLifecycleError(err)
	}
	return parsed.UTC(), nil
}

func mapLifecycleError(err error) *APIError {
	switch {
	case errors.Is(err, lifecycle.ErrUnsupportedAction):
		return WrapError(http.StatusNotImplemented, "NotImplemented", err.Error(), ErrNotImplemented)
	case errors.Is(err, lifecycle.ErrInvalidTag):
		return invalidTagError(err.Error())
	case errors.Is(err, lifecycle.ErrInvalidArgument):
		return invalidArgError(err.Error())
	case errors.Is(err, lifecycle.ErrInvalidConfiguration):
		return malformedXMLError(err.Error())
	default:
		return malformedXMLError(err.Error())
	}
}

// BuildLifecycleConfigurationXML normalizes and validates cfg and constructs a canonical,
// deterministic S3 Lifecycle v2 XML document with the S3 XML namespace.
func BuildLifecycleConfigurationXML(cfg lifecycle.Configuration) (LifecycleConfigurationXML, error) {
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return LifecycleConfigurationXML{}, mapLifecycleError(err)
	}

	rules := make([]LifecycleRuleXML, 0, len(norm.Rules))
	for _, r := range norm.Rules {
		xmlRule := LifecycleRuleXML{
			ID:     r.ID,
			Filter: buildLifecycleFilterXML(r.Filter),
			Status: string(r.Status),
		}
		if r.Expiration != nil {
			expXML := &LifecycleExpirationXML{
				Days:                      r.Expiration.Days,
				ExpiredObjectDeleteMarker: r.Expiration.ExpiredObjectDeleteMarker,
			}
			if r.Expiration.Date != nil {
				expXML.Date = FormatS3Timestamp(*r.Expiration.Date)
			}
			xmlRule.Expiration = expXML
		}
		if r.NoncurrentVersionExpiration != nil {
			xmlRule.NoncurrentVersionExpiration = &LifecycleNoncurrentExpirationXML{
				NoncurrentDays:          r.NoncurrentVersionExpiration.NoncurrentDays,
				NewerNoncurrentVersions: r.NoncurrentVersionExpiration.NewerNoncurrentVersions,
			}
		}
		if r.AbortIncompleteMultipartUpload != nil {
			xmlRule.AbortIncompleteMultipartUpload = &LifecycleAbortMultipartUploadXML{
				DaysAfterInitiation: r.AbortIncompleteMultipartUpload.DaysAfterInitiation,
			}
		}
		rules = append(rules, xmlRule)
	}

	return LifecycleConfigurationXML{
		XMLNS: S3XMLNamespace,
		Rules: rules,
	}, nil
}

func buildLifecycleFilterXML(f lifecycle.Filter) LifecycleFilterXML {
	count := f.PredicateCount()
	if count == 0 {
		return LifecycleFilterXML{}
	}
	if count == 1 {
		if f.Prefix != "" {
			p := f.Prefix
			return LifecycleFilterXML{Prefix: &p}
		}
		if len(f.Tags) == 1 {
			return LifecycleFilterXML{
				Tag: &TagXML{
					Key:   f.Tags[0].Key,
					Value: f.Tags[0].Value,
				},
			}
		}
		if f.ObjectSizeGreaterThan != nil {
			v := *f.ObjectSizeGreaterThan
			return LifecycleFilterXML{ObjectSizeGreaterThan: &v}
		}
		if f.ObjectSizeLessThan != nil {
			v := *f.ObjectSizeLessThan
			return LifecycleFilterXML{ObjectSizeLessThan: &v}
		}
	}

	andXML := &LifecycleAndXML{
		ObjectSizeGreaterThan: f.ObjectSizeGreaterThan,
		ObjectSizeLessThan:    f.ObjectSizeLessThan,
	}
	if f.Prefix != "" {
		p := f.Prefix
		andXML.Prefix = &p
	}
	if len(f.Tags) > 0 {
		andXML.Tags = make([]TagXML, 0, len(f.Tags))
		for _, t := range f.Tags {
			andXML.Tags = append(andXML.Tags, TagXML{Key: t.Key, Value: t.Value})
		}
	}
	return LifecycleFilterXML{And: andXML}
}

// MarshalLifecycleConfigurationXML normalizes, validates, and marshals cfg into
// canonical UTF-8 S3 Lifecycle v2 XML prefixed with xml.Header.
func MarshalLifecycleConfigurationXML(cfg lifecycle.Configuration) ([]byte, error) {
	doc, err := BuildLifecycleConfigurationXML(cfg)
	if err != nil {
		return nil, err
	}
	return MarshalXML(doc)
}
