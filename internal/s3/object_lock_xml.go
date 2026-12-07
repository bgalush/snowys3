package s3

import (
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ObjectLockEnabledValue is the canonical S3 XML value for <ObjectLockEnabled>.
	ObjectLockEnabledValue = "Enabled"

	// ObjectLockModeGovernance is the S3 Object Lock GOVERNANCE retention mode.
	ObjectLockModeGovernance = "GOVERNANCE"

	// ObjectLockModeCompliance is the S3 Object Lock COMPLIANCE retention mode.
	ObjectLockModeCompliance = "COMPLIANCE"

	// ObjectLockLegalHoldOn is the S3 Object Lock Legal Hold ON status.
	ObjectLockLegalHoldOn = "ON"

	// ObjectLockLegalHoldOff is the S3 Object Lock Legal Hold OFF status.
	ObjectLockLegalHoldOff = "OFF"

	// HeaderBucketObjectLockEnabled is the CreateBucket header enabling Object Lock.
	HeaderBucketObjectLockEnabled = "x-amz-bucket-object-lock-enabled"

	// HeaderBypassGovernanceRetention is the header authorizing GOVERNANCE retention bypass.
	HeaderBypassGovernanceRetention = "x-amz-bypass-governance-retention" //nolint:gosec // G101: S3 HTTP header name, not a credential

	// HeaderObjectLockMode is the object retention mode header on write and read responses.
	HeaderObjectLockMode = "x-amz-object-lock-mode"

	// HeaderObjectLockRetainUntilDate is the object retention expiration header.
	HeaderObjectLockRetainUntilDate = "x-amz-object-lock-retain-until-date"

	// HeaderObjectLockLegalHold is the object legal hold status header.
	HeaderObjectLockLegalHold = "x-amz-object-lock-legal-hold"
)

// ObjectLockDefaultRetentionXML represents <DefaultRetention> inside <Rule>
// of an S3 ObjectLockConfiguration XML document.
type ObjectLockDefaultRetentionXML struct {
	Mode  string `xml:"Mode"`
	Days  int    `xml:"Days,omitempty"`
	Years int    `xml:"Years,omitempty"`
}

// ObjectLockRuleXML represents <Rule> inside an S3 ObjectLockConfiguration XML document.
type ObjectLockRuleXML struct {
	DefaultRetention ObjectLockDefaultRetentionXML `xml:"DefaultRetention"`
}

// ObjectLockConfigXML is the canonical S3 XML document for
// GetObjectLockConfiguration and PutObjectLockConfiguration.
type ObjectLockConfigXML struct {
	XMLName           xml.Name           `xml:"ObjectLockConfiguration"`
	XMLNS             string             `xml:"xmlns,attr,omitempty"`
	ObjectLockEnabled string             `xml:"ObjectLockEnabled"`
	Rule              *ObjectLockRuleXML `xml:"Rule,omitempty"`
}

// ObjectRetentionXML is the canonical S3 XML document for
// GetObjectRetention and PutObjectRetention.
type ObjectRetentionXML struct {
	XMLName         xml.Name `xml:"Retention"`
	XMLNS           string   `xml:"xmlns,attr"`
	Mode            string   `xml:"Mode"`
	RetainUntilDate string   `xml:"RetainUntilDate"`
}

// ObjectLegalHoldXML is the canonical S3 XML document for
// GetObjectLegalHold and PutObjectLegalHold.
type ObjectLegalHoldXML struct {
	XMLName xml.Name `xml:"LegalHold"`
	XMLNS   string   `xml:"xmlns,attr"`
	Status  string   `xml:"Status"`
}

// --- Strict Intermediate XML Decode Structs ---

type objectLockConfigDecodeXML struct {
	XMLName           xml.Name                  `xml:"ObjectLockConfiguration"`
	ObjectLockEnabled []string                  `xml:"ObjectLockEnabled"`
	Rules             []objectLockRuleDecodeXML `xml:"Rule"`
	Extra             []extraXMLElement         `xml:",any"`
	CharData          string                    `xml:",chardata"`
}

type objectLockRuleDecodeXML struct {
	DefaultRetentions []objectLockDefaultRetentionDecodeXML `xml:"DefaultRetention"`
	Extra             []extraXMLElement                     `xml:",any"`
	CharData          string                                `xml:",chardata"`
}

type objectLockDefaultRetentionDecodeXML struct {
	Modes    []string          `xml:"Mode"`
	Days     []string          `xml:"Days"`
	Years    []string          `xml:"Years"`
	Extra    []extraXMLElement `xml:",any"`
	CharData string            `xml:",chardata"`
}

type objectRetentionDecodeXML struct {
	XMLName         xml.Name          `xml:"Retention"`
	Modes           []string          `xml:"Mode"`
	RetainUntilDate []string          `xml:"RetainUntilDate"`
	Extra           []extraXMLElement `xml:",any"`
	CharData        string            `xml:",chardata"`
}

type objectLegalHoldDecodeXML struct {
	XMLName  xml.Name          `xml:"LegalHold"`
	Status   []string          `xml:"Status"`
	Extra    []extraXMLElement `xml:",any"`
	CharData string            `xml:",chardata"`
}

// FormatObjectLockTimestamp formats t as a canonical RFC 3339 UTC timestamp
// for S3 Object Lock XML bodies and x-amz-object-lock-retain-until-date headers.
func FormatObjectLockTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// ParseObjectLockConfigurationXML reads and validates an S3 PutObjectLockConfiguration
// <ObjectLockConfiguration> XML body bounded to MaxConfigXMLBytes (64 KiB).
//
// <ObjectLockEnabled> must be "Enabled". <Rule> is optional; when present it must
// contain a single <DefaultRetention> with a valid <Mode> ("GOVERNANCE" or "COMPLIANCE")
// and exactly one positive 32-bit integer <Days> or <Years>.
func ParseObjectLockConfigurationXML(r io.Reader) (ObjectLockConfigXML, error) {
	var doc objectLockConfigDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "ObjectLockConfiguration", &doc); err != nil {
		return ObjectLockConfigXML{}, err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return ObjectLockConfigXML{}, malformedXMLError("ObjectLockConfiguration contains unsupported XML content.")
	}
	if len(doc.ObjectLockEnabled) != 1 {
		return ObjectLockConfigXML{}, malformedXMLError("ObjectLockConfiguration must contain exactly one ObjectLockEnabled element.")
	}
	if doc.ObjectLockEnabled[0] != ObjectLockEnabledValue {
		return ObjectLockConfigXML{}, malformedXMLError("ObjectLockEnabled must be set to Enabled.")
	}
	if len(doc.Rules) > 1 {
		return ObjectLockConfigXML{}, malformedXMLError("ObjectLockConfiguration must contain at most one Rule element.")
	}

	out := ObjectLockConfigXML{
		XMLNS:             S3XMLNamespace,
		ObjectLockEnabled: ObjectLockEnabledValue,
	}
	if len(doc.Rules) == 1 {
		rule, err := parseObjectLockRuleXML(doc.Rules[0])
		if err != nil {
			return ObjectLockConfigXML{}, err
		}
		out.Rule = rule
	}
	return out, nil
}

func parseObjectLockRuleXML(raw objectLockRuleDecodeXML) (*ObjectLockRuleXML, error) {
	if len(raw.Extra) > 0 || strings.TrimSpace(raw.CharData) != "" {
		return nil, malformedXMLError("ObjectLockConfiguration Rule contains unsupported XML content.")
	}
	if len(raw.DefaultRetentions) != 1 {
		return nil, malformedXMLError("ObjectLockConfiguration Rule must contain exactly one DefaultRetention element.")
	}

	dr, err := parseDefaultRetentionXML(raw.DefaultRetentions[0])
	if err != nil {
		return nil, err
	}
	return &ObjectLockRuleXML{DefaultRetention: dr}, nil
}

func parseDefaultRetentionXML(raw objectLockDefaultRetentionDecodeXML) (ObjectLockDefaultRetentionXML, error) {
	if len(raw.Extra) > 0 || strings.TrimSpace(raw.CharData) != "" {
		return ObjectLockDefaultRetentionXML{}, malformedXMLError("DefaultRetention contains unsupported XML content.")
	}
	if len(raw.Modes) != 1 {
		return ObjectLockDefaultRetentionXML{}, malformedXMLError("DefaultRetention must contain exactly one Mode element.")
	}
	mode := raw.Modes[0]
	if !isValidObjectLockMode(mode) {
		return ObjectLockDefaultRetentionXML{}, malformedXMLError(fmt.Sprintf("Invalid DefaultRetention Mode %q; must be GOVERNANCE or COMPLIANCE.", mode))
	}
	if len(raw.Days) > 1 || len(raw.Years) > 1 {
		return ObjectLockDefaultRetentionXML{}, malformedXMLError("DefaultRetention must not contain duplicate Days or Years elements.")
	}
	if len(raw.Days) == 1 && len(raw.Years) == 1 {
		return ObjectLockDefaultRetentionXML{}, malformedXMLError("DefaultRetention cannot specify both Days and Years.")
	}
	if len(raw.Days) == 0 && len(raw.Years) == 0 {
		return ObjectLockDefaultRetentionXML{}, malformedXMLError("DefaultRetention must specify either Days or Years.")
	}

	out := ObjectLockDefaultRetentionXML{Mode: mode}
	if len(raw.Days) == 1 {
		days, err := parseRetentionPeriodInt(raw.Days[0], "Days")
		if err != nil {
			return ObjectLockDefaultRetentionXML{}, err
		}
		out.Days = days
	} else {
		years, err := parseRetentionPeriodInt(raw.Years[0], "Years")
		if err != nil {
			return ObjectLockDefaultRetentionXML{}, err
		}
		out.Years = years
	}
	return out, nil
}

func parseRetentionPeriodInt(raw, field string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, malformedXMLError(fmt.Sprintf("DefaultRetention %s must be a valid integer.", field))
	}
	v, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, malformedXMLError(fmt.Sprintf("DefaultRetention %s must be a valid 32-bit integer.", field))
	}
	if v <= 0 {
		return 0, WrapError(http.StatusBadRequest, "InvalidRetentionPeriod", "Default retention period must be a positive integer value", ErrInvalidArgument)
	}
	return int(v), nil
}

// MarshalObjectLockConfigurationXML marshals a bucket's Object Lock configuration
// into canonical S3 XML prefixed with xml.Header and carrying S3XMLNamespace.
//
// enabled must be true. When mode, days, and years are all zero values, <Rule> is
// omitted; otherwise mode must be GOVERNANCE or COMPLIANCE and exactly one of
// days or years must be a positive 32-bit integer.
func MarshalObjectLockConfigurationXML(enabled bool, mode string, days, years int) ([]byte, error) {
	if !enabled {
		return nil, invalidArgError("ObjectLockEnabled must be true to marshal ObjectLockConfiguration.")
	}

	doc := ObjectLockConfigXML{
		XMLNS:             S3XMLNamespace,
		ObjectLockEnabled: ObjectLockEnabledValue,
	}

	if mode == "" && days == 0 && years == 0 {
		return MarshalXML(doc)
	}

	if !isValidObjectLockMode(mode) {
		return nil, invalidArgError(fmt.Sprintf("Invalid DefaultRetention Mode %q; must be GOVERNANCE or COMPLIANCE.", mode))
	}
	if days < 0 || years < 0 || days > math.MaxInt32 || years > math.MaxInt32 {
		return nil, invalidArgError("Default retention period must be a positive 32-bit integer.")
	}
	if (days > 0) == (years > 0) {
		return nil, invalidArgError("DefaultRetention must specify exactly one of Days or Years.")
	}

	doc.Rule = &ObjectLockRuleXML{
		DefaultRetention: ObjectLockDefaultRetentionXML{
			Mode:  mode,
			Days:  days,
			Years: years,
		},
	}
	return MarshalXML(doc)
}

// ParseObjectRetentionXML reads and validates an S3 PutObjectRetention <Retention>
// XML body bounded to MaxConfigXMLBytes (64 KiB).
//
// An empty <Retention/> document (used with BypassGovernanceRetention to clear
// GOVERNANCE retention) returns ("", nil, true, nil). Otherwise both <Mode>
// ("GOVERNANCE" or "COMPLIANCE") and an ISO-8601 RFC3339/RFC3339Nano
// <RetainUntilDate> (normalized to UTC) are required.
func ParseObjectRetentionXML(r io.Reader) (mode string, retainUntil *time.Time, isEmpty bool, err error) {
	var doc objectRetentionDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "Retention", &doc); err != nil {
		return "", nil, false, err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return "", nil, false, malformedXMLError("Retention contains unsupported XML content.")
	}
	if len(doc.Modes) > 1 || len(doc.RetainUntilDate) > 1 {
		return "", nil, false, malformedXMLError("Retention must not contain duplicate Mode or RetainUntilDate elements.")
	}
	if len(doc.Modes) == 0 && len(doc.RetainUntilDate) == 0 {
		return "", nil, true, nil
	}
	if len(doc.Modes) != 1 || len(doc.RetainUntilDate) != 1 {
		return "", nil, false, malformedXMLError("Retention must specify both Mode and RetainUntilDate.")
	}

	mode = doc.Modes[0]
	if !isValidObjectLockMode(mode) {
		return "", nil, false, malformedXMLError(fmt.Sprintf("Invalid Retention Mode %q; must be GOVERNANCE or COMPLIANCE.", mode))
	}

	ts, err := parseObjectLockTimestamp(doc.RetainUntilDate[0])
	if err != nil {
		return "", nil, false, err
	}
	return mode, &ts, false, nil
}

// MarshalObjectRetentionXML marshals an object's retention settings into canonical
// S3 XML prefixed with xml.Header and carrying S3XMLNamespace.
func MarshalObjectRetentionXML(mode string, retainUntil time.Time) ([]byte, error) {
	if !isValidObjectLockMode(mode) {
		return nil, invalidArgError(fmt.Sprintf("Invalid Retention Mode %q; must be GOVERNANCE or COMPLIANCE.", mode))
	}
	if err := validateObjectLockTimestamp(retainUntil); err != nil {
		return nil, err
	}
	return MarshalXML(ObjectRetentionXML{
		XMLNS:           S3XMLNamespace,
		Mode:            mode,
		RetainUntilDate: FormatObjectLockTimestamp(retainUntil),
	})
}

// ParseObjectLegalHoldXML reads and validates an S3 PutObjectLegalHold <LegalHold>
// XML body bounded to MaxConfigXMLBytes (64 KiB), returning "ON" or "OFF".
func ParseObjectLegalHoldXML(r io.Reader) (string, error) {
	var doc objectLegalHoldDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "LegalHold", &doc); err != nil {
		return "", err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return "", malformedXMLError("LegalHold contains unsupported XML content.")
	}
	if len(doc.Status) != 1 {
		return "", malformedXMLError("LegalHold must contain exactly one Status element.")
	}
	status := doc.Status[0]
	if !isValidLegalHoldStatus(status) {
		return "", malformedXMLError(fmt.Sprintf("Invalid LegalHold Status %q; must be ON or OFF.", status))
	}
	return status, nil
}

// MarshalObjectLegalHoldXML marshals an object's legal hold status ("ON" or "OFF")
// into canonical S3 XML prefixed with xml.Header and carrying S3XMLNamespace.
func MarshalObjectLegalHoldXML(status string) ([]byte, error) {
	if !isValidLegalHoldStatus(status) {
		return nil, invalidArgError(fmt.Sprintf("Invalid LegalHold Status %q; must be ON or OFF.", status))
	}
	return MarshalXML(ObjectLegalHoldXML{
		XMLNS:  S3XMLNamespace,
		Status: status,
	})
}

// ParseBucketObjectLockHeader parses the CreateBucket x-amz-bucket-object-lock-enabled
// header value ("" -> false; case-insensitive "true" -> true; "false" -> false;
// any other value -> 400 InvalidArgument).
func ParseBucketObjectLockHeader(raw string) (bool, error) {
	return parseObjectLockBoolHeader(raw, HeaderBucketObjectLockEnabled)
}

// ParseBypassGovernanceHeader parses the x-amz-bypass-governance-retention header value
// ("" -> false; case-insensitive "true" -> true; "false" -> false; any other value ->
// 400 InvalidArgument).
func ParseBypassGovernanceHeader(raw string) (bool, error) {
	return parseObjectLockBoolHeader(raw, HeaderBypassGovernanceRetention)
}

func parseObjectLockBoolHeader(raw, headerName string) (bool, error) {
	if raw == "" {
		return false, nil
	}
	if !utf8.ValidString(raw) || hasHeaderControlChar(raw) {
		return false, invalidArgError(fmt.Sprintf("%s contains invalid characters.", headerName))
	}
	trimmed := strings.TrimSpace(raw)
	switch {
	case strings.EqualFold(trimmed, "true"):
		return true, nil
	case strings.EqualFold(trimmed, "false"):
		return false, nil
	default:
		return false, invalidArgError(fmt.Sprintf("%s must be true or false.", headerName))
	}
}

// ParseObjectLockWriteHeaders parses and validates x-amz-object-lock-mode,
// x-amz-object-lock-retain-until-date, and x-amz-object-lock-legal-hold headers
// on object write requests (PutObject, CopyObject, CreateMultipartUpload, browser POST).
//
// Mode and RetainUntilDate must be provided together (never only one). All invalid,
// duplicated, or mismatched headers return 400 InvalidArgument.
func ParseObjectLockWriteHeaders(h http.Header) (mode string, retainUntil *time.Time, legalHold string, err error) {
	if len(h) == 0 {
		return "", nil, "", nil
	}

	rawMode, err := singleOptionalHeader(h, HeaderObjectLockMode, ErrInvalidArgument)
	if err != nil {
		return "", nil, "", err
	}
	rawDate, err := singleOptionalHeader(h, HeaderObjectLockRetainUntilDate, ErrInvalidArgument)
	if err != nil {
		return "", nil, "", err
	}
	rawLegalHold, err := singleOptionalHeader(h, HeaderObjectLockLegalHold, ErrInvalidArgument)
	if err != nil {
		return "", nil, "", err
	}

	if (rawMode != "") != (rawDate != "") {
		return "", nil, "", invalidArgError("x-amz-object-lock-mode and x-amz-object-lock-retain-until-date must be specified together.")
	}

	if rawMode != "" {
		if !isValidObjectLockMode(rawMode) {
			return "", nil, "", invalidArgError(fmt.Sprintf("Invalid x-amz-object-lock-mode %q; must be GOVERNANCE or COMPLIANCE.", rawMode))
		}
		ts, parseErr := parseObjectLockTimestamp(rawDate)
		if parseErr != nil {
			return "", nil, "", parseErr
		}
		mode = rawMode
		retainUntil = &ts
	}

	if rawLegalHold != "" {
		if !isValidLegalHoldStatus(rawLegalHold) {
			return "", nil, "", invalidArgError(fmt.Sprintf("Invalid x-amz-object-lock-legal-hold %q; must be ON or OFF.", rawLegalHold))
		}
		legalHold = rawLegalHold
	}

	return mode, retainUntil, legalHold, nil
}

func parseObjectLockTimestamp(raw string) (time.Time, error) {
	if !utf8.ValidString(raw) || hasHeaderControlChar(raw) {
		return time.Time{}, invalidArgError("RetainUntilDate contains invalid characters.")
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, invalidArgError("RetainUntilDate must be a valid ISO-8601 timestamp.")
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, invalidArgError("RetainUntilDate must be a valid ISO-8601 timestamp.")
	}
	utc := parsed.UTC()
	if err := validateObjectLockTimestamp(utc); err != nil {
		return time.Time{}, err
	}
	return utc, nil
}

func validateObjectLockTimestamp(t time.Time) error {
	utc := t.UTC()
	if utc.IsZero() || utc.Year() < 1 || utc.Year() > 9999 {
		return invalidArgError("RetainUntilDate must be a valid ISO-8601 timestamp.")
	}
	return nil
}

func isValidObjectLockMode(mode string) bool {
	return mode == ObjectLockModeGovernance || mode == ObjectLockModeCompliance
}

func isValidLegalHoldStatus(status string) bool {
	return status == ObjectLockLegalHoldOn || status == ObjectLockLegalHoldOff
}
