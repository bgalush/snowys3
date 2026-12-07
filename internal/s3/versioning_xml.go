package s3

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const (
	// VersioningStatusUnversioned represents a bucket where versioning has never been enabled.
	VersioningStatusUnversioned = ""

	// VersioningStatusEnabled is the canonical S3 XML Status for enabled bucket versioning.
	VersioningStatusEnabled = "Enabled"

	// VersioningStatusSuspended is the canonical S3 XML Status for suspended bucket versioning.
	VersioningStatusSuspended = "Suspended"
)

// ErrIllegalVersioningConfiguration indicates an invalid S3 bucket versioning status or payload.
var ErrIllegalVersioningConfiguration = errors.New("the versioning configuration specified in the request is invalid")

type versioningConfigDecodeXML struct {
	XMLName   xml.Name          `xml:"VersioningConfiguration"`
	Status    []string          `xml:"Status"`
	MfaDelete []string          `xml:"MfaDelete"`
	Extra     []extraXMLElement `xml:",any"`
}

func illegalVersioningError(msg string) *APIError {
	return WrapError(http.StatusBadRequest, "IllegalVersioningConfigurationException", msg, ErrIllegalVersioningConfiguration)
}

// ParseVersioningConfigurationXML reads and parses an S3 PutBucketVersioning
// <VersioningConfiguration> XML body bounded to MaxConfigXMLBytes (64 KiB).
// It returns "Enabled" or "Suspended" on success, rejects <MfaDelete> with
// 501 NotImplemented (wrapping ErrNotImplemented), rejects malformed XML or missing/duplicate
// elements with 400 MalformedXML, and rejects unrecognized <Status> values with
// 400 IllegalVersioningConfigurationException (wrapping ErrIllegalVersioningConfiguration).
func ParseVersioningConfigurationXML(r io.Reader) (string, error) {
	var doc versioningConfigDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "VersioningConfiguration", &doc); err != nil {
		return "", err
	}
	if len(doc.Extra) > 0 {
		return "", malformedXMLError("VersioningConfiguration contains unsupported XML elements.")
	}
	if len(doc.MfaDelete) > 1 {
		return "", malformedXMLError("VersioningConfiguration must not contain multiple MfaDelete elements.")
	}
	if len(doc.MfaDelete) == 1 {
		return "", WrapError(http.StatusNotImplemented, "NotImplemented", "MFA Delete is not supported.", ErrNotImplemented)
	}
	if len(doc.Status) == 0 {
		return "", malformedXMLError("VersioningConfiguration must contain a Status element.")
	}
	if len(doc.Status) > 1 {
		return "", malformedXMLError("VersioningConfiguration must contain at most one Status element.")
	}

	switch doc.Status[0] {
	case VersioningStatusEnabled:
		return VersioningStatusEnabled, nil
	case VersioningStatusSuspended:
		return VersioningStatusSuspended, nil
	default:
		return "", illegalVersioningError(fmt.Sprintf("Invalid versioning Status %q; must be Enabled or Suspended.", doc.Status[0]))
	}
}

// MarshalVersioningConfigurationXML marshals a bucket versioning status into canonical
// S3 GetBucketVersioning XML prefixed with xml.Header. It accepts "" / "unversioned" /
// "Unversioned" (emitting an empty <VersioningConfiguration xmlns="...">),
// "Enabled" / "enabled", and "Suspended" / "suspended", rejecting other values with
// 400 IllegalVersioningConfigurationException.
func MarshalVersioningConfigurationXML(status string) ([]byte, error) {
	canonical, err := normalizeVersioningStatusForXML(status)
	if err != nil {
		return nil, err
	}
	return MarshalXML(BuildVersioningConfiguration(canonical))
}

func normalizeVersioningStatusForXML(status string) (string, error) {
	switch status {
	case VersioningStatusUnversioned, "unversioned", "Unversioned":
		return VersioningStatusUnversioned, nil
	case VersioningStatusEnabled, "enabled":
		return VersioningStatusEnabled, nil
	case VersioningStatusSuspended, "suspended":
		return VersioningStatusSuspended, nil
	default:
		return "", illegalVersioningError(fmt.Sprintf("Invalid versioning Status %q.", status))
	}
}

// ObjectVersionXML represents a <Version> entry in ListVersionsResultXML.
type ObjectVersionXML struct {
	Key               string `xml:"Key"`
	VersionID         string `xml:"VersionId"`
	IsLatest          bool   `xml:"IsLatest"`
	LastModified      string `xml:"LastModified"`
	ETag              string `xml:"ETag"`
	Size              int64  `xml:"Size"`
	StorageClass      string `xml:"StorageClass"`
	Owner             *Owner `xml:"Owner,omitempty"`
	ChecksumAlgorithm string `xml:"ChecksumAlgorithm,omitempty"`
}

// DeleteMarkerXML represents a <DeleteMarker> entry in ListVersionsResultXML.
type DeleteMarkerXML struct {
	Key          string `xml:"Key"`
	VersionID    string `xml:"VersionId"`
	IsLatest     bool   `xml:"IsLatest"`
	LastModified string `xml:"LastModified"`
	Owner        *Owner `xml:"Owner,omitempty"`
}

// ListVersionsResultXML is the XML response document for S3 ListObjectVersions
// (GET /{bucket}?versions).
type ListVersionsResultXML struct {
	XMLName             xml.Name           `xml:"ListVersionsResult"`
	XMLNS               string             `xml:"xmlns,attr"`
	Name                string             `xml:"Name"`
	Prefix              string             `xml:"Prefix"`
	KeyMarker           string             `xml:"KeyMarker"`
	VersionIDMarker     string             `xml:"VersionIdMarker"`
	NextKeyMarker       string             `xml:"NextKeyMarker,omitempty"`
	NextVersionIDMarker string             `xml:"NextVersionIdMarker,omitempty"`
	MaxKeys             int                `xml:"MaxKeys"`
	Delimiter           string             `xml:"Delimiter,omitempty"`
	EncodingType        string             `xml:"EncodingType,omitempty"`
	IsTruncated         bool               `xml:"IsTruncated"`
	Versions            []ObjectVersionXML `xml:"Version"`
	DeleteMarkers       []DeleteMarkerXML  `xml:"DeleteMarker"`
	CommonPrefixes      []CommonPrefixXML  `xml:"CommonPrefixes"`
}

// BuildListVersionsResultXML returns a normalized copy of res with the canonical S3 XML
// namespace, optional encoding-type=url applied to key/prefix/delimiter/key-marker fields
// (while leaving VersionId / VersionIdMarker / NextVersionIdMarker unencoded per S3 spec),
// quoted ETags, and STANDARD default storage class.
func BuildListVersionsResultXML(res ListVersionsResultXML) (ListVersionsResultXML, error) {
	encType, err := ValidateEncodingType(res.EncodingType)
	if err != nil {
		return ListVersionsResultXML{}, err
	}
	urlEncode := encType == "url"

	versions := make([]ObjectVersionXML, 0, len(res.Versions))
	for _, v := range res.Versions {
		item := v
		item.Key = maybeEncodeS3URL(v.Key, urlEncode)
		if item.ETag != "" {
			item.ETag = QuoteETag(item.ETag)
		}
		if item.StorageClass == "" {
			item.StorageClass = DefaultStorageClass
		}
		if v.Owner != nil {
			o := *v.Owner
			item.Owner = &o
		}
		versions = append(versions, item)
	}

	markers := make([]DeleteMarkerXML, 0, len(res.DeleteMarkers))
	for _, dm := range res.DeleteMarkers {
		item := dm
		item.Key = maybeEncodeS3URL(dm.Key, urlEncode)
		if dm.Owner != nil {
			o := *dm.Owner
			item.Owner = &o
		}
		markers = append(markers, item)
	}

	prefixes := make([]CommonPrefixXML, 0, len(res.CommonPrefixes))
	for _, cp := range res.CommonPrefixes {
		prefixes = append(prefixes, CommonPrefixXML{
			Prefix: maybeEncodeS3URL(cp.Prefix, urlEncode),
		})
	}

	out := ListVersionsResultXML{
		XMLNS:           S3XMLNamespace,
		Name:            res.Name,
		Prefix:          maybeEncodeS3URL(res.Prefix, urlEncode),
		KeyMarker:       maybeEncodeS3URL(res.KeyMarker, urlEncode),
		VersionIDMarker: res.VersionIDMarker,
		MaxKeys:         res.MaxKeys,
		Delimiter:       maybeEncodeS3URL(res.Delimiter, urlEncode),
		EncodingType:    encType,
		IsTruncated:     res.IsTruncated,
		Versions:        versions,
		DeleteMarkers:   markers,
		CommonPrefixes:  prefixes,
	}
	if res.IsTruncated {
		out.NextKeyMarker = maybeEncodeS3URL(res.NextKeyMarker, urlEncode)
		out.NextVersionIDMarker = res.NextVersionIDMarker
	}
	return out, nil
}

// MarshalListVersionsResultXML normalizes and marshals a ListVersionsResultXML into
// canonical UTF-8 S3 XML prefixed with xml.Header.
func MarshalListVersionsResultXML(res ListVersionsResultXML) ([]byte, error) {
	normalized, err := BuildListVersionsResultXML(res)
	if err != nil {
		return nil, err
	}
	return MarshalXML(normalized)
}
