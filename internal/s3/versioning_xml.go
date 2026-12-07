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
// It returns "Enabled" or "Suspended" on success, accepts <MfaDelete>Disabled</MfaDelete>,
// rejects <MfaDelete>Enabled</MfaDelete> with 501 NotImplemented (wrapping ErrNotImplemented),
// rejects other <MfaDelete> values, malformed XML, or missing/duplicate elements with
// 400 MalformedXML, and rejects unrecognized <Status> values with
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
		switch doc.MfaDelete[0] {
		case "Disabled":
			// Explicitly disabled MFA Delete is accepted as a no-op.
		case "Enabled":
			return "", WrapError(http.StatusNotImplemented, "NotImplemented", "MFA Delete is not supported.", ErrNotImplemented)
		default:
			return "", malformedXMLError(fmt.Sprintf("Invalid MfaDelete %q; must be Enabled or Disabled.", doc.MfaDelete[0]))
		}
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

// ListVersionItemXML represents a single entry in the canonical interleaved
// (Key ASC, newest-first) wire order of ListVersionsResultXML.
type ListVersionItemXML struct {
	IsDeleteMarker bool
	Version        ObjectVersionXML
	DeleteMarker   DeleteMarkerXML
}

// ListVersionsResultXML is the XML response document for S3 ListObjectVersions
// (GET /{bucket}?versions).
type ListVersionsResultXML struct {
	XMLName             xml.Name             `xml:"ListVersionsResult"`
	XMLNS               string               `xml:"xmlns,attr"`
	Name                string               `xml:"Name"`
	Prefix              string               `xml:"Prefix"`
	KeyMarker           string               `xml:"KeyMarker"`
	VersionIDMarker     string               `xml:"VersionIdMarker"`
	NextKeyMarker       string               `xml:"NextKeyMarker,omitempty"`
	NextVersionIDMarker string               `xml:"NextVersionIdMarker,omitempty"`
	MaxKeys             int                  `xml:"MaxKeys"`
	Delimiter           string               `xml:"Delimiter,omitempty"`
	EncodingType        string               `xml:"EncodingType,omitempty"`
	IsTruncated         bool                 `xml:"IsTruncated"`
	Versions            []ObjectVersionXML   `xml:"Version"`
	DeleteMarkers       []DeleteMarkerXML    `xml:"DeleteMarker"`
	Items               []ListVersionItemXML `xml:"-"`
	CommonPrefixes      []CommonPrefixXML    `xml:"CommonPrefixes"`
}

func normalizeObjectVersionXML(v ObjectVersionXML, urlEncode bool) ObjectVersionXML {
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
	return item
}

func normalizeDeleteMarkerXML(dm DeleteMarkerXML, urlEncode bool) DeleteMarkerXML {
	item := dm
	item.Key = maybeEncodeS3URL(dm.Key, urlEncode)
	if dm.Owner != nil {
		o := *dm.Owner
		item.Owner = &o
	}
	return item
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
		versions = append(versions, normalizeObjectVersionXML(v, urlEncode))
	}

	markers := make([]DeleteMarkerXML, 0, len(res.DeleteMarkers))
	for _, dm := range res.DeleteMarkers {
		markers = append(markers, normalizeDeleteMarkerXML(dm, urlEncode))
	}

	items := make([]ListVersionItemXML, 0, len(res.Items))
	for _, entry := range res.Items {
		if entry.IsDeleteMarker {
			items = append(items, ListVersionItemXML{
				IsDeleteMarker: true,
				DeleteMarker:   normalizeDeleteMarkerXML(entry.DeleteMarker, urlEncode),
			})
		} else {
			items = append(items, ListVersionItemXML{
				Version: normalizeObjectVersionXML(entry.Version, urlEncode),
			})
		}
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
		Items:           items,
		CommonPrefixes:  prefixes,
	}
	if res.IsTruncated {
		out.NextKeyMarker = maybeEncodeS3URL(res.NextKeyMarker, urlEncode)
		out.NextVersionIDMarker = res.NextVersionIDMarker
	}
	return out, nil
}

// MarshalXML encodes ListVersionsResultXML while preserving exact interleaved
// <Version> and <DeleteMarker> wire order when Items is populated.
func (r ListVersionsResultXML) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	start.Name = xml.Name{Local: "ListVersionsResult"}
	if r.XMLNS != "" {
		start.Attr = []xml.Attr{{Name: xml.Name{Local: "xmlns"}, Value: r.XMLNS}}
	}
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	if err := r.encodeHeaderElements(e); err != nil {
		return err
	}
	if err := r.encodeBodyEntries(e); err != nil {
		return err
	}
	for _, cp := range r.CommonPrefixes {
		if err := e.EncodeElement(cp, xml.StartElement{Name: xml.Name{Local: "CommonPrefixes"}}); err != nil {
			return err
		}
	}
	return e.EncodeToken(start.End())
}

func (r ListVersionsResultXML) encodeHeaderElements(e *xml.Encoder) error {
	fields := []struct {
		name      string
		val       any
		omitempty bool
	}{
		{"Name", r.Name, false},
		{"Prefix", r.Prefix, false},
		{"KeyMarker", r.KeyMarker, false},
		{"VersionIdMarker", r.VersionIDMarker, false},
		{"NextKeyMarker", r.NextKeyMarker, true},
		{"NextVersionIdMarker", r.NextVersionIDMarker, true},
		{"MaxKeys", r.MaxKeys, false},
		{"Delimiter", r.Delimiter, true},
		{"EncodingType", r.EncodingType, true},
		{"IsTruncated", r.IsTruncated, false},
	}
	for _, f := range fields {
		if f.omitempty {
			if s, ok := f.val.(string); ok && s == "" {
				continue
			}
		}
		if err := e.EncodeElement(f.val, xml.StartElement{Name: xml.Name{Local: f.name}}); err != nil {
			return err
		}
	}
	return nil
}

func (r ListVersionsResultXML) encodeBodyEntries(e *xml.Encoder) error {
	if len(r.Items) > 0 {
		for _, item := range r.Items {
			if item.IsDeleteMarker {
				if err := e.EncodeElement(item.DeleteMarker, xml.StartElement{Name: xml.Name{Local: "DeleteMarker"}}); err != nil {
					return err
				}
			} else {
				if err := e.EncodeElement(item.Version, xml.StartElement{Name: xml.Name{Local: "Version"}}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, v := range r.Versions {
		if err := e.EncodeElement(v, xml.StartElement{Name: xml.Name{Local: "Version"}}); err != nil {
			return err
		}
	}
	for _, dm := range r.DeleteMarkers {
		if err := e.EncodeElement(dm, xml.StartElement{Name: xml.Name{Local: "DeleteMarker"}}); err != nil {
			return err
		}
	}
	return nil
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
