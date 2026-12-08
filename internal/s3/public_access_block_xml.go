package s3

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/bgalush/snowys3/internal/storage"
)

// PublicAccessBlockConfigurationXML is the canonical S3 XML document for
// GetPublicAccessBlock and PutPublicAccessBlock.
type PublicAccessBlockConfigurationXML struct {
	XMLName               xml.Name `xml:"PublicAccessBlockConfiguration"`
	XMLNS                 string   `xml:"xmlns,attr"`
	BlockPublicAcls       bool     `xml:"BlockPublicAcls"`
	IgnorePublicAcls      bool     `xml:"IgnorePublicAcls"`
	BlockPublicPolicy     bool     `xml:"BlockPublicPolicy"`
	RestrictPublicBuckets bool     `xml:"RestrictPublicBuckets"`
}

// PolicyStatusXML is the canonical S3 XML document for GetBucketPolicyStatus.
type PolicyStatusXML struct {
	XMLName  xml.Name `xml:"PolicyStatus"`
	XMLNS    string   `xml:"xmlns,attr"`
	IsPublic bool     `xml:"IsPublic"`
}

type publicAccessBlockDecodeXML struct {
	XMLName               xml.Name          `xml:"PublicAccessBlockConfiguration"`
	BlockPublicAcls       []string          `xml:"BlockPublicAcls"`
	IgnorePublicAcls      []string          `xml:"IgnorePublicAcls"`
	BlockPublicPolicy     []string          `xml:"BlockPublicPolicy"`
	RestrictPublicBuckets []string          `xml:"RestrictPublicBuckets"`
	Extra                 []extraXMLElement `xml:",any"`
	CharData              string            `xml:",chardata"`
}

// ParsePublicAccessBlockXML reads and strictly validates an S3 PutPublicAccessBlock
// <PublicAccessBlockConfiguration> XML body bounded to MaxConfigXMLBytes (64 KiB).
// Unknown elements, duplicate elements, non-whitespace root chardata, or invalid
// boolean values are rejected with 400 MalformedXML (wrapping ErrMalformedXML).
func ParsePublicAccessBlockXML(r io.Reader) (storage.PublicAccessBlock, error) {
	var doc publicAccessBlockDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "PublicAccessBlockConfiguration", &doc); err != nil {
		return storage.PublicAccessBlock{}, err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return storage.PublicAccessBlock{}, malformedXMLError("PublicAccessBlockConfiguration contains unsupported XML content.")
	}

	blockPublicAcls, err := parseOptionalStrictXMLBool("BlockPublicAcls", doc.BlockPublicAcls)
	if err != nil {
		return storage.PublicAccessBlock{}, err
	}
	ignorePublicAcls, err := parseOptionalStrictXMLBool("IgnorePublicAcls", doc.IgnorePublicAcls)
	if err != nil {
		return storage.PublicAccessBlock{}, err
	}
	blockPublicPolicy, err := parseOptionalStrictXMLBool("BlockPublicPolicy", doc.BlockPublicPolicy)
	if err != nil {
		return storage.PublicAccessBlock{}, err
	}
	restrictPublicBuckets, err := parseOptionalStrictXMLBool("RestrictPublicBuckets", doc.RestrictPublicBuckets)
	if err != nil {
		return storage.PublicAccessBlock{}, err
	}

	return storage.PublicAccessBlock{
		BlockPublicAcls:       blockPublicAcls,
		IgnorePublicAcls:      ignorePublicAcls,
		BlockPublicPolicy:     blockPublicPolicy,
		RestrictPublicBuckets: restrictPublicBuckets,
	}, nil
}

func parseOptionalStrictXMLBool(name string, vals []string) (bool, error) {
	if len(vals) == 0 {
		return false, nil
	}
	if len(vals) > 1 {
		return false, malformedXMLError(fmt.Sprintf("PublicAccessBlockConfiguration must contain at most one %s element.", name))
	}
	switch vals[0] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, malformedXMLError(fmt.Sprintf("%s must be true or false.", name))
	}
}

// MarshalPublicAccessBlockXML marshals cfg into canonical S3 GetPublicAccessBlock XML
// prefixed with xml.Header and carrying S3XMLNamespace.
func MarshalPublicAccessBlockXML(cfg storage.PublicAccessBlock) ([]byte, error) {
	return MarshalXML(PublicAccessBlockConfigurationXML{
		XMLNS:                 S3XMLNamespace,
		BlockPublicAcls:       cfg.BlockPublicAcls,
		IgnorePublicAcls:      cfg.IgnorePublicAcls,
		BlockPublicPolicy:     cfg.BlockPublicPolicy,
		RestrictPublicBuckets: cfg.RestrictPublicBuckets,
	})
}

// MarshalPolicyStatusXML marshals isPublic into canonical S3 GetBucketPolicyStatus XML
// prefixed with xml.Header and carrying S3XMLNamespace.
func MarshalPolicyStatusXML(isPublic bool) ([]byte, error) {
	return MarshalXML(PolicyStatusXML{
		XMLNS:    S3XMLNamespace,
		IsPublic: isPublic,
	})
}
