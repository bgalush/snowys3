package s3

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// SSEAlgorithmAES256 is the canonical S3 SSE algorithm value for AES-256 encryption.
	SSEAlgorithmAES256 = sse.AlgorithmAES256
	// SSEAlgorithmAWSKMS is the S3 KMS SSE algorithm value (rejected with 501 NotImplemented).
	SSEAlgorithmAWSKMS = "aws:kms"
	// SSEAlgorithmAWSKMSDSSE is the S3 dual-layer KMS SSE algorithm value (rejected with 501 NotImplemented).
	SSEAlgorithmAWSKMSDSSE = "aws:kms:dsse"

	// HeaderSSEAlgorithm is the S3 SSE-S3 / SSE-KMS algorithm header.
	HeaderSSEAlgorithm = "x-amz-server-side-encryption"
	// HeaderSSEKMSKeyID is the S3 SSE-KMS key ID header.
	HeaderSSEKMSKeyID = "x-amz-server-side-encryption-aws-kms-key-id"
	// HeaderSSEContext is the S3 SSE-KMS encryption context header.
	HeaderSSEContext = "x-amz-server-side-encryption-context"
	// HeaderSSEBucketKeyEnabled is the S3 KMS bucket key header.
	HeaderSSEBucketKeyEnabled = "x-amz-server-side-encryption-bucket-key-enabled"

	// HeaderSSECustomerAlgorithm is the S3 SSE-C algorithm header.
	HeaderSSECustomerAlgorithm = "x-amz-server-side-encryption-customer-algorithm"
	// HeaderSSECustomerKey is the S3 SSE-C base64-encoded 256-bit customer key header.
	HeaderSSECustomerKey = "x-amz-server-side-encryption-customer-key" //nolint:gosec // G101: S3 HTTP header name, not a credential
	// HeaderSSECustomerKeyMD5 is the S3 SSE-C base64-encoded MD5 digest header.
	HeaderSSECustomerKeyMD5 = "x-amz-server-side-encryption-customer-key-MD5" //nolint:gosec // G101: S3 HTTP header name, not a credential

	// HeaderCopySourceSSECustomerAlgorithm is the S3 CopyObject/UploadPartCopy source SSE-C algorithm header.
	HeaderCopySourceSSECustomerAlgorithm = "x-amz-copy-source-server-side-encryption-customer-algorithm"
	// HeaderCopySourceSSECustomerKey is the S3 CopyObject/UploadPartCopy source SSE-C key header.
	HeaderCopySourceSSECustomerKey = "x-amz-copy-source-server-side-encryption-customer-key" //nolint:gosec // G101: S3 HTTP header name, not a credential
	// HeaderCopySourceSSECustomerKeyMD5 is the S3 CopyObject/UploadPartCopy source SSE-C key MD5 header.
	HeaderCopySourceSSECustomerKeyMD5 = "x-amz-copy-source-server-side-encryption-customer-key-MD5" //nolint:gosec // G101: S3 HTTP header name, not a credential
)

// ErrServerSideEncryptionConfigurationNotFound indicates a bucket has no default encryption configuration.
var ErrServerSideEncryptionConfigurationNotFound = storage.ErrServerSideEncryptionConfigurationNotFound

// ServerSideEncryptionConfigurationNotFoundError returns a canonical S3
// 404 ServerSideEncryptionConfigurationNotFoundError APIError.
func ServerSideEncryptionConfigurationNotFoundError() *APIError {
	return WrapError(
		http.StatusNotFound,
		"ServerSideEncryptionConfigurationNotFoundError",
		"The server side encryption configuration was not found",
		ErrServerSideEncryptionConfigurationNotFound,
	)
}

// ServerSideEncryptionByDefaultXML represents <ApplyServerSideEncryptionByDefault>
// inside a bucket encryption <Rule>.
type ServerSideEncryptionByDefaultXML struct {
	SSEAlgorithm string `xml:"SSEAlgorithm"`
}

// ServerSideEncryptionRuleXML represents <Rule> inside <ServerSideEncryptionConfiguration>.
type ServerSideEncryptionRuleXML struct {
	ApplyServerSideEncryptionByDefault ServerSideEncryptionByDefaultXML `xml:"ApplyServerSideEncryptionByDefault"`
}

// ServerSideEncryptionConfigurationXML is the canonical S3 XML document for
// GetBucketEncryption and PutBucketEncryption.
type ServerSideEncryptionConfigurationXML struct {
	XMLName xml.Name                      `xml:"ServerSideEncryptionConfiguration"`
	XMLNS   string                        `xml:"xmlns,attr"`
	Rules   []ServerSideEncryptionRuleXML `xml:"Rule"`
}

type bucketEncryptionDecodeXML struct {
	XMLName  xml.Name                     `xml:"ServerSideEncryptionConfiguration"`
	Rules    []bucketEncryptionRuleDecode `xml:"Rule"`
	Extra    []extraXMLElement            `xml:",any"`
	CharData string                       `xml:",chardata"`
}

type bucketEncryptionRuleDecode struct {
	Apply            []bucketEncryptionApplyDecode `xml:"ApplyServerSideEncryptionByDefault"`
	BucketKeyEnabled []string                      `xml:"BucketKeyEnabled"`
	Extra            []extraXMLElement             `xml:",any"`
	CharData         string                        `xml:",chardata"`
}

type bucketEncryptionApplyDecode struct {
	SSEAlgorithm   []string          `xml:"SSEAlgorithm"`
	KMSMasterKeyID []string          `xml:"KMSMasterKeyID"`
	Extra          []extraXMLElement `xml:",any"`
	CharData       string            `xml:",chardata"`
}

// ParseBucketEncryptionXML reads and validates an S3 PutBucketEncryption
// <ServerSideEncryptionConfiguration> XML body bounded to MaxConfigXMLBytes (64 KiB).
//
// It returns "AES256" on success, rejects "aws:kms" and "aws:kms:dsse" with
// 501 NotImplemented (wrapping ErrNotImplemented), and rejects malformed, empty,
// multi-rule, or unsupported XML payloads with 400 MalformedXML (wrapping ErrMalformedXML).
func ParseBucketEncryptionXML(r io.Reader) (string, error) {
	var doc bucketEncryptionDecodeXML
	if err := DecodeXML(r, MaxConfigXMLBytes, "ServerSideEncryptionConfiguration", &doc); err != nil {
		return "", err
	}
	if len(doc.Extra) > 0 || strings.TrimSpace(doc.CharData) != "" {
		return "", malformedXMLError("ServerSideEncryptionConfiguration contains unsupported XML content.")
	}
	if len(doc.Rules) != 1 {
		return "", malformedXMLError("ServerSideEncryptionConfiguration must contain exactly one Rule element.")
	}

	return parseBucketEncryptionRuleXML(doc.Rules[0])
}

func parseBucketEncryptionRuleXML(rule bucketEncryptionRuleDecode) (string, error) {
	if len(rule.Extra) > 0 || strings.TrimSpace(rule.CharData) != "" {
		return "", malformedXMLError("ServerSideEncryptionConfiguration Rule contains unsupported XML content.")
	}
	if len(rule.Apply) != 1 {
		return "", malformedXMLError("ServerSideEncryptionConfiguration Rule must contain exactly one ApplyServerSideEncryptionByDefault element.")
	}
	if len(rule.BucketKeyEnabled) > 1 {
		return "", malformedXMLError("ServerSideEncryptionConfiguration Rule must contain at most one BucketKeyEnabled element.")
	}
	if len(rule.BucketKeyEnabled) == 1 && rule.BucketKeyEnabled[0] != "true" && rule.BucketKeyEnabled[0] != "false" {
		return "", malformedXMLError("BucketKeyEnabled must be true or false.")
	}

	apply := rule.Apply[0]
	if len(apply.Extra) > 0 || strings.TrimSpace(apply.CharData) != "" {
		return "", malformedXMLError("ApplyServerSideEncryptionByDefault contains unsupported XML content.")
	}
	if len(apply.SSEAlgorithm) != 1 {
		return "", malformedXMLError("ApplyServerSideEncryptionByDefault must contain exactly one SSEAlgorithm element.")
	}
	if len(apply.KMSMasterKeyID) > 1 {
		return "", malformedXMLError("ApplyServerSideEncryptionByDefault must contain at most one KMSMasterKeyID element.")
	}

	alg := apply.SSEAlgorithm[0]
	switch alg {
	case SSEAlgorithmAES256:
		if len(apply.KMSMasterKeyID) == 1 && strings.TrimSpace(apply.KMSMasterKeyID[0]) != "" {
			return "", malformedXMLError("KMSMasterKeyID is not valid when SSEAlgorithm is AES256.")
		}
		return SSEAlgorithmAES256, nil
	case SSEAlgorithmAWSKMS, SSEAlgorithmAWSKMSDSSE:
		return "", WrapError(
			http.StatusNotImplemented,
			"NotImplemented",
			fmt.Sprintf("Server-side encryption algorithm %q is not implemented.", alg),
			ErrNotImplemented,
		)
	default:
		return "", malformedXMLError(fmt.Sprintf("Invalid SSEAlgorithm %q; must be AES256.", alg))
	}
}

// MarshalBucketEncryptionXML marshals a bucket's default SSE algorithm ("AES256")
// into canonical S3 GetBucketEncryption XML prefixed with xml.Header and carrying
// S3XMLNamespace.
func MarshalBucketEncryptionXML(algorithm string) ([]byte, error) {
	if algorithm != SSEAlgorithmAES256 {
		return nil, invalidArgError(fmt.Sprintf("Invalid SSEAlgorithm %q; must be AES256.", algorithm))
	}
	return MarshalXML(ServerSideEncryptionConfigurationXML{
		XMLNS: S3XMLNamespace,
		Rules: []ServerSideEncryptionRuleXML{
			{
				ApplyServerSideEncryptionByDefault: ServerSideEncryptionByDefaultXML{
					SSEAlgorithm: algorithm,
				},
			},
		},
	})
}

// SSECustomerKey holds a validated, decoded SSE-C customer key header triple.
// Callers MUST call Clear() (typically via defer) as soon as the key is no longer needed.
type SSECustomerKey struct {
	Algorithm string
	Key       []byte
	KeyMD5    string
}

// Clear zeroes the raw customer key bytes in memory.
func (k *SSECustomerKey) Clear() {
	if k == nil {
		return
	}
	clear(k.Key)
	k.Key = nil
}

// SSERequest holds the validated server-side encryption headers from an S3 request.
// At most one of Algorithm (SSE-S3) or Customer (SSE-C) is set.
// Callers MUST call Clear() (typically via defer) to wipe any SSE-C key material.
type SSERequest struct {
	Algorithm string
	Customer  *SSECustomerKey
}

// Clear zeroes any decoded SSE-C customer key material held by r.
func (r *SSERequest) Clear() {
	if r == nil {
		return
	}
	r.Customer.Clear()
	r.Customer = nil
}

// ParseSSERequestHeaders parses and validates S3 server-side encryption request headers:
//   - x-amz-server-side-encryption ("AES256"; rejects "aws:kms"/"aws:kms:dsse" with 501 NotImplemented)
//   - x-amz-server-side-encryption-customer-{algorithm,key,key-MD5}
//   - KMS-only headers (x-amz-server-side-encryption-aws-kms-key-id, x-amz-server-side-encryption-context)
//
// Simultaneous SSE-S3 and SSE-C headers, partial SSE-C triples, invalid customer key
// lengths, or MD5 mismatches are rejected with 400 InvalidArgument.
// Callers MUST call defer req.Clear() on any returned SSERequest.
func ParseSSERequestHeaders(h http.Header) (SSERequest, error) {
	if len(h) == 0 {
		return SSERequest{}, nil
	}

	sseAlg, err := singleOptionalHeader(h, HeaderSSEAlgorithm, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}
	kmsKeyID, err := singleOptionalHeader(h, HeaderSSEKMSKeyID, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}
	kmsContext, err := singleOptionalHeader(h, HeaderSSEContext, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}
	bucketKeyEnabled, err := singleOptionalHeader(h, HeaderSSEBucketKeyEnabled, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}
	if bucketKeyEnabled != "" && bucketKeyEnabled != "true" && bucketKeyEnabled != "false" {
		return SSERequest{}, invalidArgError("x-amz-server-side-encryption-bucket-key-enabled must be true or false.")
	}
	custAlg, err := singleOptionalHeader(h, HeaderSSECustomerAlgorithm, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}
	custKey, err := singleOptionalHeader(h, HeaderSSECustomerKey, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}
	custMD5, err := singleOptionalHeader(h, HeaderSSECustomerKeyMD5, ErrInvalidArgument)
	if err != nil {
		return SSERequest{}, err
	}

	hasAnySSEC := custAlg != "" || custKey != "" || custMD5 != ""
	hasKMSExtras := kmsKeyID != "" || kmsContext != "" || bucketKeyEnabled != ""

	if sseAlg != "" {
		if sseAlg == SSEAlgorithmAWSKMS || sseAlg == SSEAlgorithmAWSKMSDSSE {
			return SSERequest{}, WrapError(
				http.StatusNotImplemented,
				"NotImplemented",
				fmt.Sprintf("Server-side encryption algorithm %q is not implemented.", sseAlg),
				ErrNotImplemented,
			)
		}
		if hasAnySSEC {
			return SSERequest{}, invalidArgError("Cannot specify both x-amz-server-side-encryption and SSE-C customer encryption headers.")
		}
		if sseAlg != SSEAlgorithmAES256 {
			return SSERequest{}, invalidArgError("The encryption method specified is not supported.")
		}
		if hasKMSExtras {
			return SSERequest{}, invalidArgError("KMS encryption headers cannot be used with AES256.")
		}
		return SSERequest{Algorithm: SSEAlgorithmAES256}, nil
	}

	if hasKMSExtras {
		return SSERequest{}, invalidArgError("KMS encryption headers require x-amz-server-side-encryption: aws:kms.")
	}

	if !hasAnySSEC {
		return SSERequest{}, nil
	}

	customer, err := parseSSECHeaderTriple(custAlg, custKey, custMD5, "x-amz-server-side-encryption-customer")
	if err != nil {
		return SSERequest{}, err
	}
	return SSERequest{Customer: customer}, nil
}

// ParseCopySourceSSECHeaders parses and validates S3 copy-source SSE-C headers:
//   - x-amz-copy-source-server-side-encryption-customer-algorithm
//   - x-amz-copy-source-server-side-encryption-customer-key
//   - x-amz-copy-source-server-side-encryption-customer-key-MD5
//
// Returns (nil, nil) when no copy-source SSE-C headers are present.
// Callers MUST call defer key.Clear() when a non-nil *SSECustomerKey is returned.
func ParseCopySourceSSECHeaders(h http.Header) (*SSECustomerKey, error) {
	if len(h) == 0 {
		return nil, nil
	}

	custAlg, err := singleOptionalHeader(h, HeaderCopySourceSSECustomerAlgorithm, ErrInvalidArgument)
	if err != nil {
		return nil, err
	}
	custKey, err := singleOptionalHeader(h, HeaderCopySourceSSECustomerKey, ErrInvalidArgument)
	if err != nil {
		return nil, err
	}
	custMD5, err := singleOptionalHeader(h, HeaderCopySourceSSECustomerKeyMD5, ErrInvalidArgument)
	if err != nil {
		return nil, err
	}

	if custAlg == "" && custKey == "" && custMD5 == "" {
		return nil, nil
	}
	return parseSSECHeaderTriple(custAlg, custKey, custMD5, "x-amz-copy-source-server-side-encryption-customer")
}

func parseSSECHeaderTriple(alg, keyB64, keyMD5B64, prefix string) (*SSECustomerKey, error) {
	if alg == "" || keyB64 == "" || keyMD5B64 == "" {
		return nil, invalidArgError(fmt.Sprintf("Requests specifying %s-* encryption must provide algorithm, key, and key-MD5 headers.", prefix))
	}
	if alg != SSEAlgorithmAES256 {
		return nil, invalidArgError("The encryption method specified is not supported. Supported protocols for SSE-C are AES256.")
	}
	rawKey, canonicalMD5, err := sse.ParseCustomerKey(alg, keyB64, keyMD5B64)
	if err != nil {
		return nil, invalidArgError("The provided SSE-C customer key or MD5 is invalid.")
	}
	return &SSECustomerKey{
		Algorithm: SSEAlgorithmAES256,
		Key:       rawKey,
		KeyMD5:    canonicalMD5,
	}, nil
}
