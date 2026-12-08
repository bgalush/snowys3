package storage

import (
	"crypto/md5" //nolint:gosec // G501: S3 SSE-C specification mandates MD5 verification of customer-provided keys
	"encoding/base64"
	"fmt"

	"github.com/bgalush/snowys3/internal/sse"
)

const (
	// SSEModeNone represents an unencrypted object.
	SSEModeNone = ""
	// SSEModeSSES3 represents server-managed AES256 envelope encryption.
	SSEModeSSES3 = "SSE-S3"
	// SSEModeSSEC represents customer-provided AES256 encryption.
	SSEModeSSEC = "SSE-C"
)

// ResolvedSSE holds the resolved effective encryption settings for a write operation.
// CustomerKey is ephemeral and owned by the caller.
type ResolvedSSE struct {
	Mode           string // "" | "SSE-S3" | "SSE-C"
	Algorithm      string // "" | "AES256"
	CustomerKey    []byte // 32 bytes when Mode == SSEModeSSEC
	CustomerKeyMD5 string // canonical base64 MD5 when Mode == SSEModeSSEC
}

// ValidateBucketEncryptionAlgorithm validates a bucket default encryption algorithm.
func ValidateBucketEncryptionAlgorithm(alg string) error {
	if alg != sse.AlgorithmAES256 {
		return fmt.Errorf("%w: unsupported SSEAlgorithm %q; must be %s", ErrInvalidArgument, alg, sse.AlgorithmAES256)
	}
	return nil
}

// ValidateCustomerKeyMaterial verifies that (alg, key, keyMD5) is a valid SSE-C triple
// and returns the canonical base64 MD5 of key.
func ValidateCustomerKeyMaterial(alg string, key []byte, keyMD5 string) (string, error) {
	if alg != sse.AlgorithmAES256 {
		return "", fmt.Errorf("%w: unsupported SSE-C algorithm %q; must be %s", ErrInvalidArgument, alg, sse.AlgorithmAES256)
	}
	if len(key) != sse.KeySize {
		return "", fmt.Errorf("%w: SSE-C customer key must be %d bytes", ErrInvalidArgument, sse.KeySize)
	}
	sum := md5.Sum(key) //nolint:gosec // G401: S3 SSE-C protocol requires MD5 digest of customer key
	canonical := base64.StdEncoding.EncodeToString(sum[:])
	if keyMD5 != "" && !sse.VerifyCustomerKeyMD5(canonical, keyMD5) {
		return "", fmt.Errorf("%w: SSE-C customer key MD5 does not match key", ErrInvalidArgument)
	}
	return canonical, nil
}

// ResolveWriteSSE resolves effective encryption for a write operation with strict precedence:
// explicit SSE-C > explicit SSE-S3 > bucket default SSE-S3 > unencrypted.
func ResolveWriteSSE(explicitAlg, custAlg string, custKey []byte, custKeyMD5, bucketDefaultAlg string) (ResolvedSSE, error) {
	hasSSEC := custAlg != "" || len(custKey) > 0 || custKeyMD5 != ""
	if explicitAlg != "" && hasSSEC {
		return ResolvedSSE{}, fmt.Errorf("%w: cannot specify both SSE-S3 and SSE-C encryption", ErrInvalidArgument)
	}
	if hasSSEC {
		canonicalMD5, err := ValidateCustomerKeyMaterial(custAlg, custKey, custKeyMD5)
		if err != nil {
			return ResolvedSSE{}, err
		}
		return ResolvedSSE{
			Mode:           SSEModeSSEC,
			Algorithm:      sse.AlgorithmAES256,
			CustomerKey:    custKey,
			CustomerKeyMD5: canonicalMD5,
		}, nil
	}
	if explicitAlg != "" {
		if explicitAlg != sse.AlgorithmAES256 {
			return ResolvedSSE{}, fmt.Errorf("%w: unsupported SSEAlgorithm %q; must be %s", ErrInvalidArgument, explicitAlg, sse.AlgorithmAES256)
		}
		return ResolvedSSE{
			Mode:      SSEModeSSES3,
			Algorithm: sse.AlgorithmAES256,
		}, nil
	}
	if bucketDefaultAlg != "" {
		if bucketDefaultAlg != sse.AlgorithmAES256 {
			return ResolvedSSE{}, fmt.Errorf("%w: unsupported bucket default SSEAlgorithm %q", ErrInvalidArgument, bucketDefaultAlg)
		}
		return ResolvedSSE{
			Mode:      SSEModeSSES3,
			Algorithm: sse.AlgorithmAES256,
		}, nil
	}
	return ResolvedSSE{}, nil
}

// HasAnySSEWriteParams reports whether any explicit SSE-S3 or SSE-C write parameters are present.
func HasAnySSEWriteParams(explicitAlg, custAlg string, custKey []byte, custKeyMD5 string) bool {
	return explicitAlg != "" || custAlg != "" || len(custKey) > 0 || custKeyMD5 != ""
}

// ValidateReadSSECustomer validates SSE-C customer headers on GetObject/HeadObject/CopySource/ListObjectParts.
// Missing key on an SSE-C object returns ErrSSECustomerKeyMissing (400 BadRequest);
// wrong key returns ErrSSECustomerKeyMismatch (403 AccessDenied);
// supplying SSE-C headers for a non-SSE-C object returns 400 InvalidRequest.
func ValidateReadSSECustomer(objCustAlg, objCustMD5, reqCustAlg string, reqCustKey []byte, reqCustMD5 string) error {
	hasReq := reqCustAlg != "" || len(reqCustKey) > 0 || reqCustMD5 != ""
	if objCustAlg == "" {
		if hasReq {
			return NewS3Error(ErrInvalidRequest, "The object was not stored using SSE-C.")
		}
		return nil
	}
	if !hasReq {
		return ErrSSECustomerKeyMissing
	}
	canonicalMD5, err := ValidateCustomerKeyMaterial(reqCustAlg, reqCustKey, reqCustMD5)
	if err != nil {
		return err
	}
	if !sse.VerifyCustomerKeyMD5(objCustMD5, canonicalMD5) {
		return ErrSSECustomerKeyMismatch
	}
	return nil
}

// ValidateUploadPartSSECustomer validates SSE-C customer key parameters on UploadPart / UploadPartCopy
// against the parent multipart upload's recorded encryption metadata.
func ValidateUploadPartSSECustomer(uploadCustAlg, uploadCustMD5, reqCustAlg string, reqCustKey []byte, reqCustMD5 string) error {
	hasReq := reqCustAlg != "" || len(reqCustKey) > 0 || reqCustMD5 != ""
	if uploadCustAlg == "" {
		if hasReq {
			return NewS3Error(ErrInvalidArgument, "SSE-C customer encryption headers cannot be used with a non-SSE-C multipart upload.")
		}
		return nil
	}
	if !hasReq {
		return NewS3Error(ErrInvalidArgument, "SSE-C customer encryption headers are required for parts of an SSE-C multipart upload.")
	}
	canonicalMD5, err := ValidateCustomerKeyMaterial(reqCustAlg, reqCustKey, reqCustMD5)
	if err != nil {
		return err
	}
	if !sse.VerifyCustomerKeyMD5(uploadCustMD5, canonicalMD5) {
		return ErrSSECustomerKeyMismatch
	}
	return nil
}

// ValidateCompleteMultipartSSECustomer validates optional SSE-C customer headers on
// CompleteMultipartUpload against the parent multipart upload's encryption metadata.
// Omitting SSE-C headers on CompleteMultipartUpload is permitted (matching AWS S3 and
// standard S3 SDKs), whereas supplying headers on a non-SSE-C upload returns 400
// InvalidArgument and supplying a mismatched key returns 403 AccessDenied.
func ValidateCompleteMultipartSSECustomer(uploadCustAlg, uploadCustMD5, reqCustAlg string, reqCustKey []byte, reqCustMD5 string) error {
	hasReq := reqCustAlg != "" || len(reqCustKey) > 0 || reqCustMD5 != ""
	if !hasReq {
		return nil
	}
	if uploadCustAlg == "" {
		return NewS3Error(ErrInvalidArgument, "SSE-C customer encryption headers cannot be used with a non-SSE-C multipart upload.")
	}
	canonicalMD5, err := ValidateCustomerKeyMaterial(reqCustAlg, reqCustKey, reqCustMD5)
	if err != nil {
		return err
	}
	if !sse.VerifyCustomerKeyMD5(uploadCustMD5, canonicalMD5) {
		return ErrSSECustomerKeyMismatch
	}
	return nil
}
