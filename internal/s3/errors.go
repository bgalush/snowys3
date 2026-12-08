package s3

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
)

// S3 protocol sentinel errors returned by decoders, parsers, policy adapters, and CORS evaluators.
var (
	ErrMalformedXML                  = errors.New("the XML you provided was not well-formed or did not validate against our published schema")
	ErrMalformedPolicy               = errors.New("policy has invalid syntax or unsupported statement")
	ErrNoSuchBucketPolicy            = errors.New("the bucket policy does not exist")
	ErrNoSuchCORSConfiguration       = errors.New("the CORS configuration does not exist")
	ErrAccessControlListNotSupported = errors.New("the bucket does not allow ACLs")
	ErrNotImplemented                = errors.New("a header or query parameter you provided implies functionality that is not implemented")
	ErrInvalidArgument               = errors.New("invalid argument")
	ErrInvalidRequest                = errors.New("invalid request")
	ErrInvalidRange                  = errors.New("the requested range is not satisfiable")
	ErrInvalidDigest                 = errors.New("the Content-MD5 or checksum you specified is not valid")
	ErrBadDigest                     = errors.New("the Content-MD5 or checksum you specified did not match what we received")
	ErrEntityTooLarge                = errors.New("your proposed upload exceeds the maximum allowed object size")
	ErrMetadataTooLarge              = errors.New("your metadata headers exceed the maximum allowed metadata size")
	ErrKeyTooLong                    = errors.New("your key is too long")
	ErrMethodNotAllowed              = errors.New("the specified method is not allowed against this resource")
	ErrCORSForbidden                 = errors.New("this CORS request is not allowed")
)

// ErrorResponse is the canonical S3 XML <Error> document.
type ErrorResponse struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource,omitempty"`
	RequestID string   `xml:"RequestId,omitempty"`
}

// APIError carries an S3 HTTP status code, XML error code, client-safe message,
// optional resource path, and optional wrapped sentinel error.
type APIError struct {
	Status   int
	Code     string
	Message  string
	Resource string
	Err      error
}

// NewError builds an APIError with explicit S3 status, code, and message.
func NewError(status int, code, message string) *APIError {
	return &APIError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

// WrapError builds an APIError wrapping sentinel err while preserving errors.Is matching.
func WrapError(status int, code, message string, err error) *APIError {
	if message == "" && err != nil {
		message = err.Error()
	}
	return &APIError{
		Status:  status,
		Code:    code,
		Message: message,
		Err:     err,
	}
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	switch {
	case e.Code != "" && e.Message != "":
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	case e.Message != "":
		return e.Message
	case e.Code != "" && e.Err != nil:
		return fmt.Sprintf("%s: %v", e.Code, e.Err)
	case e.Err != nil:
		return e.Err.Error()
	case e.Code != "":
		return e.Code
	default:
		return "InternalError"
	}
}

func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type errorMapping struct {
	sentinel error
	status   int
	code     string
	message  string
}

// errorMappings defines canonical S3 HTTP status + XML <Code> mappings for
// sigv4, s3auth, storage, and s3 protocol sentinels.
var errorMappings = []errorMapping{
	// sigv4 sentinel mappings
	{sentinel: sigv4.ErrInvalidAccessKeyID, status: http.StatusForbidden, code: "InvalidAccessKeyId", message: "The AWS Access Key Id you provided does not exist in our records."},
	{sentinel: sigv4.ErrExpiredToken, status: http.StatusForbidden, code: "ExpiredToken", message: "The provided token has expired."},
	{sentinel: sigv4.ErrInvalidToken, status: http.StatusForbidden, code: "InvalidToken", message: "The provided token is malformed or otherwise invalid."},
	{sentinel: sigv4.ErrSignatureDoesNotMatch, status: http.StatusForbidden, code: "SignatureDoesNotMatch", message: "The request signature we calculated does not match the signature you provided."},
	{sentinel: sigv4.ErrRequestTimeTooSkewed, status: http.StatusForbidden, code: "RequestTimeTooSkewed", message: "The difference between the request time and the current time is too large."},
	{sentinel: sigv4.ErrAccessDenied, status: http.StatusForbidden, code: "AccessDenied", message: "Access Denied"},
	{sentinel: sigv4.ErrAuthorizationHeaderMalformed, status: http.StatusBadRequest, code: "AuthorizationHeaderMalformed", message: "The authorization header is malformed."},
	{sentinel: sigv4.ErrInvalidPolicyDocument, status: http.StatusBadRequest, code: "InvalidPolicyDocument", message: "Invalid according to Policy."},
	{sentinel: sigv4.ErrEntityTooLarge, status: http.StatusBadRequest, code: "EntityTooLarge", message: "Your proposed upload exceeds the maximum allowed object size."},
	{sentinel: sigv4.ErrEntityTooSmall, status: http.StatusBadRequest, code: "EntityTooSmall", message: "Your proposed upload is smaller than the minimum allowed object size."},
	{sentinel: sigv4.ErrBadDigest, status: http.StatusBadRequest, code: "BadDigest", message: "The Content-MD5 or checksum you specified did not match what we received."},
	{sentinel: sigv4.ErrInvalidDigest, status: http.StatusBadRequest, code: "InvalidDigest", message: "The Content-MD5 or checksum you specified is not valid."},
	{sentinel: sigv4.ErrIncompleteBody, status: http.StatusBadRequest, code: "IncompleteBody", message: "You did not provide the number of bytes specified by the Content-Length HTTP header."},
	{sentinel: sigv4.ErrMissingContentLength, status: http.StatusLengthRequired, code: "MissingContentLength", message: "You must provide the Content-Length HTTP header."},
	{sentinel: sigv4.ErrInvalidArgument, status: http.StatusBadRequest, code: "InvalidArgument", message: "Invalid Argument"},

	// s3auth sentinel mappings
	{sentinel: s3auth.ErrInvalidAccessKeyID, status: http.StatusForbidden, code: "InvalidAccessKeyId", message: "The AWS Access Key Id you provided does not exist in our records."},
	{sentinel: s3auth.ErrExpiredToken, status: http.StatusForbidden, code: "ExpiredToken", message: "The provided token has expired."},
	{sentinel: s3auth.ErrInvalidToken, status: http.StatusForbidden, code: "InvalidToken", message: "The provided token is malformed or otherwise invalid."},
	{sentinel: s3auth.ErrAccessDenied, status: http.StatusForbidden, code: "AccessDenied", message: "Access Denied"},

	// storage sentinel mappings
	{sentinel: storage.ErrNoSuchBucket, status: http.StatusNotFound, code: "NoSuchBucket", message: "The specified bucket does not exist."},
	{sentinel: storage.ErrBucketAlreadyExists, status: http.StatusConflict, code: "BucketAlreadyExists", message: "The requested bucket name is not available."},
	{sentinel: storage.ErrBucketNotEmpty, status: http.StatusConflict, code: "BucketNotEmpty", message: "The bucket you tried to delete is not empty."},
	{sentinel: storage.ErrInvalidBucketName, status: http.StatusBadRequest, code: "InvalidBucketName", message: "The specified bucket is not valid."},
	{sentinel: storage.ErrInvalidStorageType, status: http.StatusBadRequest, code: "InvalidArgument", message: "The specified storage type is not valid."},
	{sentinel: storage.ErrNoSuchKey, status: http.StatusNotFound, code: "NoSuchKey", message: "The specified key does not exist."},
	{sentinel: storage.ErrInvalidKey, status: http.StatusBadRequest, code: "InvalidKey", message: "The specified key is not valid."},
	{sentinel: storage.ErrMetadataTooLarge, status: http.StatusBadRequest, code: "MetadataTooLarge", message: "Your metadata headers exceed the maximum allowed metadata size."},
	{sentinel: storage.ErrInvalidRange, status: http.StatusRequestedRangeNotSatisfiable, code: "InvalidRange", message: "The requested range is not satisfiable."},
	{sentinel: storage.ErrPreconditionFailed, status: http.StatusPreconditionFailed, code: "PreconditionFailed", message: "At least one of the pre-conditions you specified did not hold."},
	{sentinel: storage.ErrNotModified, status: http.StatusNotModified, code: "NotModified", message: ""},
	{sentinel: storage.ErrNoSuchUpload, status: http.StatusNotFound, code: "NoSuchUpload", message: "The specified upload does not exist."},
	{sentinel: storage.ErrInvalidPart, status: http.StatusBadRequest, code: "InvalidPart", message: "One or more of the specified parts could not be found or did not match."},
	{sentinel: storage.ErrInvalidPartOrder, status: http.StatusBadRequest, code: "InvalidPartOrder", message: "The list of parts was not in ascending order."},
	{sentinel: storage.ErrEntityTooSmall, status: http.StatusBadRequest, code: "EntityTooSmall", message: "Your proposed upload is smaller than the minimum allowed object size."},
	{sentinel: storage.ErrQuotaExceeded, status: http.StatusForbidden, code: "QuotaExceeded", message: "Storage quota exceeded."},
	{sentinel: storage.ErrInsufficientStorage, status: http.StatusInsufficientStorage, code: "InsufficientStorage", message: "Insufficient storage space available."},
	{sentinel: storage.ErrConflict, status: http.StatusConflict, code: "Conflict", message: "Operation conflicts with current resource state."},
	{sentinel: storage.ErrCorruptedObject, status: http.StatusInternalServerError, code: "InternalError", message: "We encountered an internal error. Please try again."},
	{sentinel: storage.ErrBadDigest, status: http.StatusBadRequest, code: "BadDigest", message: "The Content-MD5 or checksum you specified did not match what we received."},
	{sentinel: storage.ErrInvalidDigest, status: http.StatusBadRequest, code: "InvalidDigest", message: "The Content-MD5 or checksum you specified is not valid."},
	{sentinel: storage.ErrInvalidRetentionDate, status: http.StatusBadRequest, code: "InvalidArgument", message: "The retain until date must be in the future!"},
	{sentinel: storage.ErrInvalidArgument, status: http.StatusBadRequest, code: "InvalidArgument", message: "Invalid Argument"},
	{sentinel: storage.ErrInvalidRequest, status: http.StatusBadRequest, code: "InvalidRequest", message: "Invalid Request"},
	{sentinel: storage.ErrInvalidTag, status: http.StatusBadRequest, code: "InvalidTag", message: "The tag provided was not a valid tag."},
	{sentinel: storage.ErrNoSuchTagSet, status: http.StatusNotFound, code: "NoSuchTagSet", message: "The TagSet does not exist."},
	{sentinel: storage.ErrMethodNotAllowed, status: http.StatusMethodNotAllowed, code: "MethodNotAllowed", message: "The specified method is not allowed against this resource."},
	{sentinel: storage.ErrNoSuchVersion, status: http.StatusNotFound, code: "NoSuchVersion", message: "The specified version does not exist."},
	{sentinel: storage.ErrInvalidBucketState, status: http.StatusBadRequest, code: "InvalidBucketState", message: "The request is not valid with the current state of the bucket."},
	{sentinel: storage.ErrDeleteMarker, status: http.StatusMethodNotAllowed, code: "MethodNotAllowed", message: "The specified method is not allowed against this resource."},
	{sentinel: storage.ErrNoSuchLifecycleConfiguration, status: http.StatusNotFound, code: "NoSuchLifecycleConfiguration", message: "The lifecycle configuration does not exist."},
	{sentinel: storage.ErrObjectLockConfigurationNotFound, status: http.StatusNotFound, code: "ObjectLockConfigurationNotFoundError", message: "Object Lock configuration does not exist for this bucket"},
	{sentinel: storage.ErrNoSuchObjectLockConfiguration, status: http.StatusNotFound, code: "NoSuchObjectLockConfiguration", message: "The specified object does not have an Object Lock configuration."},
	{sentinel: storage.ErrObjectLocked, status: http.StatusForbidden, code: "AccessDenied", message: "Access Denied"},
	{sentinel: storage.ErrServerSideEncryptionConfigurationNotFound, status: http.StatusNotFound, code: "ServerSideEncryptionConfigurationNotFoundError", message: "The server side encryption configuration was not found"},
	{sentinel: storage.ErrSSECustomerKeyMissing, status: http.StatusBadRequest, code: "BadRequest", message: "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object."},
	{sentinel: storage.ErrSSECustomerKeyMismatch, status: http.StatusForbidden, code: "AccessDenied", message: "Access Denied"},
	{sentinel: storage.ErrSSENotConfigured, status: http.StatusBadRequest, code: "InvalidRequest", message: "Server-side encryption requires a configured --secret-key in production."},
	{sentinel: storage.ErrNoSuchPublicAccessBlockConfiguration, status: http.StatusNotFound, code: "NoSuchPublicAccessBlockConfiguration", message: "The public access block configuration was not found"},
	{sentinel: storage.ErrPublicPolicyBlocked, status: http.StatusForbidden, code: "AccessDenied", message: "Access Denied"},
	{sentinel: storage.ErrNoSuchWebsiteConfiguration, status: http.StatusNotFound, code: "NoSuchWebsiteConfiguration", message: "The specified bucket does not have a website configuration"},

	// s3 protocol sentinel mappings
	{sentinel: ErrMalformedXML, status: http.StatusBadRequest, code: "MalformedXML", message: "The XML you provided was not well-formed or did not validate against our published schema."},
	{sentinel: ErrMalformedPolicy, status: http.StatusBadRequest, code: "MalformedPolicy", message: "Policy has invalid syntax or unsupported statement."},
	{sentinel: ErrNoSuchBucketPolicy, status: http.StatusNotFound, code: "NoSuchBucketPolicy", message: "The bucket policy does not exist."},
	{sentinel: ErrNoSuchCORSConfiguration, status: http.StatusNotFound, code: "NoSuchCORSConfiguration", message: "The CORS configuration does not exist."},
	{sentinel: ErrNoSuchLifecycleConfiguration, status: http.StatusNotFound, code: "NoSuchLifecycleConfiguration", message: "The lifecycle configuration does not exist."},
	{sentinel: ErrServerSideEncryptionConfigurationNotFound, status: http.StatusNotFound, code: "ServerSideEncryptionConfigurationNotFoundError", message: "The server side encryption configuration was not found"},
	{sentinel: ErrAccessControlListNotSupported, status: http.StatusBadRequest, code: "AccessControlListNotSupported", message: "The bucket does not allow ACLs."},
	{sentinel: ErrInvalidTag, status: http.StatusBadRequest, code: "InvalidTag", message: "The tag provided was not a valid tag."},
	{sentinel: ErrNoSuchTagSet, status: http.StatusNotFound, code: "NoSuchTagSet", message: "The TagSet does not exist."},
	{sentinel: ErrIllegalVersioningConfiguration, status: http.StatusBadRequest, code: "IllegalVersioningConfigurationException", message: "The versioning configuration specified in the request is invalid."},
	{sentinel: ErrNotImplemented, status: http.StatusNotImplemented, code: "NotImplemented", message: "A header or query parameter you provided implies functionality that is not implemented."},
	{sentinel: ErrInvalidArgument, status: http.StatusBadRequest, code: "InvalidArgument", message: "Invalid Argument"},
	{sentinel: ErrInvalidRequest, status: http.StatusBadRequest, code: "InvalidRequest", message: "Invalid Request"},
	{sentinel: ErrInvalidRange, status: http.StatusRequestedRangeNotSatisfiable, code: "InvalidRange", message: "The requested range is not satisfiable."},
	{sentinel: ErrInvalidDigest, status: http.StatusBadRequest, code: "InvalidDigest", message: "The Content-MD5 or checksum you specified is not valid."},
	{sentinel: ErrBadDigest, status: http.StatusBadRequest, code: "BadDigest", message: "The Content-MD5 or checksum you specified did not match what we received."},
	{sentinel: ErrEntityTooLarge, status: http.StatusBadRequest, code: "EntityTooLarge", message: "Your proposed upload exceeds the maximum allowed object size."},
	{sentinel: ErrMetadataTooLarge, status: http.StatusBadRequest, code: "MetadataTooLarge", message: "Your metadata headers exceed the maximum allowed metadata size."},
	{sentinel: ErrKeyTooLong, status: http.StatusBadRequest, code: "KeyTooLongError", message: "Your key is too long."},
	{sentinel: ErrMethodNotAllowed, status: http.StatusMethodNotAllowed, code: "MethodNotAllowed", message: "The specified method is not allowed against this resource."},
	{sentinel: ErrCORSForbidden, status: http.StatusForbidden, code: "AccessForbidden", message: "CORSResponse: This CORS request is not allowed."},
}

// MapError maps sigv4.Err*, storage.Err*, s3auth.Err*, s3.Err*, *APIError,
// *storage.S3Error, and unknown errors into a canonical client-safe *APIError.
// Unknown or internal errors map to 500 InternalError without leaking raw internal details.
func MapError(err error) *APIError {
	if err == nil {
		return nil
	}

	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return normalizeAPIError(apiErr, err)
	}

	var s3Err *storage.S3Error
	if errors.As(err, &s3Err) {
		return mapStorageS3Error(s3Err, err)
	}

	for _, m := range errorMappings {
		if errors.Is(err, m.sentinel) {
			return &APIError{
				Status:  m.status,
				Code:    m.code,
				Message: m.message,
				Err:     err,
			}
		}
	}

	return &APIError{
		Status:  http.StatusInternalServerError,
		Code:    "InternalError",
		Message: "We encountered an internal error. Please try again.",
		Err:     err,
	}
}

func normalizeAPIError(apiErr *APIError, original error) *APIError {
	out := &APIError{
		Status:   apiErr.Status,
		Code:     apiErr.Code,
		Message:  apiErr.Message,
		Resource: apiErr.Resource,
		Err:      original,
	}
	if out.Status == 0 {
		out.Status = http.StatusInternalServerError
	}
	if out.Code == "" {
		out.Code = "InternalError"
	}
	if out.Status == http.StatusInternalServerError && out.Code == "InternalError" {
		out.Message = "We encountered an internal error. Please try again."
		return out
	}
	if out.Message == "" && out.Status != http.StatusNotModified && out.Status != http.StatusNoContent {
		out.Message = out.Code
	}
	return out
}

func mapStorageS3Error(s3Err *storage.S3Error, original error) *APIError {
	status := s3Err.HTTPStatus
	if status == 0 {
		status = http.StatusInternalServerError
	}
	code := s3Err.Code
	if code == "" {
		code = "InternalError"
	}
	msg := s3Err.Message
	if status == http.StatusInternalServerError || errors.Is(original, storage.ErrCorruptedObject) {
		status = http.StatusInternalServerError
		code = "InternalError"
		msg = "We encountered an internal error. Please try again."
	} else if msg == "" && status != http.StatusNotModified && status != http.StatusNoContent {
		msg = code
	}
	return &APIError{
		Status:  status,
		Code:    code,
		Message: msg,
		Err:     original,
	}
}

// NewRequestID generates a 32-character uppercase hex value for x-amz-request-id.
func NewRequestID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "00000000000000000000000000000000"
	}
	return strings.ToUpper(hex.EncodeToString(buf[:]))
}

// WriteError writes an S3 XML error response using encoding/xml.Marshal, emitting
// Content-Type: application/xml, x-amz-request-id, and an empty body on HEAD (as
// well as bodyless 304 Not Modified and 204 No Content responses).
func WriteError(w http.ResponseWriter, r *http.Request, apiErr *APIError, requestID string) {
	if apiErr == nil {
		apiErr = NewError(http.StatusInternalServerError, "InternalError", "We encountered an internal error. Please try again.")
	}
	normalized := normalizeAPIError(apiErr, apiErr.Err)

	reqID := strings.TrimSpace(requestID)
	if reqID == "" {
		reqID = strings.TrimSpace(w.Header().Get("x-amz-request-id"))
	}
	if reqID == "" {
		reqID = NewRequestID()
	}
	w.Header().Set("x-amz-request-id", reqID)

	if normalized.Status == http.StatusNotModified {
		var nmErr *storage.NotModifiedError
		if errors.As(normalized.Err, &nmErr) {
			if etag := QuoteETag(nmErr.ETag); etag != "" {
				w.Header().Set("ETag", etag)
			}
			if !nmErr.LastModified.IsZero() {
				w.Header().Set("Last-Modified", nmErr.LastModified.UTC().Format(http.TimeFormat))
			}
		}
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if normalized.Status == http.StatusNoContent {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var dmErr *storage.DeleteMarkerError
	if errors.As(normalized.Err, &dmErr) {
		w.Header().Set("x-amz-delete-marker", "true")
		if dmErr.VersionID != "" {
			w.Header().Set("x-amz-version-id", dmErr.VersionID)
		}
		if !dmErr.LastModified.IsZero() {
			w.Header().Set("Last-Modified", dmErr.LastModified.UTC().Format(http.TimeFormat))
		}
		if dmErr.MethodNotAllowed {
			w.Header().Set("Allow", "DELETE")
		}
	}

	w.Header().Set("Content-Type", "application/xml")
	if r != nil && r.Method == http.MethodHead {
		w.WriteHeader(normalized.Status)
		return
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	if err := xml.NewEncoder(&buf).Encode(ErrorResponse{
		Code:      normalized.Code,
		Message:   normalized.Message,
		Resource:  normalized.Resource,
		RequestID: reqID,
	}); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	body := buf.Bytes()
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(normalized.Status)
	_, _ = w.Write(body)
}

// WriteMappedError maps err with MapError, attaches optional resource, and writes
// the S3 XML error response via WriteError.
func WriteMappedError(w http.ResponseWriter, r *http.Request, err error, resource, requestID string) {
	apiErr := MapError(err)
	if apiErr == nil {
		return
	}
	if apiErr.Resource == "" && resource != "" {
		apiErr.Resource = resource
	}
	WriteError(w, r, apiErr, requestID)
}
