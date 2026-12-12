package storage

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

var (
	ErrNoSuchBucket                              = errors.New("the specified bucket does not exist")
	ErrBucketAlreadyExists                       = errors.New("the requested bucket name is not available")
	ErrBucketNotEmpty                            = errors.New("the bucket you tried to delete is not empty")
	ErrInvalidBucketName                         = errors.New("the specified bucket is not valid")
	ErrInvalidStorageType                        = errors.New("the specified storage type is not valid")
	ErrNoSuchKey                                 = errors.New("the specified key does not exist")
	ErrInvalidKey                                = errors.New("the specified key is not valid")
	ErrMetadataTooLarge                          = errors.New("user-defined metadata exceeds maximum allowed size")
	ErrInvalidRange                              = errors.New("the requested range is not satisfiable")
	ErrPreconditionFailed                        = errors.New("at least one pre-condition you specified did not hold")
	ErrNotModified                               = errors.New("not modified")
	ErrNoSuchUpload                              = errors.New("the specified upload does not exist")
	ErrInvalidPart                               = errors.New("one or more of the specified parts could not be found or did not match")
	ErrInvalidPartOrder                          = errors.New("the list of parts was not in ascending order")
	ErrEntityTooSmall                            = errors.New("your proposed upload is smaller than the minimum allowed object size")
	ErrQuotaExceeded                             = errors.New("storage quota exceeded")
	ErrInsufficientStorage                       = errors.New("insufficient storage space available")
	ErrConflict                                  = errors.New("operation conflicts with current resource state")
	ErrCorruptedObject                           = errors.New("stored object integrity check failed or payload missing")
	ErrBadDigest                                 = errors.New("the Content-MD5 or checksum you specified did not match what we received")
	ErrInvalidDigest                             = errors.New("the Content-MD5 or checksum you specified is not valid")
	ErrInvalidArgument                           = errors.New("invalid argument")
	ErrInvalidRequest                            = errors.New("invalid request")
	ErrInvalidTag                                = errors.New("the tag provided was not a valid tag")
	ErrNoSuchTagSet                              = errors.New("the TagSet does not exist")
	ErrMethodNotAllowed                          = errors.New("the specified method is not allowed against this resource")
	ErrNoSuchVersion                             = errors.New("the specified version does not exist")
	ErrInvalidBucketState                        = errors.New("the request is not valid with the current state of the bucket")
	ErrDeleteMarker                              = errors.New("the specified version is a delete marker")
	ErrNoSuchLifecycleConfiguration              = errors.New("the lifecycle configuration does not exist")
	ErrObjectLockConfigurationNotFound           = errors.New("object lock configuration does not exist for this bucket")
	ErrNoSuchObjectLockConfiguration             = errors.New("the specified object does not have an object lock configuration")
	ErrObjectLocked                              = errors.New("access denied: object is locked by retention or legal hold")
	ErrInvalidRetentionDate                      = fmt.Errorf("%w: the retain until date must be in the future", ErrInvalidArgument)
	ErrServerSideEncryptionConfigurationNotFound = errors.New("the server side encryption configuration was not found")
	ErrSSECustomerKeyMissing                     = errors.New("the object was stored using a form of Server Side Encryption: the correct parameters must be provided to retrieve the object")
	ErrSSECustomerKeyMismatch                    = errors.New("access denied: invalid SSE-C customer encryption key")
	ErrSSENotConfigured                          = errors.New("server-side encryption requires a configured --master-key in production")
	ErrNoSuchPublicAccessBlockConfiguration      = errors.New("the public access block configuration was not found")
	ErrPublicPolicyBlocked                       = errors.New("access denied: public bucket policy is blocked by bucket public access block configuration")
	ErrNoSuchWebsiteConfiguration                = errors.New("the specified bucket does not have a website configuration")
	ErrOwnershipControlsNotFound                 = errors.New("the bucket ownership controls were not found")
)

// ErrorDescriptor is the single-source-of-truth HTTP status, S3 XML code, and
// client-safe default message for a storage sentinel or structured storage error.
type ErrorDescriptor struct {
	HTTPStatus int
	Code       string
	Message    string
}

type errorMapping struct {
	sentinel error
	desc     ErrorDescriptor
}

// errorMappings is the canonical mapping table shared by storage and internal/s3.
// Specific sentinels wrapping another sentinel (e.g. ErrInvalidRetentionDate wrapping
// ErrInvalidArgument) are ordered before their parent sentinel.
var errorMappings = []errorMapping{
	{sentinel: ErrNoSuchBucket, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchBucket", Message: "The specified bucket does not exist."}},
	{sentinel: ErrBucketAlreadyExists, desc: ErrorDescriptor{HTTPStatus: http.StatusConflict, Code: "BucketAlreadyExists", Message: "The requested bucket name is not available."}},
	{sentinel: ErrBucketNotEmpty, desc: ErrorDescriptor{HTTPStatus: http.StatusConflict, Code: "BucketNotEmpty", Message: "The bucket you tried to delete is not empty."}},
	{sentinel: ErrInvalidBucketName, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidBucketName", Message: "The specified bucket is not valid."}},
	{sentinel: ErrInvalidStorageType, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidArgument", Message: "The specified storage type is not valid."}},
	{sentinel: ErrNoSuchKey, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchKey", Message: "The specified key does not exist."}},
	{sentinel: ErrInvalidKey, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidKey", Message: "The specified key is not valid."}},
	{sentinel: ErrMetadataTooLarge, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "MetadataTooLarge", Message: "Your metadata headers exceed the maximum allowed metadata size."}},
	{sentinel: ErrInvalidRange, desc: ErrorDescriptor{HTTPStatus: http.StatusRequestedRangeNotSatisfiable, Code: "InvalidRange", Message: "The requested range is not satisfiable."}},
	{sentinel: ErrPreconditionFailed, desc: ErrorDescriptor{HTTPStatus: http.StatusPreconditionFailed, Code: "PreconditionFailed", Message: "At least one of the pre-conditions you specified did not hold."}},
	{sentinel: ErrNotModified, desc: ErrorDescriptor{HTTPStatus: http.StatusNotModified, Code: "NotModified", Message: ""}},
	{sentinel: ErrNoSuchUpload, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchUpload", Message: "The specified upload does not exist."}},
	{sentinel: ErrInvalidPart, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidPart", Message: "One or more of the specified parts could not be found or did not match."}},
	{sentinel: ErrInvalidPartOrder, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidPartOrder", Message: "The list of parts was not in ascending order."}},
	{sentinel: ErrEntityTooSmall, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "EntityTooSmall", Message: "Your proposed upload is smaller than the minimum allowed object size."}},
	{sentinel: ErrQuotaExceeded, desc: ErrorDescriptor{HTTPStatus: http.StatusForbidden, Code: "QuotaExceeded", Message: "Storage quota exceeded."}},
	{sentinel: ErrInsufficientStorage, desc: ErrorDescriptor{HTTPStatus: http.StatusInsufficientStorage, Code: "InsufficientStorage", Message: "Insufficient storage space available."}},
	{sentinel: ErrConflict, desc: ErrorDescriptor{HTTPStatus: http.StatusConflict, Code: "Conflict", Message: "Operation conflicts with current resource state."}},
	{sentinel: ErrCorruptedObject, desc: ErrorDescriptor{HTTPStatus: http.StatusInternalServerError, Code: "InternalError", Message: "We encountered an internal error. Please try again."}},
	{sentinel: ErrBadDigest, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "BadDigest", Message: "The Content-MD5 or checksum you specified did not match what we received."}},
	{sentinel: ErrInvalidDigest, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidDigest", Message: "The Content-MD5 or checksum you specified is not valid."}},
	{sentinel: ErrInvalidRetentionDate, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidArgument", Message: "The retain until date must be in the future!"}},
	{sentinel: ErrInvalidArgument, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidArgument", Message: "Invalid Argument"}},
	{sentinel: ErrInvalidRequest, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidRequest", Message: "Invalid Request"}},
	{sentinel: ErrInvalidTag, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidTag", Message: "The tag provided was not a valid tag."}},
	{sentinel: ErrNoSuchTagSet, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchTagSet", Message: "The TagSet does not exist."}},
	{sentinel: ErrMethodNotAllowed, desc: ErrorDescriptor{HTTPStatus: http.StatusMethodNotAllowed, Code: "MethodNotAllowed", Message: "The specified method is not allowed against this resource."}},
	{sentinel: ErrNoSuchVersion, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchVersion", Message: "The specified version does not exist."}},
	{sentinel: ErrInvalidBucketState, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidBucketState", Message: "The request is not valid with the current state of the bucket."}},
	{sentinel: ErrDeleteMarker, desc: ErrorDescriptor{HTTPStatus: http.StatusMethodNotAllowed, Code: "MethodNotAllowed", Message: "The specified method is not allowed against this resource."}},
	{sentinel: ErrNoSuchLifecycleConfiguration, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchLifecycleConfiguration", Message: "The lifecycle configuration does not exist."}},
	{sentinel: ErrObjectLockConfigurationNotFound, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "ObjectLockConfigurationNotFoundError", Message: "Object Lock configuration does not exist for this bucket"}},
	{sentinel: ErrNoSuchObjectLockConfiguration, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchObjectLockConfiguration", Message: "The specified object does not have an Object Lock configuration."}},
	{sentinel: ErrObjectLocked, desc: ErrorDescriptor{HTTPStatus: http.StatusForbidden, Code: "AccessDenied", Message: "Access Denied"}},
	{sentinel: ErrServerSideEncryptionConfigurationNotFound, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "ServerSideEncryptionConfigurationNotFoundError", Message: "The server side encryption configuration was not found"}},
	{sentinel: ErrSSECustomerKeyMissing, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "BadRequest", Message: "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object."}},
	{sentinel: ErrSSECustomerKeyMismatch, desc: ErrorDescriptor{HTTPStatus: http.StatusForbidden, Code: "AccessDenied", Message: "Access Denied"}},
	{sentinel: ErrSSENotConfigured, desc: ErrorDescriptor{HTTPStatus: http.StatusBadRequest, Code: "InvalidRequest", Message: "Server-side encryption requires a configured --master-key in production."}},
	{sentinel: ErrNoSuchPublicAccessBlockConfiguration, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchPublicAccessBlockConfiguration", Message: "The public access block configuration was not found"}},
	{sentinel: ErrPublicPolicyBlocked, desc: ErrorDescriptor{HTTPStatus: http.StatusForbidden, Code: "AccessDenied", Message: "Access Denied"}},
	{sentinel: ErrNoSuchWebsiteConfiguration, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "NoSuchWebsiteConfiguration", Message: "The specified bucket does not have a website configuration"}},
	{sentinel: ErrOwnershipControlsNotFound, desc: ErrorDescriptor{HTTPStatus: http.StatusNotFound, Code: "OwnershipControlsNotFoundError", Message: "The bucket ownership controls were not found."}},
}

// S3Error carries an S3 protocol HTTP status, error code, message, and optional underlying sentinel.
type S3Error struct {
	HTTPStatus int
	Code       string
	Message    string
	Err        error
}

// NewConflictBucketStateError builds a 409 Conflict InvalidBucketState *S3Error
// wrapping ErrInvalidBucketState (used by Object Lock bucket-state conflicts per AWS S3).
func NewConflictBucketStateError(message string) *S3Error {
	if message == "" {
		message = ErrInvalidBucketState.Error()
	}
	return &S3Error{
		HTTPStatus: http.StatusConflict,
		Code:       "InvalidBucketState",
		Message:    message,
		Err:        ErrInvalidBucketState,
	}
}

// NewS3Error wraps a storage sentinel error with an explicit message and canonical S3 metadata.
func NewS3Error(sentinel error, message string) *S3Error {
	desc, ok := LookupError(sentinel)
	if !ok {
		desc = ErrorDescriptor{
			HTTPStatus: http.StatusInternalServerError,
			Code:       "InternalError",
		}
	}
	if message == "" {
		if desc.Message != "" {
			message = desc.Message
		} else if sentinel != nil {
			message = sentinel.Error()
		}
	}
	return &S3Error{
		HTTPStatus: desc.HTTPStatus,
		Code:       desc.Code,
		Message:    message,
		Err:        sentinel,
	}
}

func (e *S3Error) Error() string {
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

func (e *S3Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// LookupError resolves a storage error (*S3Error, *DeleteMarkerError, or storage sentinel)
// to its canonical ErrorDescriptor without relying on slice order for multi-error unwraps.
func LookupError(err error) (ErrorDescriptor, bool) {
	if err == nil {
		return ErrorDescriptor{}, false
	}

	var s3Err *S3Error
	if errors.As(err, &s3Err) {
		status := s3Err.HTTPStatus
		if status == 0 {
			status = http.StatusInternalServerError
		}
		code := s3Err.Code
		if code == "" {
			code = "InternalError"
		}
		return ErrorDescriptor{
			HTTPStatus: status,
			Code:       code,
			Message:    s3Err.Message,
		}, true
	}

	// Handle *DeleteMarkerError explicitly so HTTP status/code never depend on
	// slice ordering between ErrNoSuchKey, ErrMethodNotAllowed, and ErrDeleteMarker.
	var dmErr *DeleteMarkerError
	if errors.As(err, &dmErr) {
		if dmErr.MethodNotAllowed {
			return ErrorDescriptor{
				HTTPStatus: http.StatusMethodNotAllowed,
				Code:       "MethodNotAllowed",
				Message:    "The specified method is not allowed against this resource.",
			}, true
		}
		return ErrorDescriptor{
			HTTPStatus: http.StatusNotFound,
			Code:       "NoSuchKey",
			Message:    "The specified key does not exist.",
		}, true
	}

	for _, m := range errorMappings {
		if errors.Is(err, m.sentinel) {
			return m.desc, true
		}
	}
	return ErrorDescriptor{}, false
}

// StatusCode returns the HTTP status code associated with err.
func StatusCode(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if desc, ok := LookupError(err); ok && desc.HTTPStatus != 0 {
		return desc.HTTPStatus
	}
	return http.StatusInternalServerError
}

// ErrorCode returns the S3 XML error code associated with err.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if desc, ok := LookupError(err); ok && desc.Code != "" {
		return desc.Code
	}
	return "InternalError"
}

// NotModifiedError wraps ErrNotModified with the matched object's validator and
// representation metadata so HTTP handlers can emit RFC 9110 / S3 headers on
// 304 Not Modified responses without additional metadata queries.
type NotModifiedError struct {
	ETag            string
	LastModified    time.Time
	Size            int64
	ContentType     string
	ContentEncoding string
	CacheControl    string
	Expires         string
}

func (e *NotModifiedError) Error() string {
	return ErrNotModified.Error()
}

func (e *NotModifiedError) Unwrap() error {
	return ErrNotModified
}

// DeleteMarkerError wraps ErrDeleteMarker with the delete marker's VersionID,
// LastModified timestamp, and latest flag.
//
// When MethodNotAllowed is false (unversioned GetObject/HeadObject hitting a current
// delete marker), LookupError returns 404 NoSuchKey and errors.Is matches both
// ErrDeleteMarker and ErrNoSuchKey.
// When MethodNotAllowed is true (explicit ?versionId= GetObject/HeadObject or any
// Get/Put/DeleteObjectTagging targeting a delete marker), LookupError returns
// 405 MethodNotAllowed and errors.Is matches both ErrDeleteMarker and ErrMethodNotAllowed.
type DeleteMarkerError struct {
	VersionID        string
	LastModified     time.Time
	IsLatest         bool
	MethodNotAllowed bool
}

func (e *DeleteMarkerError) Error() string {
	return ErrDeleteMarker.Error()
}

func (e *DeleteMarkerError) Unwrap() []error {
	if e != nil && e.MethodNotAllowed {
		return []error{ErrDeleteMarker, ErrMethodNotAllowed}
	}
	return []error{ErrDeleteMarker, ErrNoSuchKey}
}
