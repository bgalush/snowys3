package sigv4

import (
	"errors"
	"fmt"

	"github.com/bgalush/snowys3/internal/s3auth"
)

var (
	// ErrAccessDenied maps to S3 403 AccessDenied.
	ErrAccessDenied = errors.New("access denied")
	// ErrInvalidAccessKeyID maps to S3 403 InvalidAccessKeyId.
	ErrInvalidAccessKeyID = errors.New("the AWS access key id you provided does not exist in our records")
	// ErrSignatureDoesNotMatch maps to S3 403 SignatureDoesNotMatch.
	ErrSignatureDoesNotMatch = errors.New("the request signature we calculated does not match the signature you provided")
	// ErrRequestTimeTooSkewed maps to S3 403 RequestTimeTooSkewed.
	ErrRequestTimeTooSkewed = errors.New("the difference between the request time and the current time is too large")
	// ErrExpiredToken maps to S3 403 ExpiredToken.
	ErrExpiredToken = errors.New("the provided token has expired")
	// ErrInvalidToken maps to S3 403 InvalidToken.
	ErrInvalidToken = errors.New("the provided token is malformed or otherwise invalid")
	// ErrAuthorizationHeaderMalformed maps to S3 400 AuthorizationHeaderMalformed.
	ErrAuthorizationHeaderMalformed = errors.New("the authorization header is malformed")
	// ErrInvalidPolicyDocument maps to S3 400 InvalidPolicyDocument.
	ErrInvalidPolicyDocument = errors.New("invalid according to policy")
	// ErrEntityTooLarge maps to S3 400 EntityTooLarge.
	ErrEntityTooLarge = errors.New("your proposed upload exceeds the maximum allowed size")
	// ErrEntityTooSmall maps to S3 400 EntityTooSmall.
	ErrEntityTooSmall = errors.New("your proposed upload is smaller than the minimum allowed object size")
	// ErrBadDigest maps to S3 400 BadDigest.
	ErrBadDigest = errors.New("the Content-MD5 or checksum you specified did not match what we received")
	// ErrInvalidDigest maps to S3 400 InvalidDigest.
	ErrInvalidDigest = errors.New("the Content-MD5 or checksum you specified is not valid")
	// ErrIncompleteBody maps to S3 400 IncompleteBody.
	ErrIncompleteBody = errors.New("you did not provide the number of bytes specified by the Content-Length HTTP header")
	// ErrMissingContentLength maps to S3 411 MissingContentLength.
	ErrMissingContentLength = errors.New("you must provide the Content-Length HTTP header")
	// ErrInvalidArgument maps to S3 400 InvalidArgument.
	ErrInvalidArgument = errors.New("invalid argument")
)

func mapCredentialError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrInvalidAccessKeyID),
		errors.Is(err, ErrExpiredToken),
		errors.Is(err, ErrInvalidToken),
		errors.Is(err, ErrAccessDenied):
		return err
	case errors.Is(err, s3auth.ErrInvalidAccessKeyID):
		return fmt.Errorf("%w: %w", ErrInvalidAccessKeyID, err)
	case errors.Is(err, s3auth.ErrExpiredToken):
		return fmt.Errorf("%w: %w", ErrExpiredToken, err)
	case errors.Is(err, s3auth.ErrInvalidToken):
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	case errors.Is(err, s3auth.ErrAccessDenied),
		errors.Is(err, s3auth.ErrMissingSecretKey),
		errors.Is(err, s3auth.ErrSecretDecrypt),
		errors.Is(err, s3auth.ErrInvalidSecretFormat):
		return fmt.Errorf("%w: %w", ErrAccessDenied, err)
	default:
		return err
	}
}
