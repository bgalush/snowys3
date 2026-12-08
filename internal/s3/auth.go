package s3

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"go.laravel.com/date"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

func (h *handler) currentTime(ctx context.Context) time.Time {
	if h.cfg.Now != nil {
		return h.cfg.Now(ctx).UTC()
	}
	return date.Now(ctx).UTC()
}

func (h *handler) credentialResolver(svc *services.Services) sigv4.CredentialResolver {
	if h.cfg.Resolver != nil {
		return h.cfg.Resolver
	}
	return sigv4.NewS3AuthResolver(svc.S3SecretCodec)
}

// authenticateRequest verifies SigV4 header or presigned URL authentication when present.
// Unsigned requests return (nil, nil). Malformed, invalid, or expired SigV4 requests ALWAYS
// return an error and MUST NEVER fall back to anonymous_access.
func (h *handler) authenticateRequest(ctx context.Context, r *http.Request, svc *services.Services) (*sigv4.VerifiedRequest, sigv4.AuthMode, error) {
	mode, err := sigv4.DetectAuthMode(r)
	if err != nil {
		recordAuthOutcome(svc, metrics.AuthMechanismSigV4Header, metrics.AuthOutcomeInvalid)
		return nil, sigv4.AuthHeader, err
	}

	switch mode {
	case sigv4.AuthNone:
		return nil, sigv4.AuthNone, nil
	case sigv4.AuthHeader, sigv4.AuthPresigned:
		mechanism := authMechanismForMode(mode)
		verified, verifyErr := sigv4.VerifyRequest(ctx, r, h.credentialResolver(svc), sigv4.VerifyOptions{
			Now: h.currentTime(ctx),
		})
		if verifyErr != nil {
			recordAuthOutcome(svc, mechanism, authOutcomeForError(verifyErr))
			return nil, mode, verifyErr
		}
		recordAuthOutcome(svc, mechanism, metrics.AuthOutcomeSuccess)
		return verified, mode, nil
	default:
		recordAuthOutcome(svc, metrics.AuthMechanismOther, metrics.AuthOutcomeInvalid)
		return nil, mode, ErrInvalidArgument
	}
}

func authMechanismForMode(mode sigv4.AuthMode) string {
	switch mode {
	case sigv4.AuthHeader:
		return metrics.AuthMechanismSigV4Header
	case sigv4.AuthPresigned:
		return metrics.AuthMechanismSigV4Presign
	case sigv4.AuthNone:
		return metrics.AuthMechanismAnonymous
	default:
		return metrics.AuthMechanismOther
	}
}

func authOutcomeForError(err error) string {
	switch {
	case err == nil:
		return metrics.AuthOutcomeSuccess
	case errors.Is(err, sigv4.ErrExpiredToken), errors.Is(err, s3auth.ErrExpiredToken):
		return metrics.AuthOutcomeExpired
	case errors.Is(err, sigv4.ErrAccessDenied) && strings.Contains(strings.ToLower(err.Error()), "expired"):
		return metrics.AuthOutcomeExpired
	case errors.Is(err, sigv4.ErrInvalidAccessKeyID),
		errors.Is(err, s3auth.ErrInvalidAccessKeyID),
		errors.Is(err, sigv4.ErrSignatureDoesNotMatch),
		errors.Is(err, sigv4.ErrInvalidToken),
		errors.Is(err, s3auth.ErrInvalidToken),
		errors.Is(err, sigv4.ErrAuthorizationHeaderMalformed),
		errors.Is(err, sigv4.ErrRequestTimeTooSkewed),
		errors.Is(err, sigv4.ErrInvalidPolicyDocument),
		errors.Is(err, sigv4.ErrInvalidArgument):
		return metrics.AuthOutcomeInvalid
	case errors.Is(err, sigv4.ErrAccessDenied), errors.Is(err, s3auth.ErrAccessDenied):
		return metrics.AuthOutcomeForbidden
	default:
		return metrics.AuthOutcomeError
	}
}

func recordAuthOutcome(svc *services.Services, mechanism, outcome string) {
	if svc != nil && svc.Metrics != nil {
		svc.Metrics.RecordAuthOutcome(mechanism, outcome)
	}
}

func requireAuthenticated(svc *services.Services, verified *sigv4.VerifiedRequest) (*s3auth.Credential, error) {
	if verified == nil || verified.Credential == nil {
		recordAuthOutcome(svc, metrics.AuthMechanismAnonymous, metrics.AuthOutcomeUnauthenticated)
		return nil, s3auth.ErrAccessDenied
	}
	return verified.Credential, nil
}

// authorizeWithAnonymous authorizes a read/list/head operation that permits anonymous access
// at anonLevel when verified is nil, or checks s3auth.Authorize when verified is non-nil.
func authorizeWithAnonymous(
	ctx context.Context,
	svc *services.Services,
	verified *sigv4.VerifiedRequest,
	bucket *storage.Bucket,
	anonLevel storage.AnonymousAccess,
	req s3auth.AuthzRequest,
) error {
	if verified == nil || verified.Credential == nil {
		if err := s3auth.AuthorizeAnonymous(bucket, anonLevel); err != nil {
			recordAuthOutcome(svc, metrics.AuthMechanismAnonymous, metrics.AuthOutcomeForbidden)
			return err
		}
		recordAuthOutcome(svc, metrics.AuthMechanismAnonymous, metrics.AuthOutcomeSuccess)
		return nil
	}
	return s3auth.Authorize(ctx, verified.Credential, bucket, req)
}

// authorizeBucketReachability checks anonymous public access when unsigned, or checks
// whether the authenticated credential has any effective S3 permission on bucket.
func authorizeBucketReachability(
	ctx context.Context,
	svc *services.Services,
	verified *sigv4.VerifiedRequest,
	bucket *storage.Bucket,
) error {
	if verified == nil || verified.Credential == nil {
		if err := s3auth.AuthorizeAnonymous(bucket, storage.AccessPublic); err != nil {
			recordAuthOutcome(svc, metrics.AuthMechanismAnonymous, metrics.AuthOutcomeForbidden)
			return err
		}
		recordAuthOutcome(svc, metrics.AuthMechanismAnonymous, metrics.AuthOutcomeSuccess)
		return nil
	}
	return authorizeAnyBucketAccess(ctx, verified.Credential, bucket)
}

func authorizeAnyBucketAccess(ctx context.Context, cred *s3auth.Credential, bucket *storage.Bucket) error {
	if cred == nil || bucket == nil {
		return s3auth.ErrAccessDenied
	}
	visible, err := s3auth.FilterListBuckets(ctx, cred, []storage.Bucket{*bucket})
	if err != nil {
		return err
	}
	if len(visible) == 0 {
		return s3auth.ErrAccessDenied
	}
	return nil
}

// authorizeAnyAction succeeds if cred holds at least one of the listed actions on (bucket, key).
func authorizeAnyAction(
	ctx context.Context,
	cred *s3auth.Credential,
	bucket *storage.Bucket,
	key string,
	isList bool,
	actions ...models.GrantPermission,
) error {
	for _, act := range actions {
		err := s3auth.Authorize(ctx, cred, bucket, s3auth.AuthzRequest{
			Action: act,
			Key:    key,
			IsList: isList && act == models.PermList,
		})
		if err == nil {
			return nil
		}
		if !errors.Is(err, s3auth.ErrAccessDenied) {
			return err
		}
	}
	return s3auth.ErrAccessDenied
}
