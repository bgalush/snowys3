package s3

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/models"
)

type postResponseXML struct {
	XMLName  xml.Name `xml:"PostResponse"`
	XMLNS    string   `xml:"xmlns,attr"`
	Location string   `xml:"Location"`
	Bucket   string   `xml:"Bucket"`
	Key      string   `xml:"Key"`
	ETag     string   `xml:"ETag"`
}

func (rc *requestContext) handlePostObject() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	idleR := newIdleTimeoutReader(rc.w, rc.r.Body, rc.h.cfg.IdleTimeout)
	defer func() { _ = idleR.Close() }()

	postReq := rc.r.Clone(rc.ctx())
	postReq.Body = idleR

	remainingQuota := remainingPostBucketQuota(bkt, rc.svc.Quota)

	upload, err := sigv4.ParseAndVerifyPostStream(
		rc.ctx(),
		postReq,
		bkt.Name,
		rc.h.credentialResolver(rc.svc),
		sigv4.PostPolicyOptions{
			Now:            rc.h.currentTime(rc.ctx()),
			RemainingQuota: remainingQuota,
		},
	)
	if err != nil {
		recordAuthOutcome(rc.svc, metrics.AuthMechanismSigV4Post, authOutcomeForError(err))
		return err
	}
	defer func() { _ = upload.File.Close() }()

	if err := s3auth.Authorize(rc.ctx(), upload.Credential, &bkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    upload.Key,
	}); err != nil {
		recordAuthOutcome(rc.svc, metrics.AuthMechanismSigV4Post, metrics.AuthOutcomeForbidden)
		return err
	}
	recordAuthOutcome(rc.svc, metrics.AuthMechanismSigV4Post, metrics.AuthOutcomeSuccess)

	if err := validatePostUploadFields(upload); err != nil {
		return err
	}

	obj, err := rc.svc.Store.PutObject(rc.ctx(), storage.PutObjectInput{
		Bucket:        bkt.Name,
		Key:           upload.Key,
		ContentLength: -1,
		Body:          upload.File,
		ContentType:   upload.ContentType,
		UserMetadata:  upload.UserMetadata,
	})
	if err != nil {
		return err
	}

	return rc.writePostUploadResponse(bkt.Name, upload, obj)
}

func remainingPostBucketQuota(bkt storage.Bucket, qm *quota.Manager) int64 {
	if bkt.MaxBytes <= 0 {
		return -1
	}
	var inFlight int64
	if qm != nil {
		inFlight = qm.InFlightBucketBytes(bkt.ID)
	}
	return max(int64(0), bkt.MaxBytes-bkt.LogicalBytes-inFlight)
}

func validatePostUploadFields(upload *sigv4.PostUpload) error {
	if acl := strings.TrimSpace(upload.ACL); acl != "" && acl != "private" {
		return ErrAccessControlListNotSupported
	}
	if upload.Key == "" || !utf8.ValidString(upload.Key) || strings.ContainsRune(upload.Key, 0) {
		return WrapError(http.StatusBadRequest, "InvalidKey", "The specified key is not valid.", ErrInvalidArgument)
	}
	if len(upload.Key) > MaxObjectKeyBytes {
		return WrapError(http.StatusBadRequest, "KeyTooLongError", "Your key is too long.", ErrKeyTooLong)
	}
	return nil
}

func (rc *requestContext) writePostUploadResponse(bucketName string, upload *sigv4.PostUpload, obj storage.Object) error {
	quotedETag := QuoteETag(obj.ETag)
	location := rc.objectLocationForKey(upload.Key)
	rc.w.Header().Set("ETag", quotedETag)

	if upload.SuccessActionRedirect != "" {
		redirectTarget, err := buildPostRedirectLocation(upload.SuccessActionRedirect, bucketName, upload.Key, quotedETag)
		if err != nil {
			return err
		}
		rc.w.Header().Set("Location", redirectTarget)
		rc.w.WriteHeader(http.StatusSeeOther)
		return nil
	}

	rc.w.Header().Set("Location", location)
	switch upload.SuccessActionStatus {
	case http.StatusOK:
		rc.w.WriteHeader(http.StatusOK)
		return nil
	case http.StatusCreated:
		return rc.writeXML(http.StatusCreated, postResponseXML{
			XMLNS:    S3XMLNamespace,
			Location: location,
			Bucket:   bucketName,
			Key:      upload.Key,
			ETag:     quotedETag,
		})
	default:
		rc.w.WriteHeader(http.StatusNoContent)
		return nil
	}
}

func buildPostRedirectLocation(rawBase, bucket, key, quotedETag string) (string, error) {
	u, err := url.Parse(rawBase)
	if err != nil {
		return "", invalidArgError("Invalid success_action_redirect URL.")
	}
	q := u.Query()
	q.Set("bucket", bucket)
	q.Set("key", key)
	q.Set("etag", quotedETag)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
