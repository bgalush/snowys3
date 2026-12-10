package s3

import (
	"bytes"
	"net/http"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

func (rc *requestContext) handleGetObjectTagging() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermRead,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}

	out, err := rc.svc.Store.GetObjectTagging(rc.ctx(), storage.GetObjectTaggingInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
	})
	if err != nil {
		return err
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
	}
	setReadVersionHeader(rc.w, bkt, out.VersionID)
	return rc.writeXML(http.StatusOK, BuildTaggingXML(out.Tags))
}

func (rc *requestContext) handlePutObjectTagging() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}

	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	tags, err := ParseTaggingXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := ValidateTagSet(tags, MaxObjectTags); err != nil {
		return err
	}

	out, err := rc.svc.Store.PutObjectTagging(rc.ctx(), storage.PutObjectTaggingInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
		Tags:      tags,
	})
	if err != nil {
		return err
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
	}
	rc.emitObjectTaggingNotification(bkt, storage.EmittedObjectTaggingPut, rc.target.Key, out.VersionID)
	setReadVersionHeader(rc.w, bkt, out.VersionID)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteObjectTagging() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermWrite,
		Key:    rc.target.Key,
	}); err != nil {
		return err
	}

	out, err := rc.svc.Store.DeleteObjectTagging(rc.ctx(), storage.DeleteObjectTaggingInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
	})
	if err != nil {
		return err
	}
	if out.VersionID != "" {
		rc.audit.versionID = out.VersionID
	}
	rc.emitObjectTaggingNotification(bkt, storage.EmittedObjectTaggingDelete, rc.target.Key, out.VersionID)
	setReadVersionHeader(rc.w, bkt, out.VersionID)
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleGetObjectACL() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, rc.target.Key, false, models.PermRead, models.PermManage); err != nil {
		return err
	}
	obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
		Bucket:            bkt.Name,
		Key:               rc.target.Key,
		VersionID:         rc.target.Query.Get("versionId"),
		SkipSSEValidation: true,
	})
	if err != nil {
		return err
	}
	setReadVersionHeader(rc.w, bkt, obj.VersionID)
	return rc.writeXML(http.StatusOK, buildOwnerOnlyACL(rc.resolveBucketOwnerXML(&bkt)))
}

func (rc *requestContext) handlePutObjectACL() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, rc.target.Key, false, models.PermManage, models.PermWrite); err != nil {
		return err
	}
	if err := validatePutACLRequest(rc); err != nil {
		return err
	}
	obj, err := rc.svc.Store.HeadObject(rc.ctx(), storage.HeadObjectInput{
		Bucket:            bkt.Name,
		Key:               rc.target.Key,
		VersionID:         rc.target.Query.Get("versionId"),
		SkipSSEValidation: true,
	})
	if err != nil {
		return err
	}
	setReadVersionHeader(rc.w, bkt, obj.VersionID)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}
