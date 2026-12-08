package s3

import (
	"bytes"
	"net/http"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
)

func (rc *requestContext) handleGetPublicAccessBlock() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
		return err
	}

	cfg, err := rc.svc.Store.GetPublicAccessBlock(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}
	body, err := MarshalPublicAccessBlockXML(cfg)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutPublicAccessBlock() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
		return err
	}

	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	cfg, err := ParsePublicAccessBlockXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := rc.svc.Store.PutPublicAccessBlock(rc.ctx(), bkt.Name, cfg); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeletePublicAccessBlock() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
		return err
	}

	if err := rc.svc.Store.DeletePublicAccessBlock(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleGetBucketPolicyStatus() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
		return err
	}

	if bkt.AnonymousAccess == storage.AccessPrivate {
		return WrapError(http.StatusNotFound, "NoSuchBucketPolicy", "The bucket policy does not exist.", ErrNoSuchBucketPolicy)
	}
	body, err := MarshalPolicyStatusXML(true)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}
