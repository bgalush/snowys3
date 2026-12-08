package s3

import (
	"bytes"
	"net/http"

	"github.com/bgalush/snowys3/internal/s3auth"
)

func (rc *requestContext) handleGetBucketWebsite() error {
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

	cfg, err := rc.svc.Store.GetBucketWebsite(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}
	body, err := MarshalWebsiteConfigurationXML(cfg)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutBucketWebsite() error {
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
	cfg, err := ParseWebsiteConfigurationXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := rc.svc.Store.PutBucketWebsite(rc.ctx(), bkt.Name, cfg); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteBucketWebsite() error {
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

	if err := rc.svc.Store.DeleteBucketWebsite(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}
