package s3

import (
	"bytes"
	"net/http"
	"strconv"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

func (rc *requestContext) handleGetBucketVersioning() error {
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
	xmlStatus, err := normalizeVersioningStatusForXML(string(bkt.VersioningStatus))
	if err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildVersioningConfiguration(xmlStatus))
}

func (rc *requestContext) handlePutBucketVersioning() error {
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
	status, err := ParseVersioningConfigurationXML(bytes.NewReader(data))
	if err != nil {
		return err
	}

	storageStatus := storage.VersioningEnabled
	if status == VersioningStatusSuspended {
		storageStatus = storage.VersioningSuspended
	}
	if err := rc.svc.Store.SetBucketVersioning(rc.ctx(), bkt.Name, storageStatus); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleGetBucketTagging() error {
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

	tags, err := rc.svc.Store.GetBucketTagging(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildTaggingXML(tags))
}

func (rc *requestContext) handlePutBucketTagging() error {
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
	tags, err := ParseTaggingXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := ValidateTagSet(tags, MaxBucketTags); err != nil {
		return err
	}

	if err := rc.svc.Store.PutBucketTagging(rc.ctx(), bkt.Name, tags); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleDeleteBucketTagging() error {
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

	if err := rc.svc.Store.DeleteBucketTagging(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleGetBucketLifecycle() error {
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

	rawJSON, err := rc.svc.Store.GetBucketLifecycle(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}
	cfg, err := lifecycle.DecodeConfigurationJSON(rawJSON)
	if err != nil {
		return err
	}
	doc, err := BuildLifecycleConfigurationXML(cfg)
	if err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, doc)
}

func (rc *requestContext) handlePutBucketLifecycle() error {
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

	data, err := rc.readAndVerifyBody(MaxLifecycleXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	cfg, err := ParseLifecycleConfigurationXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	encoded, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		return err
	}
	if err := rc.svc.Store.PutBucketLifecycle(rc.ctx(), bkt.Name, encoded); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteBucketLifecycle() error {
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

	if err := rc.svc.Store.DeleteBucketLifecycle(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleGetBucketPolicy() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{Action: models.PermManage}); err != nil {
		return err
	}

	doc, err := RenderBucketPolicy(bkt.Name, bkt.AnonymousAccess)
	if err != nil {
		return err
	}

	rc.w.Header().Set("Content-Type", "application/json")
	rc.w.Header().Set("Content-Length", strconv.Itoa(len(doc)))
	rc.w.WriteHeader(http.StatusOK)
	_, _ = rc.w.Write(doc)
	return nil
}

func (rc *requestContext) handlePutBucketPolicy() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{Action: models.PermManage}); err != nil {
		return err
	}

	data, err := rc.readAndVerifyBody(MaxPolicyJSONBytes, ErrMalformedPolicy, true)
	if err != nil {
		return err
	}
	access, err := ParseBucketPolicy(bkt.Name, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if access != storage.AccessPrivate && bkt.PublicAccessBlock.BlocksPublicPolicy() {
		return storage.ErrPublicPolicyBlocked
	}

	if _, err := rc.svc.Store.UpdateBucket(rc.ctx(), storage.UpdateBucketInput{
		Name:            bkt.Name,
		AnonymousAccess: &access,
	}); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleDeleteBucketPolicy() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{Action: models.PermManage}); err != nil {
		return err
	}

	priv := storage.AccessPrivate
	if _, err := rc.svc.Store.UpdateBucket(rc.ctx(), storage.UpdateBucketInput{
		Name:            bkt.Name,
		AnonymousAccess: &priv,
	}); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleGetBucketCORS() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{Action: models.PermManage}); err != nil {
		return err
	}

	rules, err := ParseCORSRulesJSON(bkt.CORSRules)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return ErrNoSuchCORSConfiguration
	}
	return rc.writeXML(http.StatusOK, BuildCORSConfiguration(rules))
}

func (rc *requestContext) handlePutBucketCORS() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{Action: models.PermManage}); err != nil {
		return err
	}

	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	rules, err := DecodeCORSConfiguration(bytes.NewReader(data))
	if err != nil {
		return err
	}
	encoded, err := MarshalCORSRulesJSON(rules)
	if err != nil {
		return err
	}

	if _, err := rc.svc.Store.UpdateBucket(rc.ctx(), storage.UpdateBucketInput{
		Name:      bkt.Name,
		CORSRules: &encoded,
	}); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteBucketCORS() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{Action: models.PermManage}); err != nil {
		return err
	}

	empty := ""
	if _, err := rc.svc.Store.UpdateBucket(rc.ctx(), storage.UpdateBucketInput{
		Name:      bkt.Name,
		CORSRules: &empty,
	}); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}
