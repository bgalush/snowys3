package s3

import (
	"bytes"
	"net/http"
	"slices"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

const (
	errMsgMissingPutObjectLockChecksum = "Content-MD5 OR x-amz-checksum- HTTP header is required for Put Object requests with Object Lock parameters"
	errMsgMissingObjectLockXMLChecksum = "Content-MD5 OR x-amz-checksum- HTTP header is required for Object Lock requests."
)

func (rc *requestContext) handleGetObjectLockConfiguration() error {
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

	cfg, err := rc.svc.Store.GetObjectLockConfiguration(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}

	var mode string
	var days, years int
	if cfg.DefaultRetention != nil {
		mode = string(cfg.DefaultRetention.Mode)
		days = cfg.DefaultRetention.Days
		years = cfg.DefaultRetention.Years
	}
	body, err := MarshalObjectLockConfigurationXML(cfg.Enabled, mode, days, years)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutObjectLockConfiguration() error {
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

	data, err := rc.readAndVerifyBodyRequiredChecksum(MaxConfigXMLBytes, ErrMalformedXML, errMsgMissingObjectLockXMLChecksum)
	if err != nil {
		return err
	}
	xmlCfg, err := ParseObjectLockConfigurationXML(bytes.NewReader(data))
	if err != nil {
		return err
	}

	cfg := storage.ObjectLockConfig{
		Enabled: true,
	}
	if xmlCfg.Rule != nil {
		cfg.DefaultRetention = &storage.ObjectLockDefaultRetention{
			Mode:  storage.LockMode(xmlCfg.Rule.DefaultRetention.Mode),
			Days:  xmlCfg.Rule.DefaultRetention.Days,
			Years: xmlCfg.Rule.DefaultRetention.Years,
		}
	}
	if err := rc.svc.Store.PutObjectLockConfiguration(rc.ctx(), bkt.Name, cfg); err != nil {
		return err
	}

	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleGetObjectRetention() error {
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

	ret, err := rc.svc.Store.GetObjectRetention(rc.ctx(), storage.GetObjectRetentionInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
	})
	if err != nil {
		return err
	}

	body, err := MarshalObjectRetentionXML(string(ret.Mode), ret.RetainUntilDate)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutObjectRetention() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	bypass, err := rc.parseBypassGovernanceHeader()
	if err != nil {
		return err
	}
	rc.audit.bypassGovernance = bypass
	if bypass {
		if err := s3auth.CanManageBucketConfig(rc.ctx(), cred, &bkt); err != nil {
			return err
		}
	} else {
		if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
			Action: models.PermWrite,
			Key:    rc.target.Key,
		}); err != nil {
			return err
		}
	}

	data, err := rc.readAndVerifyBodyRequiredChecksum(MaxConfigXMLBytes, ErrMalformedXML, errMsgMissingObjectLockXMLChecksum)
	if err != nil {
		return err
	}
	mode, retainUntil, isEmpty, err := ParseObjectRetentionXML(bytes.NewReader(data))
	if err != nil {
		return err
	}

	var ret *storage.ObjectRetention
	if !isEmpty && retainUntil != nil {
		ret = &storage.ObjectRetention{
			Mode:            storage.LockMode(mode),
			RetainUntilDate: *retainUntil,
		}
	}
	if err := rc.svc.Store.PutObjectRetention(rc.ctx(), storage.PutObjectRetentionInput{
		Bucket:                    bkt.Name,
		Key:                       rc.target.Key,
		VersionID:                 rc.target.Query.Get("versionId"),
		Retention:                 ret,
		BypassGovernanceRetention: bypass,
	}); err != nil {
		return err
	}

	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleGetObjectLegalHold() error {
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

	lh, err := rc.svc.Store.GetObjectLegalHold(rc.ctx(), storage.GetObjectLegalHoldInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
	})
	if err != nil {
		return err
	}

	body, err := MarshalObjectLegalHoldXML(string(lh.Status))
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutObjectLegalHold() error {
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

	data, err := rc.readAndVerifyBodyRequiredChecksum(MaxConfigXMLBytes, ErrMalformedXML, errMsgMissingObjectLockXMLChecksum)
	if err != nil {
		return err
	}
	status, err := ParseObjectLegalHoldXML(bytes.NewReader(data))
	if err != nil {
		return err
	}

	if err := rc.svc.Store.PutObjectLegalHold(rc.ctx(), storage.PutObjectLegalHoldInput{
		Bucket:    bkt.Name,
		Key:       rc.target.Key,
		VersionID: rc.target.Query.Get("versionId"),
		Status:    storage.LegalHoldStatus(status),
	}); err != nil {
		return err
	}

	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func parseOptionalBucketObjectLockHeader(h http.Header) (bool, error) {
	raw, err := singleOptionalHeader(h, HeaderBucketObjectLockEnabled, ErrInvalidArgument)
	if err != nil {
		return false, err
	}
	return ParseBucketObjectLockHeader(raw)
}

func (rc *requestContext) parseBypassGovernanceHeader() (bool, error) {
	raw, err := singleOptionalHeader(rc.r.Header, HeaderBypassGovernanceRetention, ErrInvalidArgument)
	if err != nil {
		return false, err
	}
	bypass, err := ParseBypassGovernanceHeader(raw)
	if err != nil || !bypass {
		return bypass, err
	}
	// Require x-amz-bypass-governance-retention to be cryptographically signed in SigV4
	// SignedHeaders so an unsigned bypass header appended to a signed or presigned request
	// is never honored.
	if rc.verified == nil || !slices.Contains(rc.verified.SignedHeaders, HeaderBypassGovernanceRetention) {
		return false, s3auth.ErrAccessDenied
	}
	return true, nil
}

func parseObjectLockWriteInput(h http.Header) (*storage.ObjectRetention, storage.LegalHoldStatus, error) {
	mode, retainUntil, legalHold, err := ParseObjectLockWriteHeaders(h)
	if err != nil {
		return nil, "", err
	}
	var ret *storage.ObjectRetention
	if mode != "" && retainUntil != nil {
		ret = &storage.ObjectRetention{
			Mode:            storage.LockMode(mode),
			RetainUntilDate: *retainUntil,
		}
	}
	return ret, storage.LegalHoldStatus(legalHold), nil
}

func writeObjectLockHeaders(h http.Header, obj storage.Object) {
	if obj.Retention != nil {
		h.Set(HeaderObjectLockMode, string(obj.Retention.Mode))
		h.Set(HeaderObjectLockRetainUntilDate, FormatObjectLockTimestamp(obj.Retention.RetainUntilDate))
	}
	if obj.LegalHold != "" {
		h.Set(HeaderObjectLockLegalHold, string(obj.LegalHold))
	}
}
