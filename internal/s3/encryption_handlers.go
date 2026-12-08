package s3

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
)

const errMsgSSECRequiresHTTPS = "Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection."

func (rc *requestContext) enforceSSECTransport() error {
	if rc.h.cfg.DevMode || (rc.svc != nil && rc.svc.Dev) {
		return nil
	}
	if rc.r.TLS != nil {
		return nil
	}
	if rc.h.cfg.BaseURL != nil {
		if base := strings.ToLower(strings.TrimSpace(rc.h.cfg.BaseURL(rc.r))); strings.HasPrefix(base, "https://") {
			return nil
		}
	}
	return WrapError(http.StatusBadRequest, "InvalidRequest", errMsgSSECRequiresHTTPS, ErrInvalidRequest)
}

func hasAnyHeaderCI(h http.Header, names ...string) bool {
	for _, name := range names {
		for _, v := range headerValuesCI(h, name) {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return false
}

func (rc *requestContext) parseWriteSSEHeaders() (SSERequest, error) {
	if hasAnyHeaderCI(rc.r.Header, HeaderSSECustomerAlgorithm, HeaderSSECustomerKey, HeaderSSECustomerKeyMD5) {
		if err := rc.enforceSSECTransport(); err != nil {
			return SSERequest{}, err
		}
	}
	return ParseSSERequestHeaders(rc.r.Header)
}

func (rc *requestContext) parseReadSSECHeaders() (*SSECustomerKey, error) {
	if hasAnyHeaderCI(rc.r.Header, HeaderSSECustomerAlgorithm, HeaderSSECustomerKey, HeaderSSECustomerKeyMD5) {
		if err := rc.enforceSSECTransport(); err != nil {
			return nil, err
		}
	}
	sseReq, err := ParseSSERequestHeaders(rc.r.Header)
	if err != nil {
		return nil, err
	}
	if sseReq.Algorithm != "" {
		sseReq.Clear()
		return nil, invalidArgError("x-amz-server-side-encryption header is not valid for this operation.")
	}
	return sseReq.Customer, nil
}

func (rc *requestContext) parseCopySourceSSECHeaders() (*SSECustomerKey, error) {
	if hasAnyHeaderCI(rc.r.Header, HeaderCopySourceSSECustomerAlgorithm, HeaderCopySourceSSECustomerKey, HeaderCopySourceSSECustomerKeyMD5) {
		if err := rc.enforceSSECTransport(); err != nil {
			return nil, err
		}
	}
	return ParseCopySourceSSECHeaders(rc.r.Header)
}

func writeSSEResponseHeaders(h http.Header, sseAlg, sseCustAlg, sseCustKeyMD5 string) {
	if sseCustAlg != "" {
		h.Set(HeaderSSECustomerAlgorithm, sseCustAlg)
		if sseCustKeyMD5 != "" {
			h.Set(HeaderSSECustomerKeyMD5, sseCustKeyMD5)
		}
		return
	}
	if sseAlg != "" {
		h.Set(HeaderSSEAlgorithm, sseAlg)
	}
}

func writeObjectSSEResponseHeaders(h http.Header, obj storage.Object) {
	writeSSEResponseHeaders(h, obj.SSEAlgorithm, obj.SSECustomerAlgorithm, obj.SSECustomerKeyMD5)
}

func sseCustomerParams(k *SSECustomerKey) (alg string, key []byte, keyMD5 string) {
	if k == nil {
		return "", nil, ""
	}
	return k.Algorithm, k.Key, k.KeyMD5
}

func (rc *requestContext) handleGetBucketEncryption() error {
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

	alg, err := rc.svc.Store.GetBucketEncryption(rc.ctx(), bkt.Name)
	if err != nil {
		return err
	}
	body, err := MarshalBucketEncryptionXML(alg)
	if err != nil {
		return err
	}
	return rc.writeXMLBytes(http.StatusOK, body)
}

func (rc *requestContext) handlePutBucketEncryption() error {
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
	alg, err := ParseBucketEncryptionXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := rc.svc.Store.PutBucketEncryption(rc.ctx(), bkt.Name, alg); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteBucketEncryption() error {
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

	if err := rc.svc.Store.DeleteBucketEncryption(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}
