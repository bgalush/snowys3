package s3

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/xml"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

func (rc *requestContext) handleListBuckets() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}

	q, err := ParseListBucketsQuery(rc.target.Query)
	if err != nil {
		return err
	}

	allBuckets, err := rc.svc.Store.ListBuckets(rc.ctx())
	if err != nil {
		return err
	}
	visible, err := s3auth.FilterListBuckets(rc.ctx(), cred, allBuckets)
	if err != nil {
		return err
	}

	slices.SortFunc(visible, func(a, b storage.Bucket) int {
		return cmp.Compare(a.Name, b.Name)
	})

	filtered := make([]storage.Bucket, 0, len(visible))
	for _, b := range visible {
		if q.Prefix != "" && !strings.HasPrefix(b.Name, q.Prefix) {
			continue
		}
		if q.ContinuationToken != "" && b.Name <= q.ContinuationToken {
			continue
		}
		filtered = append(filtered, b)
	}

	nextToken := ""
	if len(filtered) > q.MaxBuckets {
		filtered = filtered[:q.MaxBuckets]
		nextToken = EncodeListBucketsToken(filtered[len(filtered)-1].Name)
	}

	owner := Owner{
		ID:          strconv.FormatInt(cred.Owner.ID, 10),
		DisplayName: cred.Owner.Username,
	}
	return rc.writeXML(http.StatusOK, BuildListAllMyBucketsResultPage(owner, filtered, nextToken, q.Prefix, q.HasPrefix))
}

func (rc *requestContext) handleCreateBucket() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	if err := validateBucketOwnerEnforcedACL(rc.r.Header); err != nil {
		return err
	}
	if err := s3auth.CanCreateBucket(rc.ctx(), cred, rc.svc.AllowMemberBucketCreate); err != nil {
		return err
	}
	if !naming.ValidBucketName(rc.target.Bucket) {
		return storage.ErrInvalidBucketName
	}

	storageType, err := resolveCreateBucketType(rc.r.Header, cred, rc.svc)
	if err != nil {
		return err
	}
	objectLockEnabled, err := parseOptionalBucketObjectLockHeader(rc.r.Header)
	if err != nil {
		return err
	}
	if err := drainOptionalCreateBucketBody(rc); err != nil {
		return err
	}

	var defaultPAB *storage.PublicAccessBlock
	if rc.svc.DefaultBlockPublicAccess {
		defaultPAB = storage.BlockAllPublicAccess()
	}

	ownerID := cred.Owner.ID
	created, err := rc.svc.Store.CreateBucket(rc.ctx(), storage.CreateBucketInput{
		Name:              rc.target.Bucket,
		StorageType:       storageType,
		OwnerID:           &ownerID,
		AnonymousAccess:   storage.AccessPrivate,
		ObjectLockEnabled: objectLockEnabled,
		PublicAccessBlock: defaultPAB,
		MaxBytes:          rc.svc.DefaultBucketMaxBytes,
		MaxObjects:        rc.svc.DefaultBucketMaxObjects,
	})
	if err != nil {
		return err
	}
	if wErr := rc.svc.NotifyBucketCreated(rc.ctx(), created); wErr != nil {
		logger := rc.h.cfg.Logger
		if logger == nil && rc.svc != nil {
			logger = rc.svc.Logger
		}
		if logger == nil {
			logger = slog.Default()
		}
		logger.WarnContext(rc.ctx(), "attach live watcher to created bucket failed", "request_id", rc.reqID, "bucket", created.Name, "error", wErr)
	}

	rc.w.Header().Set("Location", "/"+rc.target.Bucket)
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

// resolveCreateBucketType applies the canonical S3 CreateBucket storage kind precedence:
// (1) X-Snowy-Storage-Type header, (2) credential default_bucket_type, (3) server default.
func resolveCreateBucketType(h http.Header, cred *s3auth.Credential, svc *services.Services) (storage.StorageType, error) {
	if raw := strings.TrimSpace(h.Get("X-Snowy-Storage-Type")); raw != "" {
		st, err := storage.ParseStorageType(raw)
		if err != nil {
			return "", storage.ErrInvalidStorageType
		}
		return st, nil
	}
	if cred != nil && cred.Model.DefaultBucketType != nil && cred.Model.DefaultBucketType.Valid() {
		return *cred.Model.DefaultBucketType, nil
	}
	if svc != nil && svc.DefaultBucketType.Valid() {
		return svc.DefaultBucketType, nil
	}
	return storage.StorageCAS, nil
}

func (rc *requestContext) handleHeadBucket() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeBucketReachability(rc.ctx(), rc.svc, rc.verified, &bkt); err != nil {
		return err
	}

	rc.w.Header().Set("x-amz-bucket-region", "us-east-1")
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteBucket() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := s3auth.CanDeleteBucket(rc.ctx(), cred, &bkt); err != nil {
		return err
	}
	if err := rc.svc.Store.DeleteBucket(rc.ctx(), bkt.Name); err != nil {
		return err
	}

	rc.svc.NotifyBucketDeleted(bkt.Name)
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (rc *requestContext) handleGetBucketLocation() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeBucketReachability(rc.ctx(), rc.svc, rc.verified, &bkt); err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildLocationConstraint(""))
}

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
	xmlStatus, err := normalizeVersioningStatusForXML(bkt.VersioningStatus)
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

func (rc *requestContext) handleListObjectVersions() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	q := rc.target.Query
	prefix := q.Get("prefix")
	if err := s3auth.Authorize(rc.ctx(), cred, &bkt, s3auth.AuthzRequest{
		Action: models.PermList,
		Key:    prefix,
		IsList: true,
	}); err != nil {
		return err
	}

	encodingType, err := ValidateEncodingType(q.Get("encoding-type"))
	if err != nil {
		return err
	}
	maxKeys, err := parseOptionalNonNegIntParam(q.Get("max-keys"), "max-keys")
	if err != nil {
		return err
	}

	keyMarker := q.Get("key-marker")
	versionIDMarker := q.Get("version-id-marker")
	if versionIDMarker != "" && keyMarker == "" {
		return invalidArgError("A version-id marker cannot be specified without a key marker.")
	}

	out, err := rc.svc.Store.ListObjectVersions(rc.ctx(), storage.ListObjectVersionsInput{
		Bucket:          bkt.Name,
		Prefix:          prefix,
		Delimiter:       q.Get("delimiter"),
		KeyMarker:       keyMarker,
		VersionIDMarker: versionIDMarker,
		MaxKeys:         maxKeys,
	})
	if err != nil {
		return err
	}

	owner := rc.resolveBucketOwnerXML(&bkt)
	versions := make([]ObjectVersionXML, 0, len(out.Versions))
	for _, v := range out.Versions {
		versions = append(versions, ObjectVersionXML{
			Key:          v.Key,
			VersionID:    v.VersionID,
			IsLatest:     v.IsLatest,
			LastModified: FormatS3Timestamp(v.LastModified),
			ETag:         v.ETag,
			Size:         v.Size,
			Owner:        owner,
		})
	}
	markers := make([]DeleteMarkerXML, 0, len(out.DeleteMarkers))
	for _, dm := range out.DeleteMarkers {
		markers = append(markers, DeleteMarkerXML{
			Key:          dm.Key,
			VersionID:    dm.VersionID,
			IsLatest:     dm.IsLatest,
			LastModified: FormatS3Timestamp(dm.LastModified),
			Owner:        owner,
		})
	}
	items := make([]ListVersionItemXML, 0, len(out.Entries))
	for _, entry := range out.Entries {
		if entry.IsDeleteMarker {
			items = append(items, ListVersionItemXML{
				IsDeleteMarker: true,
				DeleteMarker: DeleteMarkerXML{
					Key:          entry.DeleteMarker.Key,
					VersionID:    entry.DeleteMarker.VersionID,
					IsLatest:     entry.DeleteMarker.IsLatest,
					LastModified: FormatS3Timestamp(entry.DeleteMarker.LastModified),
					Owner:        owner,
				},
			})
		} else {
			items = append(items, ListVersionItemXML{
				Version: ObjectVersionXML{
					Key:          entry.Version.Key,
					VersionID:    entry.Version.VersionID,
					IsLatest:     entry.Version.IsLatest,
					LastModified: FormatS3Timestamp(entry.Version.LastModified),
					ETag:         entry.Version.ETag,
					Size:         entry.Version.Size,
					Owner:        owner,
				},
			})
		}
	}
	prefixes := make([]CommonPrefixXML, 0, len(out.CommonPrefixes))
	for _, cp := range out.CommonPrefixes {
		prefixes = append(prefixes, CommonPrefixXML{Prefix: cp.Prefix})
	}

	doc, err := BuildListVersionsResultXML(ListVersionsResultXML{
		Name:                out.Name,
		Prefix:              out.Prefix,
		KeyMarker:           out.KeyMarker,
		VersionIDMarker:     out.VersionIDMarker,
		NextKeyMarker:       out.NextKeyMarker,
		NextVersionIDMarker: out.NextVersionIDMarker,
		MaxKeys:             out.MaxKeys,
		Delimiter:           out.Delimiter,
		EncodingType:        encodingType,
		IsTruncated:         out.IsTruncated,
		Versions:            versions,
		DeleteMarkers:       markers,
		Items:               items,
		CommonPrefixes:      prefixes,
	})
	if err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, doc)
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

func (rc *requestContext) handleGetBucketOwnershipControls() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, "", false, models.PermManage, models.PermList, models.PermRead); err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildBucketOwnerEnforcedControls())
}

type accessControlPolicyXML struct {
	XMLName xml.Name             `xml:"AccessControlPolicy"`
	XMLNS   string               `xml:"xmlns,attr"`
	Owner   Owner                `xml:"Owner"`
	Grants  accessControlListXML `xml:"AccessControlList"`
}

type accessControlListXML struct {
	Grant []aclGrantXML `xml:"Grant"`
}

type aclGrantXML struct {
	Grantee    aclGranteeXML `xml:"Grantee"`
	Permission string        `xml:"Permission"`
}

type aclGranteeXML struct {
	XMLNSXSI    string `xml:"xmlns:xsi,attr"`
	XSIType     string `xml:"xsi:type,attr"`
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName,omitempty"`
}

func buildOwnerOnlyACL(owner *Owner) accessControlPolicyXML {
	o := Owner{ID: "snowy", DisplayName: "snowy"}
	if owner != nil {
		o = *owner
	}
	return accessControlPolicyXML{
		XMLNS: S3XMLNamespace,
		Owner: o,
		Grants: accessControlListXML{
			Grant: []aclGrantXML{
				{
					Grantee: aclGranteeXML{
						XMLNSXSI:    "http://www.w3.org/2001/XMLSchema-instance",
						XSIType:     "CanonicalUser",
						ID:          o.ID,
						DisplayName: o.DisplayName,
					},
					Permission: "FULL_CONTROL",
				},
			},
		},
	}
}

func (rc *requestContext) handleGetBucketACL() error {
	cred, err := requireAuthenticated(rc.svc, rc.verified)
	if err != nil {
		return err
	}
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}
	if err := authorizeAnyAction(rc.ctx(), cred, &bkt, "", false, models.PermManage, models.PermList, models.PermRead); err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, buildOwnerOnlyACL(rc.resolveBucketOwnerXML(&bkt)))
}

func (rc *requestContext) handlePutBucketACL() error {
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
	if err := validatePutACLRequest(rc); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func validatePutACLRequest(rc *requestContext) error {
	if err := validateBucketOwnerEnforcedACL(rc.r.Header); err != nil {
		return err
	}
	data, err := rc.readAndVerifyBody(MaxConfigXMLBytes, ErrAccessControlListNotSupported, false)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) > 0 {
		return ErrAccessControlListNotSupported
	}
	return nil
}

func (rc *requestContext) handleListObjectsV1() error {
	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	q := rc.target.Query
	prefix := q.Get("prefix")
	if err := authorizeWithAnonymous(rc.ctx(), rc.svc, rc.verified, &bkt, storage.AccessPublic, s3auth.AuthzRequest{
		Action: models.PermList,
		Key:    prefix,
		IsList: true,
	}); err != nil {
		return err
	}

	encodingType, err := ValidateEncodingType(q.Get("encoding-type"))
	if err != nil {
		return err
	}
	maxKeys, err := parseOptionalNonNegIntParam(q.Get("max-keys"), "max-keys")
	if err != nil {
		return err
	}

	marker := q.Get("marker")
	delimiter := q.Get("delimiter")
	out, err := rc.svc.Store.ListObjectsV2(rc.ctx(), storage.ListObjectsInput{
		Bucket:     bkt.Name,
		Prefix:     prefix,
		Delimiter:  delimiter,
		StartAfter: marker,
		MaxKeys:    maxKeys,
	})
	if err != nil {
		return err
	}

	nextMarker := ""
	if out.IsTruncated {
		if delimiter != "" {
			nextMarker = lastReturnedListItem(out)
		}
		if nextMarker == "" {
			nextMarker = out.NextContinuationToken
		}
	}
	owner := rc.resolveBucketOwnerXML(&bkt)
	return rc.writeXML(http.StatusOK, BuildListBucketResultV1(out, marker, nextMarker, encodingType, owner))
}

func lastReturnedListItem(out storage.ListObjectsOutput) string {
	var last string
	if len(out.Contents) > 0 {
		last = out.Contents[len(out.Contents)-1].Key
	}
	if len(out.CommonPrefixes) > 0 {
		if cp := out.CommonPrefixes[len(out.CommonPrefixes)-1].Prefix; cp > last {
			last = cp
		}
	}
	return last
}

func (rc *requestContext) handleListObjectsV2() error {
	q := rc.target.Query
	if q.Get("list-type") != "2" {
		return invalidArgError("Unsupported list-type parameter; only list-type=2 is supported.")
	}

	bkt, err := rc.loadBucket(rc.target.Bucket)
	if err != nil {
		return err
	}

	prefix := q.Get("prefix")
	if err := authorizeWithAnonymous(rc.ctx(), rc.svc, rc.verified, &bkt, storage.AccessPublic, s3auth.AuthzRequest{
		Action: models.PermList,
		Key:    prefix,
		IsList: true,
	}); err != nil {
		return err
	}

	encodingType, err := ValidateEncodingType(q.Get("encoding-type"))
	if err != nil {
		return err
	}
	maxKeys, err := parseOptionalNonNegIntParam(q.Get("max-keys"), "max-keys")
	if err != nil {
		return err
	}
	fetchOwner, err := parseOptionalBoolParam(q.Get("fetch-owner"), "fetch-owner")
	if err != nil {
		return err
	}

	rawToken := q.Get("continuation-token")
	decodedCursor, err := decodeContinuationToken(rawToken)
	if err != nil {
		return err
	}

	out, err := rc.svc.Store.ListObjectsV2(rc.ctx(), storage.ListObjectsInput{
		Bucket:            bkt.Name,
		Prefix:            prefix,
		Delimiter:         q.Get("delimiter"),
		ContinuationToken: decodedCursor,
		StartAfter:        q.Get("start-after"),
		MaxKeys:           maxKeys,
	})
	if err != nil {
		return err
	}

	out.ContinuationToken = rawToken
	out.HasContinuationToken = q.Has("continuation-token")
	if out.IsTruncated && out.NextContinuationToken != "" {
		out.NextContinuationToken = encodeContinuationToken(out.NextContinuationToken)
	} else {
		out.NextContinuationToken = ""
	}

	var owner *Owner
	if fetchOwner {
		owner = rc.resolveBucketOwnerXML(&bkt)
	}
	return rc.writeXML(http.StatusOK, BuildListBucketResultV2(out, encodingType, fetchOwner, owner))
}

func encodeContinuationToken(cursor string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cursor))
}

func decodeContinuationToken(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", invalidArgError("The continuation token provided is incorrect.")
	}
	return string(b), nil
}

func (rc *requestContext) handleDeleteObjects() error {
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
	}

	data, err := rc.readAndVerifyBody(MaxBulkXMLBytes, ErrMalformedXML, true)
	if err != nil {
		return err
	}
	delReq, err := DecodeDeleteObjects(bytes.NewReader(data))
	if err != nil {
		return err
	}

	var (
		deleted []DeletedObject
		errs    []DeleteError
	)

	for _, item := range delReq.Objects {
		delObj, delErr := rc.deleteSingleBatchItem(cred, &bkt, item, bypass)
		if delErr != nil {
			errs = append(errs, *delErr)
			continue
		}
		if !delReq.Quiet {
			deleted = append(deleted, delObj)
		}
	}

	return rc.writeXML(http.StatusOK, BuildDeleteResult(deleted, errs))
}

func (rc *requestContext) deleteSingleBatchItem(cred *s3auth.Credential, bkt *storage.Bucket, item DeleteObjectIdentifier, bypassGovernance bool) (DeletedObject, *DeleteError) {
	if err := s3auth.Authorize(rc.ctx(), cred, bkt, s3auth.AuthzRequest{
		Action: models.PermDelete,
		Key:    item.Key,
	}); err != nil {
		apiErr := MapError(err)
		return DeletedObject{}, &DeleteError{
			Key:       item.Key,
			VersionID: item.VersionID,
			Code:      apiErr.Code,
			Message:   apiErr.Message,
		}
	}
	out, err := rc.svc.Store.DeleteObject(rc.ctx(), storage.DeleteObjectInput{
		Bucket:                    bkt.Name,
		Key:                       item.Key,
		VersionID:                 item.VersionID,
		BypassGovernanceRetention: bypassGovernance,
	})
	if err != nil {
		apiErr := MapError(err)
		return DeletedObject{}, &DeleteError{
			Key:       item.Key,
			VersionID: item.VersionID,
			Code:      apiErr.Code,
			Message:   apiErr.Message,
		}
	}
	rc.emitObjectRemovedNotification(*bkt, item.Key, item.VersionID, out)
	delObj := DeletedObject{
		Key:       item.Key,
		VersionID: item.VersionID,
	}
	if out.DeleteMarker {
		delObj.DeleteMarker = true
		delObj.DeleteMarkerVersionID = out.VersionID
	}
	return delObj, nil
}
