package s3

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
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
	if err := validateCreateBucketOwnershipHeader(rc.r.Header); err != nil {
		return err
	}
	if err := s3auth.CanCreateBucket(rc.ctx(), cred, rc.svc.Security.AllowMemberBucketCreate); err != nil {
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
	if rc.svc.Security.DefaultBlockPublicAccess {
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
		MaxBytes:          rc.svc.Storage.DefaultBucketMaxBytes,
		MaxObjects:        rc.svc.Storage.DefaultBucketMaxObjects,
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
	if svc != nil && svc.Storage.DefaultBucketType.Valid() {
		return svc.Storage.DefaultBucketType, nil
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
	vecRef := vectors.BucketRef{
		ID:          bkt.ID,
		Name:        bkt.Name,
		StorageType: bkt.StorageType,
	}
	if rc.svc.Vectors != nil {
		hasVectors, err := rc.svc.Vectors.BucketHasVectors(rc.ctx(), vecRef)
		if err != nil {
			return err
		}
		if hasVectors {
			return storage.ErrBucketNotEmpty
		}
	}
	if err := rc.svc.Store.DeleteBucket(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	if rc.svc.Vectors != nil {
		if dropErr := rc.svc.Vectors.CleanupDeletedBucket(rc.ctx(), vecRef); dropErr != nil {
			logger := rc.h.cfg.Logger
			if logger == nil && rc.svc != nil {
				logger = rc.svc.Logger
			}
			if logger == nil {
				logger = slog.Default()
			}
			logger.ErrorContext(rc.ctx(), "drop bucket vector indexes after bucket deletion failed; orphaned persistent indexes will be pruned on restore reconciliation",
				"request_id", rc.reqID,
				"bucket", bkt.Name,
				"bucket_id", bkt.ID,
				"storage_type", string(bkt.StorageType),
				"error", dropErr,
			)
		}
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

func validateCreateBucketOwnershipHeader(h http.Header) error {
	raw := strings.TrimSpace(h.Get("X-Amz-Object-Ownership"))
	if raw == "" || raw == ObjectOwnershipBucketOwnerEnforced {
		return nil
	}
	switch raw {
	case "BucketOwnerPreferred", "ObjectWriter":
		return WrapError(http.StatusNotImplemented, "NotImplemented", "Only BucketOwnerEnforced object ownership is supported.", ErrNotImplemented)
	default:
		return invalidArgError("x-amz-object-ownership must be BucketOwnerEnforced, BucketOwnerPreferred, or ObjectWriter.")
	}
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
	if _, err := rc.svc.Store.GetBucketOwnershipControls(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	return rc.writeXML(http.StatusOK, BuildBucketOwnerEnforcedControls())
}

func (rc *requestContext) handlePutBucketOwnershipControls() error {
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
	ownership, err := ParseOwnershipControlsXML(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := rc.svc.Store.PutBucketOwnershipControls(rc.ctx(), bkt.Name, ownership); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusOK)
	return nil
}

func (rc *requestContext) handleDeleteBucketOwnershipControls() error {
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
	if err := rc.svc.Store.DeleteBucketOwnershipControls(rc.ctx(), bkt.Name); err != nil {
		return err
	}
	rc.w.WriteHeader(http.StatusNoContent)
	return nil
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
