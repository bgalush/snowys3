package s3

import (
	"bytes"
	"encoding/base64"
	"net/http"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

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
	rc.enqueueVectorObjectDeleted(*bkt, item.Key, item.VersionID, out)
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
