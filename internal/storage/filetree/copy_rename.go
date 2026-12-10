package filetree

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"

	"github.com/google/uuid"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

type parsedCopyInput struct {
	srcKey          string
	dstKey          string
	checksumAlg     storage.ChecksumAlgorithm
	replaceTags     bool
	replaceTagsJSON string
}

func parseCopyInput(in storage.CopyObjectInput) (parsedCopyInput, error) {
	if storage.HasAnySSEWriteParams(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return parsedCopyInput{}, errFiletreeSSENotSupported()
	}
	if err := storage.ValidateReadSSECustomer(storage.SSEAlgorithmNone, "", in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return parsedCopyInput{}, err
	}
	if in.SourceVersionID != "" && in.SourceVersionID != storage.NullVersionID {
		return parsedCopyInput{}, storage.ErrNoSuchVersion
	}
	checksumAlg := in.ChecksumAlgorithm
	if checksumAlg != storage.ChecksumNone {
		parsedAlg, err := storage.ParseChecksumAlgorithm(string(checksumAlg))
		if err != nil {
			return parsedCopyInput{}, err
		}
		checksumAlg = parsedAlg
	}
	replaceTags, err := storage.ParseTaggingDirective(in.TaggingDirective)
	if err != nil {
		return parsedCopyInput{}, err
	}
	var replaceTagsJSON string
	if replaceTags {
		if err := storage.ValidateObjectTags(in.Tags); err != nil {
			return parsedCopyInput{}, err
		}
		replaceTagsJSON, err = storage.EncodeTagsJSON(in.Tags)
		if err != nil {
			return parsedCopyInput{}, err
		}
	}
	srcKey, err := SafePath(in.SourceKey)
	if err != nil {
		return parsedCopyInput{}, err
	}
	dstKey, err := SafePath(in.DestKey)
	if err != nil {
		return parsedCopyInput{}, err
	}
	return parsedCopyInput{
		srcKey:          srcKey,
		dstKey:          dstKey,
		checksumAlg:     checksumAlg,
		replaceTags:     replaceTags,
		replaceTagsJSON: replaceTagsJSON,
	}, nil
}

func resolveCopyWriteMeta(
	ctx context.Context,
	srcObj storage.Object,
	in storage.CopyObjectInput,
	replaceTags bool,
	replaceTagsJSON string,
) (objectWriteMeta, error) {
	contentType := srcObj.ContentType
	userMeta := srcObj.UserMetadata
	websiteRedirect := srcObj.WebsiteRedirectLocation
	hdrs := sqlitecommon.ObjectHTTPHeaders{
		CacheControl:       srcObj.CacheControl,
		ContentDisposition: srcObj.ContentDisposition,
		ContentEncoding:    srcObj.ContentEncoding,
		ContentLanguage:    srcObj.ContentLanguage,
		Expires:            srcObj.Expires,
	}
	if in.ReplaceMetadata {
		var err error
		contentType = storage.NormalizeContentType(in.ContentType)
		userMeta, err = storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
		if err != nil {
			return objectWriteMeta{}, err
		}
		websiteRedirect = ""
		hdrs = sqlitecommon.ObjectHTTPHeaders{
			CacheControl:       in.CacheControl,
			ContentDisposition: in.ContentDisposition,
			ContentEncoding:    in.ContentEncoding,
			ContentLanguage:    in.ContentLanguage,
			Expires:            in.Expires,
		}
	}
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
	}
	if err := storage.ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
		return objectWriteMeta{}, err
	}
	metaJSON, err := sqlitecommon.EncodeUserMetadata(userMeta)
	if err != nil {
		return objectWriteMeta{}, err
	}
	tagsJSON := replaceTagsJSON
	if !replaceTags {
		tagsJSON, err = selectObjectTagsJSONByID(ctx, srcObj.ID)
		if err != nil {
			return objectWriteMeta{}, err
		}
	}
	return objectWriteMeta{
		contentType:             contentType,
		metaJSON:                metaJSON,
		tagsJSON:                tagsJSON,
		headers:                 hdrs,
		websiteRedirectLocation: websiteRedirect,
	}, nil
}

func (fb *FiletreeBackend) CopyObject(ctx context.Context, in storage.CopyObjectInput) (storage.Object, error) {
	parsed, err := parseCopyInput(in)
	if err != nil {
		return storage.Object{}, err
	}
	in.ChecksumAlgorithm = parsed.checksumAlg

	srcBucket, dstBucket, err := fb.resolveCopyBuckets(ctx, in)
	if err != nil {
		return storage.Object{}, err
	}

	unlockKeys := fb.lockTwoKeys(
		keyLockID{bucketID: srcBucket.ID, key: parsed.srcKey},
		keyLockID{bucketID: dstBucket.ID, key: parsed.dstKey},
	)
	defer unlockKeys()

	srcObj, dstExisting, err := resolveCopyObjects(ctx, srcBucket.ID, dstBucket.ID, parsed.srcKey, parsed.dstKey, in)
	if err != nil {
		return storage.Object{}, err
	}

	writeMeta, err := resolveCopyWriteMeta(ctx, srcObj, in, parsed.replaceTags, parsed.replaceTagsJSON)
	if err != nil {
		return storage.Object{}, err
	}

	srcRoot, err := fb.openBucketRoot(srcBucket.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = srcRoot.Close() }()

	if srcBucket.ID == dstBucket.ID && parsed.srcKey == parsed.dstKey {
		return fb.copySameKeyInPlace(ctx, srcRoot, srcObj, dstBucket.ID, parsed.srcKey, parsed.dstKey, in, parsed.replaceTags, writeMeta)
	}

	return fb.copyAcrossKeys(ctx, srcRoot, srcObj, dstBucket, dstExisting, parsed.srcKey, parsed.dstKey, in.ChecksumAlgorithm, writeMeta)
}

func resolveCopyObjects(
	ctx context.Context,
	srcBucketID, dstBucketID int64,
	srcKey, dstKey string,
	in storage.CopyObjectInput,
) (storage.Object, *storage.Object, error) {
	srcObj, err := selectObject(ctx, srcBucketID, srcKey)
	if err != nil {
		if in.SourceVersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return storage.Object{}, nil, storage.ErrNoSuchVersion
		}
		return storage.Object{}, nil, err
	}
	if srcObj.CorruptedAt != nil {
		return storage.Object{}, nil, storage.ErrCorruptedObject
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return storage.Object{}, nil, err
	}

	var dstExisting *storage.Object
	if srcBucketID == dstBucketID && srcKey == dstKey {
		dstExisting = &srcObj
	} else {
		dstExisting, err = selectObjectOptional(ctx, dstBucketID, dstKey)
		if err != nil {
			return storage.Object{}, nil, err
		}
	}
	if err := storage.EvaluatePreconditions(dstExisting, in.DestPreconditions, true); err != nil {
		return storage.Object{}, nil, err
	}
	return srcObj, dstExisting, nil
}

func (fb *FiletreeBackend) copyAcrossKeys(
	ctx context.Context,
	srcRoot *os.Root,
	srcObj storage.Object,
	dstBucket storage.Bucket,
	dstExisting *storage.Object,
	srcKey, dstKey string,
	reqChecksumAlg storage.ChecksumAlgorithm,
	writeMeta objectWriteMeta,
) (storage.Object, error) {
	srcFile, openErr := openFiletreeCopySource(srcRoot, srcKey, 0)
	if openErr != nil {
		return storage.Object{}, openErr
	}
	defer func() { _ = srcFile.Close() }()

	dstRoot, err := fb.openBucketRoot(dstBucket.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = dstRoot.Close() }()

	if err := fb.ensureStaging(dstRoot); err != nil {
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(dstRoot, dstKey); err != nil {
		return storage.Object{}, err
	}

	var dstExistingBytes int64
	if dstExisting != nil {
		dstExistingBytes = dstExisting.Size
	}
	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      dstBucket.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: srcObj.Size,
		ExistingBytes: dstExistingBytes,
		IsNewObject:   dstExisting == nil,
	}, fb.snapshotFn(dstBucket.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	targetChecksumAlg := reqChecksumAlg
	if targetChecksumAlg == storage.ChecksumNone && srcObj.Checksum.Algorithm.Valid() {
		targetChecksumAlg = srcObj.Checksum.Algorithm
	}
	var copyValidator *storage.ChecksumValidator
	if targetChecksumAlg.Valid() {
		copyValidator, err = storage.NewChecksumValidator(storage.ChecksumSpec{Algorithm: targetChecksumAlg})
		if err != nil {
			return storage.Object{}, err
		}
	}

	tmpRel := path.Join(stagingDirName, "put-"+uuid.NewString()+".tmp")
	writtenSize, sha256Hex, md5Hex, copyChecksum, err := fb.writeStagedFile(dstRoot, tmpRel, res.BoundedReader(srcFile), copyValidator)
	if err != nil {
		return storage.Object{}, err
	}
	if writtenSize != srcObj.Size {
		_ = dstRoot.Remove(tmpRel)
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if copyChecksum.Algorithm.Valid() {
		copyChecksum.Type = storage.ChecksumTypeFullObject
	}

	return fb.commitStagedObjectWithRoot(ctx, dstRoot, dstBucket.ID, dstKey, tmpRel, writtenSize, md5Hex, sha256Hex, writeMeta, copyChecksum, res)
}

func (fb *FiletreeBackend) resolveCopyBuckets(ctx context.Context, in storage.CopyObjectInput) (storage.Bucket, storage.Bucket, error) {
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	srcBucket, err := fb.getBucket(ctx, in.SourceBucket)
	if err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	dstBucket, err := fb.getBucket(ctx, in.DestBucket)
	if err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	if err := storage.ValidateWriteObjectLock(false, in.Retention, in.LegalHold, nowUTC(ctx)); err != nil {
		return storage.Bucket{}, storage.Bucket{}, err
	}
	return srcBucket, dstBucket, nil
}

func (fb *FiletreeBackend) copySameKeyInPlace(
	ctx context.Context,
	srcRoot *os.Root,
	srcObj storage.Object,
	dstBucketID int64,
	srcKey, dstKey string,
	in storage.CopyObjectInput,
	replaceTags bool,
	meta objectWriteMeta,
) (storage.Object, error) {
	info, statErr := srcRoot.Stat(srcKey)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}

	dstChecksum, clearParts, checksumChanged, err := resolveFiletreeSameKeyChecksum(srcRoot, srcKey, srcObj, in.ChecksumAlgorithm)
	if err != nil {
		return storage.Object{}, err
	}
	if !in.ReplaceMetadata && !replaceTags && !checksumChanged && !in.HasWebsiteRedirectLocation {
		partsCount, cErr := sqlitecommon.CountObjectParts(ctx, srcObj.ID)
		if cErr != nil {
			return storage.Object{}, cErr
		}
		srcObj.PartsCount = partsCount
		return srcObj, nil
	}

	return sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Object, error) {
		now := nowUTC(txCtx)
		if _, err := db.Exec(txCtx, `
			UPDATE objects
			SET content_type = ?, user_metadata = ?, tags_json = ?,
			    cache_control = ?, content_disposition = ?, content_encoding = ?, content_language = ?, expires_at_http = ?,
			    website_redirect_location = ?,
			    checksum_algorithm = ?, checksum_type = ?, checksum_value = ?,
			    updated_at = ?
			WHERE id = ?`,
			meta.contentType, meta.metaJSON, meta.tagsJSON,
			sqlitecommon.OptionalStringPtr(meta.headers.CacheControl), sqlitecommon.OptionalStringPtr(meta.headers.ContentDisposition),
			sqlitecommon.OptionalStringPtr(meta.headers.ContentEncoding), sqlitecommon.OptionalStringPtr(meta.headers.ContentLanguage), sqlitecommon.OptionalStringPtr(meta.headers.Expires),
			meta.websiteRedirectLocation,
			sqlitecommon.OptionalStringPtr(string(dstChecksum.Algorithm)), sqlitecommon.OptionalStringPtr(string(dstChecksum.Type)), sqlitecommon.OptionalStringPtr(dstChecksum.Value),
			now, srcObj.ID,
		); err != nil {
			return storage.Object{}, err
		}
		if clearParts {
			if _, err := db.Exec(txCtx, "DELETE FROM object_parts WHERE object_id = ?", srcObj.ID); err != nil {
				return storage.Object{}, err
			}
		}
		obj, err := selectObject(txCtx, dstBucketID, dstKey)
		if err != nil {
			return storage.Object{}, err
		}
		partsCount, cErr := sqlitecommon.CountObjectParts(txCtx, obj.ID)
		if cErr != nil {
			return storage.Object{}, cErr
		}
		obj.PartsCount = partsCount
		return obj, nil
	})
}

func resolveFiletreeSameKeyChecksum(
	srcRoot *os.Root,
	srcKey string,
	srcObj storage.Object,
	reqAlg storage.ChecksumAlgorithm,
) (storage.ChecksumValues, bool, bool, error) {
	if !reqAlg.Valid() {
		return srcObj.Checksum, false, false, nil
	}
	if srcObj.Checksum.Algorithm == reqAlg && srcObj.Checksum.Type == storage.ChecksumTypeFullObject && srcObj.Checksum.Value != "" {
		return srcObj.Checksum, false, false, nil
	}
	f, openErr := srcRoot.Open(srcKey)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return storage.ChecksumValues{}, false, false, storage.ErrCorruptedObject
		}
		return storage.ChecksumValues{}, false, false, mapFSError(openErr)
	}
	csVal, csErr := storage.ComputeChecksumReader(reqAlg, f)
	_ = f.Close()
	if csErr != nil {
		return storage.ChecksumValues{}, false, false, csErr
	}
	return storage.ChecksumValues{
		Algorithm: reqAlg,
		Type:      storage.ChecksumTypeFullObject,
		Value:     csVal,
	}, srcObj.Checksum.Algorithm != reqAlg, true, nil
}

func (fb *FiletreeBackend) RenameObject(ctx context.Context, in storage.RenameObjectInput) (storage.Object, error) {
	if in.SourceVersionID != "" {
		return storage.Object{}, fmt.Errorf("%w: rename source versionId is not supported", storage.ErrInvalidArgument)
	}
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if in.SourceBucket != "" && in.SourceBucket != bucketName {
		return storage.Object{}, fmt.Errorf("%w: cross-bucket rename is not supported", storage.ErrInvalidArgument)
	}

	srcKey, err := SafePath(in.SourceKey)
	if err != nil {
		return storage.Object{}, err
	}
	dstKey, err := SafePath(in.DestKey)
	if err != nil {
		return storage.Object{}, err
	}

	b, err := fb.getBucket(ctx, bucketName)
	if err != nil {
		return storage.Object{}, err
	}

	unlockKeys := fb.lockTwoKeys(
		keyLockID{bucketID: b.ID, key: srcKey},
		keyLockID{bucketID: b.ID, key: dstKey},
	)
	defer unlockKeys()

	srcObj, err := selectObject(ctx, b.ID, srcKey)
	if err != nil {
		return storage.Object{}, err
	}
	if srcObj.CorruptedAt != nil {
		return storage.Object{}, storage.ErrCorruptedObject
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return storage.Object{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = root.Close() }()

	if srcKey == dstKey {
		return verifySelfRename(root, srcObj, srcKey, in.DestPreconditions)
	}

	dstObj, err := selectObjectOptional(ctx, b.ID, dstKey)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(dstObj, in.DestPreconditions, true); err != nil {
		return storage.Object{}, err
	}

	dstExists, err := validateRenamePaths(root, srcKey, dstKey)
	if err != nil {
		return storage.Object{}, err
	}

	if err := fb.ensureStaging(root); err != nil {
		return storage.Object{}, err
	}
	if err := fb.ensureParentDirs(root, dstKey); err != nil {
		return storage.Object{}, err
	}

	var backupRel string
	if dstExists {
		backupRel = path.Join(stagingDirName, "rename-bak-"+uuid.NewString()+".tmp")
		if err := root.Rename(dstKey, backupRel); err != nil {
			return storage.Object{}, mapFSError(err)
		}
	}

	if err := fb.moveIntoPlace(root, srcKey, dstKey); err != nil {
		if backupRel != "" {
			_ = fb.moveIntoPlace(root, backupRel, dstKey)
		}
		return storage.Object{}, err
	}

	if err := fb.syncRenameDirs(root, srcKey, dstKey); err != nil {
		fb.rollbackRename(ctx, root, b.ID, srcKey, dstKey, backupRel)
		return storage.Object{}, err
	}

	renamed, err := sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.Object, error) {
		return fb.commitRenameTx(txCtx, b.ID, srcObj.ID, dstKey)
	})
	if err != nil {
		fb.rollbackRename(ctx, root, b.ID, srcKey, dstKey, backupRel)
		return storage.Object{}, err
	}

	if backupRel != "" {
		_ = root.Remove(backupRel)
	}
	fb.pruneEmptyParents(root, srcKey)
	return renamed, nil
}

func verifySelfRename(root *os.Root, srcObj storage.Object, srcKey string, destPrecond storage.Preconditions) (storage.Object, error) {
	if err := storage.EvaluatePreconditions(&srcObj, destPrecond, true); err != nil {
		return storage.Object{}, err
	}
	info, statErr := root.Stat(srcKey)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return storage.Object{}, storage.ErrCorruptedObject
		}
		return storage.Object{}, mapFSError(statErr)
	}
	if info.IsDir() {
		return storage.Object{}, storage.ErrConflict
	}
	return srcObj, nil
}

func validateRenamePaths(root *os.Root, srcKey, dstKey string) (bool, error) {
	// Check destination path FIRST so directories are never backed up or overwritten.
	dstInfo, dstStatErr := root.Stat(dstKey)
	if dstStatErr == nil && dstInfo.IsDir() {
		return false, storage.ErrConflict
	}
	if dstStatErr != nil && !errors.Is(dstStatErr, os.ErrNotExist) {
		return false, mapFSError(dstStatErr)
	}

	srcInfo, srcStatErr := root.Stat(srcKey)
	if srcStatErr != nil {
		if errors.Is(srcStatErr, os.ErrNotExist) {
			return false, storage.ErrCorruptedObject
		}
		return false, mapFSError(srcStatErr)
	}
	if srcInfo.IsDir() {
		return false, storage.ErrConflict
	}
	return dstStatErr == nil, nil
}

func (fb *FiletreeBackend) syncRenameDirs(root *os.Root, srcKey, dstKey string) error {
	if fb.devMode {
		return nil
	}
	if err := layout.SyncRootDir(root, rootParentDir(dstKey)); err != nil {
		return err
	}
	if rootParentDir(srcKey) != rootParentDir(dstKey) {
		return layout.SyncRootDir(root, rootParentDir(srcKey))
	}
	return nil
}

func (fb *FiletreeBackend) commitRenameTx(txCtx context.Context, bucketID, srcObjID int64, dstKey string) (storage.Object, error) {
	if fb.testBeforeRenameCommit != nil {
		if hookErr := fb.testBeforeRenameCommit(txCtx); hookErr != nil {
			return storage.Object{}, hookErr
		}
	}

	var overwrittenSize int64
	var countDelta int64
	oldDst, oErr := selectObjectOptional(txCtx, bucketID, dstKey)
	if oErr != nil {
		return storage.Object{}, oErr
	}
	if oldDst != nil {
		overwrittenSize = oldDst.Size
		countDelta = -1
		if _, err := db.Exec(txCtx, "DELETE FROM objects WHERE id = ?", oldDst.ID); err != nil {
			return storage.Object{}, err
		}
	}

	now := nowUTC(txCtx)
	if _, err := db.Exec(txCtx, "UPDATE objects SET key = ?, updated_at = ? WHERE id = ?", dstKey, now, srcObjID); err != nil {
		return storage.Object{}, err
	}
	if overwrittenSize != 0 || countDelta != 0 {
		if _, err := db.Exec(txCtx, `
			UPDATE buckets
			SET logical_bytes = logical_bytes - ?, object_count = object_count + ?, updated_at = ?
			WHERE id = ?`,
			overwrittenSize, countDelta, now, bucketID,
		); err != nil {
			return storage.Object{}, err
		}
	}

	return selectObject(txCtx, bucketID, dstKey)
}

func (fb *FiletreeBackend) rollbackRename(ctx context.Context, root *os.Root, bucketID int64, srcKey, dstKey, backupRel string) {
	if fb.testFailReverseRename {
		fb.markDirtyScan(ctx, bucketID)
		return
	}
	if err := fb.moveIntoPlace(root, dstKey, srcKey); err != nil {
		fb.markDirtyScan(ctx, bucketID)
		return
	}
	if backupRel != "" {
		if err := fb.moveIntoPlace(root, backupRel, dstKey); err != nil {
			fb.markDirtyScan(ctx, bucketID)
			return
		}
	}
}
