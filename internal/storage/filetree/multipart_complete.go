package filetree

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"

	"github.com/google/uuid"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

func (fb *FiletreeBackend) CompleteMultipartUpload(ctx context.Context, in storage.CompleteMultipartUploadInput) (storage.Object, error) {
	if storage.HasAnySSEWriteParams(storage.SSEAlgorithmNone, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.Object{}, errFiletreeSSENotSupported()
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.Object{}, err
	}
	if len(in.Parts) == 0 {
		return storage.Object{}, storage.ErrInvalidPart
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.Object{}, err
	}

	unlockUpload := fb.uploadLock.Lock(in.UploadID)
	defer unlockUpload()

	unlockKey := fb.keyLock.Lock(keyLockID{bucketID: b.ID, key: key})
	defer unlockKey()

	upload, err := selectUpload(ctx, b.ID, key, in.UploadID)
	if err != nil {
		return storage.Object{}, err
	}

	storedParts, err := selectAllParts(ctx, upload.ID)
	if err != nil {
		return storage.Object{}, err
	}
	partNums, orderedParts, totalSize, finalETag, err := validateFiletreeCompleteParts(in.Parts, storedParts, fb.minMultipartPartSize)
	if err != nil {
		return storage.Object{}, err
	}

	storedSummaries := make([]storage.StoredPartSummary, len(orderedParts))
	for i, sp := range orderedParts {
		storedSummaries[i] = storage.StoredPartSummary{
			PartNumber:    sp.PartNumber,
			Size:          sp.Size,
			ChecksumValue: sp.Checksum.Value,
		}
	}
	finalChecksum, err := storage.ResolveCompleteMultipartChecksum(
		upload.ChecksumAlgorithm,
		upload.ChecksumType,
		in.Parts,
		storedSummaries,
		in,
	)
	if err != nil {
		return storage.Object{}, err
	}

	existingObj, err := selectObjectOptional(ctx, b.ID, key)
	if err != nil {
		return storage.Object{}, err
	}
	if err := storage.EvaluatePreconditions(existingObj, in.DestinationPreconditions, true); err != nil {
		return storage.Object{}, err
	}
	if existingObj == nil && b.MaxObjects > 0 && b.ObjectCount >= b.MaxObjects {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	existingBytes := upload.StagedBytes
	if existingObj != nil {
		existingBytes += existingObj.Size
	}
	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      b.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: totalSize,
		ExistingBytes: existingBytes,
		IsNewObject:   existingObj == nil,
	}, fb.snapshotFn(b.ID))
	if err != nil {
		return storage.Object{}, err
	}
	defer res.Release()

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.Object{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		return storage.Object{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		return storage.Object{}, err
	}

	mpDirRel := path.Join(stagingDirName, "mp-"+in.UploadID)
	tmpRel := path.Join(stagingDirName, "put-"+uuid.NewString()+".tmp")
	concatSize, sha256Hex, err := fb.concatenateParts(root, mpDirRel, partNums, tmpRel)
	if err != nil {
		return storage.Object{}, err
	}
	if concatSize != totalSize {
		_ = root.Remove(tmpRel)
		return storage.Object{}, storage.ErrCorruptedObject
	}

	backupRel, mtimeNs, err := fb.installStagedFile(ctx, root, b.ID, key, tmpRel)
	if err != nil {
		return storage.Object{}, err
	}

	metaJSON, err := sqlitecommon.EncodeUserMetadata(upload.UserMetadata)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(upload.Tags)
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, err
	}
	writeMeta := objectWriteMeta{
		contentType: upload.ContentType,
		metaJSON:    metaJSON,
		tagsJSON:    tagsJSON,
		headers: sqlitecommon.ObjectHTTPHeaders{
			CacheControl:       upload.CacheControl,
			ContentDisposition: upload.ContentDisposition,
			ContentEncoding:    upload.ContentEncoding,
			ContentLanguage:    upload.ContentLanguage,
			Expires:            upload.Expires,
		},
		websiteRedirectLocation: upload.WebsiteRedirectLocation,
	}

	var committed storage.Object
	err = fb.quota.WriteGateCommitWithInFlight(ctx, fb.gate, res, b.ID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		committed, txErr = commitFiletreeCompleteMultipartTx(
			txCtx, b.ID, key, in.UploadID, writeMeta, finalChecksum, orderedParts, totalSize, finalETag, sha256Hex, mtimeNs, otherInFlightBucketBytes,
		)
		return txErr
	})
	if err != nil {
		fb.rollbackMovedObject(ctx, root, b.ID, key, backupRel)
		return storage.Object{}, err
	}

	if backupRel != "" {
		_ = root.Remove(backupRel)
	}
	_ = root.RemoveAll(mpDirRel)
	return committed, nil
}

func validateFiletreeCompleteParts(reqParts []storage.CompletePart, storedParts []storage.MultipartPart, minPartSize int64) ([]int, []storage.MultipartPart, int64, string, error) {
	partByNum := make(map[int]storage.MultipartPart, len(storedParts))
	for _, sp := range storedParts {
		partByNum[sp.PartNumber] = sp
	}

	partNums := make([]int, len(reqParts))
	orderedParts := make([]storage.MultipartPart, len(reqParts))
	partETags := make([]string, len(reqParts))
	partSizes := make([]int64, len(reqParts))
	var totalSize int64
	prevNum := 0
	for i, reqPart := range reqParts {
		if reqPart.PartNumber < 1 || reqPart.PartNumber > storage.MaxMultipartPartNumber {
			return nil, nil, 0, "", storage.ErrInvalidPart
		}
		if reqPart.PartNumber <= prevNum {
			return nil, nil, 0, "", storage.ErrInvalidPartOrder
		}
		prevNum = reqPart.PartNumber

		sp, ok := partByNum[reqPart.PartNumber]
		if !ok {
			return nil, nil, 0, "", storage.ErrInvalidPart
		}
		if storage.NormalizeETag(reqPart.ETag) != storage.NormalizeETag(sp.ETag) {
			return nil, nil, 0, "", storage.ErrInvalidPart
		}

		partNums[i] = reqPart.PartNumber
		orderedParts[i] = sp
		partETags[i] = sp.ETag
		partSizes[i] = sp.Size
		totalSize += sp.Size
	}
	for i := range len(reqParts) - 1 {
		if partSizes[i] < minPartSize {
			return nil, nil, 0, "", storage.ErrEntityTooSmall
		}
	}

	finalETag, err := storage.ComputeMultipartETag(partETags)
	if err != nil {
		return nil, nil, 0, "", err
	}
	return partNums, orderedParts, totalSize, finalETag, nil
}

func commitFiletreeCompleteMultipartTx(
	txCtx context.Context,
	bucketID int64,
	key, uploadID string,
	meta objectWriteMeta,
	checksum storage.ChecksumValues,
	orderedParts []storage.MultipartPart,
	totalSize int64,
	finalETag, sha256Hex string,
	mtimeNs int64,
	otherInFlightBucketBytes int64,
) (storage.Object, error) {
	curBucket, bErr := selectBucketByID(txCtx, bucketID)
	if bErr != nil {
		return storage.Object{}, bErr
	}
	curUpload, uErr := selectUpload(txCtx, bucketID, key, uploadID)
	if uErr != nil {
		return storage.Object{}, uErr
	}
	curObj, oErr := selectObjectOptional(txCtx, bucketID, key)
	if oErr != nil {
		return storage.Object{}, oErr
	}

	var oldObjSize int64
	if curObj != nil {
		oldObjSize = curObj.Size
	}
	newLogical := max(curBucket.LogicalBytes-curUpload.StagedBytes-oldObjSize+totalSize, 0)
	if curBucket.MaxBytes > 0 && newLogical+otherInFlightBucketBytes > curBucket.MaxBytes {
		return storage.Object{}, storage.ErrQuotaExceeded
	}

	now := nowUTC(txCtx)
	objID, countDelta, err := upsertFiletreeObjectRowTx(txCtx, curBucket, curObj, key, totalSize, finalETag, sha256Hex, meta, checksum, mtimeNs, now)
	if err != nil {
		return storage.Object{}, err
	}

	partRows := make([]db.Values, 0, len(orderedParts))
	var partOffset int64
	for idx, sp := range orderedParts {
		var partCS *string
		if curUpload.ChecksumAlgorithm.Valid() {
			partCS = sqlitecommon.OptionalStringPtr(sp.Checksum.Value)
		}
		partRows = append(partRows, db.Values{
			"object_id":      objID,
			"part_number":    idx + 1,
			"byte_offset":    partOffset,
			"size":           sp.Size,
			"etag":           sp.ETag,
			"checksum_value": partCS,
		})
		partOffset += sp.Size
	}
	if err := sqlitecommon.InsertObjectPartsBatched(txCtx, partRows); err != nil {
		return storage.Object{}, err
	}

	if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", curUpload.ID); err != nil {
		return storage.Object{}, err
	}

	byteDelta := totalSize - curUpload.StagedBytes - oldObjSize
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, object_count = object_count + ?, updated_at = ?
		WHERE id = ?`,
		byteDelta, countDelta, now, bucketID,
	); err != nil {
		return storage.Object{}, err
	}

	committed, err := selectObject(txCtx, bucketID, key)
	if err != nil {
		return storage.Object{}, err
	}
	committed.PartsCount = len(orderedParts)
	return committed, nil
}

func (fb *FiletreeBackend) concatenateParts(root *os.Root, mpDirRel string, partNums []int, tmpRel string) (int64, string, error) {
	dst, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_RDWR, layout.FileMode)
	if err != nil {
		return 0, "", mapFSError(err)
	}

	shaH := sha256.New()
	mw := io.MultiWriter(dst, shaH)
	var total int64

	for _, num := range partNums {
		partRel := path.Join(mpDirRel, fmt.Sprintf("%d.part", num))
		partFile, err := root.Open(partRel)
		if err != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			if errors.Is(err, os.ErrNotExist) {
				return 0, "", storage.ErrCorruptedObject
			}
			return 0, "", mapFSError(err)
		}
		n, copyErr := io.Copy(mw, partFile)
		closeErr := partFile.Close()
		if copyErr != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			return 0, "", copyErr
		}
		if closeErr != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			return 0, "", closeErr
		}
		total += n
	}

	if !fb.devMode {
		if err := dst.Sync(); err != nil {
			_ = dst.Close()
			_ = root.Remove(tmpRel)
			return 0, "", err
		}
	}
	if err := dst.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return 0, "", err
	}

	return total, hex.EncodeToString(shaH.Sum(nil)), nil
}
