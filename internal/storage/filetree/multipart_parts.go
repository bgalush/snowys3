package filetree

import (
	"bytes"
	"context"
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

func (fb *FiletreeBackend) UploadPart(ctx context.Context, in storage.UploadPartInput) (storage.MultipartPart, error) {
	if storage.HasAnySSEWriteParams(storage.SSEAlgorithmNone, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.MultipartPart{}, errFiletreeSSENotSupported()
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d out of range 1..%d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if in.Body == nil && in.ContentLength > 0 {
		return storage.MultipartPart{}, fmt.Errorf("%w: nil body with positive content length", storage.ErrInvalidArgument)
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	// Validate upload existence and reserve quota outside uploadLock so concurrent
	// part uploads (and overlapping retries on the same part number) stream in parallel
	// without deadlocking on the per-upload lock.
	upload, err := selectUpload(ctx, b.ID, key, in.UploadID)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	effectiveSpec, err := storage.PrepareUploadPartChecksum(upload.ChecksumAlgorithm, in.Checksum)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	validator, err := storage.NewChecksumValidator(effectiveSpec)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	body := in.Body
	contentLength := in.ContentLength
	if body == nil {
		body = bytes.NewReader(nil)
		if contentLength < 0 {
			contentLength = 0
		}
	}

	var existingPartBytes int64
	if existingPart, pErr := selectPartOptional(ctx, upload.ID, in.PartNumber); pErr != nil {
		return storage.MultipartPart{}, pErr
	} else if existingPart != nil {
		existingPartBytes = existingPart.Size
	}

	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      b.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: contentLength,
		ExistingBytes: existingPartBytes,
		IsNewObject:   false,
	}, fb.snapshotFn(b.ID))
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer func() { _ = root.Close() }()

	staged, err := fb.stagePartToTemp(ctx, root, b.ID, in.UploadID, key, in.PartNumber, contentLength, res.BoundedReader(body), validator)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	return fb.commitStagedPart(ctx, root, b.ID, upload.ID, in.UploadID, key, in.PartNumber, staged, res)
}

func (fb *FiletreeBackend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if storage.HasAnySSEWriteParams(storage.SSEAlgorithmNone, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.MultipartPart{}, errFiletreeSSENotSupported()
	}
	if err := storage.ValidateReadSSECustomer(storage.SSEAlgorithmNone, "", in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d out of range 1..%d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.SourceVersionID != "" && in.SourceVersionID != storage.NullVersionID {
		return storage.MultipartPart{}, storage.ErrNoSuchVersion
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return storage.MultipartPart{}, storage.ErrInvalidRange
	}
	srcKey, err := SafePath(in.SourceKey)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	dstKey, err := SafePath(in.DestKey)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	srcBucket, err := fb.getBucket(ctx, in.SourceBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	dstBucket, err := fb.getBucket(ctx, in.DestBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	upload, err := selectUpload(ctx, dstBucket.ID, dstKey, in.UploadID)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	dstRoot, err := fb.openBucketRoot(dstBucket.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer func() { _ = dstRoot.Close() }()

	staged, res, err := fb.stagePartCopyFromSource(ctx, srcBucket, srcKey, dstBucket, dstKey, upload, dstRoot, in)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	defer res.Release()

	return fb.commitStagedPart(ctx, dstRoot, dstBucket.ID, upload.ID, in.UploadID, dstKey, in.PartNumber, staged, res)
}

func (fb *FiletreeBackend) stagePartCopyFromSource(
	ctx context.Context,
	srcBucket storage.Bucket,
	srcKey string,
	dstBucket storage.Bucket,
	dstKey string,
	upload storage.MultipartUpload,
	dstRoot *os.Root,
	in storage.UploadPartCopyInput,
) (stagedPartFile, *quota.Reservation, error) {
	unlockSrc := fb.keyLock.Lock(keyLockID{bucketID: srcBucket.ID, key: srcKey})
	defer unlockSrc()

	srcObj, err := selectObject(ctx, srcBucket.ID, srcKey)
	if err != nil {
		if in.SourceVersionID != "" && errors.Is(err, storage.ErrNoSuchKey) {
			return stagedPartFile{}, nil, storage.ErrNoSuchVersion
		}
		return stagedPartFile{}, nil, err
	}
	if srcObj.CorruptedAt != nil {
		return stagedPartFile{}, nil, storage.ErrCorruptedObject
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return stagedPartFile{}, nil, err
	}

	copyStart, copyLen, err := resolveFiletreeCopyPartRange(in.CopySourceRange, srcObj.Size)
	if err != nil {
		return stagedPartFile{}, nil, err
	}

	srcRoot, err := fb.openBucketRoot(srcBucket.Name)
	if err != nil {
		return stagedPartFile{}, nil, err
	}
	defer func() { _ = srcRoot.Close() }()

	srcFile, openErr := openFiletreeCopySource(srcRoot, srcKey, copyStart)
	if openErr != nil {
		return stagedPartFile{}, nil, openErr
	}
	defer func() { _ = srcFile.Close() }()

	var existingCopyPartBytes int64
	if existingPart, pErr := selectPartOptional(ctx, upload.ID, in.PartNumber); pErr != nil {
		return stagedPartFile{}, nil, pErr
	} else if existingPart != nil {
		existingCopyPartBytes = existingPart.Size
	}

	res, err := fb.quota.Reserve(ctx, quota.ReserveRequest{
		BucketID:      dstBucket.ID,
		StorageType:   storage.StorageFiletree,
		ContentLength: copyLen,
		ExistingBytes: existingCopyPartBytes,
		IsNewObject:   false,
	}, fb.snapshotFn(dstBucket.ID))
	if err != nil {
		return stagedPartFile{}, nil, err
	}

	var partValidator *storage.ChecksumValidator
	if upload.ChecksumAlgorithm.Valid() {
		partValidator, err = storage.NewChecksumValidator(storage.ChecksumSpec{Algorithm: upload.ChecksumAlgorithm})
		if err != nil {
			res.Release()
			return stagedPartFile{}, nil, err
		}
	}

	staged, err := fb.stagePartToTemp(ctx, dstRoot, dstBucket.ID, in.UploadID, dstKey, in.PartNumber, copyLen, res.BoundedReader(io.LimitReader(srcFile, copyLen)), partValidator)
	if err != nil {
		res.Release()
		return stagedPartFile{}, nil, err
	}
	return staged, res, nil
}

func resolveFiletreeCopyPartRange(copyRange *storage.ByteRange, srcSize int64) (int64, int64, error) {
	if copyRange == nil {
		return 0, srcSize, nil
	}
	rr, err := copyRange.ResolveCopyRange(srcSize)
	if err != nil {
		return 0, 0, err
	}
	return rr.Start, rr.Length, nil
}

func openFiletreeCopySource(srcRoot *os.Root, srcKey string, copyStart int64) (*os.File, error) {
	srcFile, openErr := srcRoot.Open(srcKey)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return nil, storage.ErrCorruptedObject
		}
		return nil, mapFSError(openErr)
	}
	srcInfo, statErr := srcFile.Stat()
	if statErr != nil {
		_ = srcFile.Close()
		return nil, mapFSError(statErr)
	}
	if srcInfo.IsDir() {
		_ = srcFile.Close()
		return nil, storage.ErrConflict
	}
	if copyStart > 0 {
		if _, err := srcFile.Seek(copyStart, io.SeekStart); err != nil {
			_ = srcFile.Close()
			return nil, fmt.Errorf("seek copy source: %w", err)
		}
	}
	return srcFile, nil
}

type stagedPartFile struct {
	mpDirRel     string
	tmpRel       string
	writtenSize  int64
	md5Hex       string
	checksumVals storage.ChecksumValues
}

func (fb *FiletreeBackend) stagePartToTemp(
	ctx context.Context,
	root *os.Root,
	bucketID int64,
	uploadID, key string,
	partNumber int,
	expectedLen int64,
	src io.Reader,
	validator *storage.ChecksumValidator,
) (stagedPartFile, error) {
	if err := fb.ensureStaging(root); err != nil {
		return stagedPartFile{}, err
	}
	mpDirRel := path.Join(stagingDirName, "mp-"+uploadID)
	if err := root.MkdirAll(mpDirRel, layout.DirMode); err != nil {
		return stagedPartFile{}, mapFSError(err)
	}

	tmpRel := path.Join(mpDirRel, fmt.Sprintf("%d.%s.tmp", partNumber, uuid.NewString()))
	writtenSize, _, md5Hex, checksumVals, err := fb.writeStagedFile(root, tmpRel, src, validator)
	if err != nil {
		if _, uErr := selectUpload(ctx, bucketID, key, uploadID); errors.Is(uErr, storage.ErrNoSuchUpload) {
			return stagedPartFile{}, storage.ErrNoSuchUpload
		}
		return stagedPartFile{}, err
	}
	if expectedLen >= 0 && writtenSize != expectedLen {
		_ = root.Remove(tmpRel)
		return stagedPartFile{}, fmt.Errorf("%w: part size mismatch (got %d, want %d)", storage.ErrInvalidArgument, writtenSize, expectedLen)
	}
	return stagedPartFile{
		mpDirRel:     mpDirRel,
		tmpRel:       tmpRel,
		writtenSize:  writtenSize,
		md5Hex:       md5Hex,
		checksumVals: checksumVals,
	}, nil
}

func (fb *FiletreeBackend) commitStagedPart(
	ctx context.Context,
	root *os.Root,
	bucketID, uploadRowID int64,
	uploadID, key string,
	partNumber int,
	staged stagedPartFile,
	res *quota.Reservation,
) (storage.MultipartPart, error) {
	unlockUpload := fb.uploadLock.Lock(uploadID)
	defer unlockUpload()

	if _, uErr := selectUpload(ctx, bucketID, key, uploadID); uErr != nil {
		_ = root.Remove(staged.tmpRel)
		if errors.Is(uErr, storage.ErrNoSuchUpload) {
			_ = root.RemoveAll(staged.mpDirRel)
		}
		return storage.MultipartPart{}, uErr
	}

	partRel := path.Join(staged.mpDirRel, fmt.Sprintf("%d.part", partNumber))
	bakRel, err := fb.swapStagedPartFile(root, staged.mpDirRel, staged.tmpRel, partRel, partNumber)
	if err != nil {
		return storage.MultipartPart{}, err
	}

	var part storage.MultipartPart
	err = fb.quota.WriteGateCommitWithInFlight(ctx, fb.gate, res, bucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
		var txErr error
		part, txErr = upsertFiletreePartTx(txCtx, bucketID, uploadRowID, uploadID, key, partNumber, staged.writtenSize, staged.md5Hex, staged.checksumVals, otherInFlightBucketBytes)
		return txErr
	})
	if err != nil {
		rollbackStagedPartFile(root, staged.mpDirRel, partRel, bakRel, errors.Is(err, storage.ErrNoSuchUpload))
		return storage.MultipartPart{}, err
	}

	if bakRel != "" {
		_ = root.Remove(bakRel)
	}
	part.Checksum = staged.checksumVals
	return part, nil
}

func (fb *FiletreeBackend) swapStagedPartFile(root *os.Root, mpDirRel, tmpRel, partRel string, partNumber int) (string, error) {
	var bakRel string
	if _, statErr := root.Stat(partRel); statErr == nil {
		bakRel = path.Join(mpDirRel, fmt.Sprintf("%d.%s.bak", partNumber, uuid.NewString()))
		if err := root.Rename(partRel, bakRel); err != nil {
			_ = root.Remove(tmpRel)
			return "", mapFSError(err)
		}
	}
	if err := root.Rename(tmpRel, partRel); err != nil {
		if bakRel != "" {
			_ = root.Rename(bakRel, partRel)
		}
		_ = root.Remove(tmpRel)
		return "", mapFSError(err)
	}
	if !fb.devMode {
		if err := layout.SyncRootDir(root, mpDirRel); err != nil {
			rollbackStagedPartFile(root, mpDirRel, partRel, bakRel, false)
			return "", err
		}
	}
	return bakRel, nil
}

func rollbackStagedPartFile(root *os.Root, mpDirRel, partRel, bakRel string, uploadMissing bool) {
	if uploadMissing {
		_ = root.RemoveAll(mpDirRel)
		return
	}
	if bakRel != "" {
		_ = root.Rename(bakRel, partRel)
		return
	}
	_ = root.Remove(partRel)
}

func upsertFiletreePartTx(
	txCtx context.Context,
	bucketID, uploadRowID int64,
	uploadID, key string,
	partNumber int,
	writtenSize int64,
	md5Hex string,
	checksumVals storage.ChecksumValues,
	otherInFlightBucketBytes int64,
) (storage.MultipartPart, error) {
	curBucket, bErr := selectBucketByID(txCtx, bucketID)
	if bErr != nil {
		return storage.MultipartPart{}, bErr
	}
	curUpload, uErr := selectUpload(txCtx, bucketID, key, uploadID)
	if uErr != nil {
		return storage.MultipartPart{}, uErr
	}

	var persistedPartCS *string
	if curUpload.ChecksumAlgorithm.Valid() && checksumVals.Algorithm == curUpload.ChecksumAlgorithm {
		persistedPartCS = sqlitecommon.OptionalStringPtr(checksumVals.Value)
	}

	existingPart, pErr := selectPartOptional(txCtx, uploadRowID, partNumber)
	if pErr != nil {
		return storage.MultipartPart{}, pErr
	}

	now := nowUTC(txCtx)
	var oldPartSize int64
	if existingPart != nil {
		oldPartSize = existingPart.Size
	}
	if curBucket.MaxBytes > 0 && curBucket.LogicalBytes+otherInFlightBucketBytes-oldPartSize+writtenSize > curBucket.MaxBytes {
		return storage.MultipartPart{}, storage.ErrQuotaExceeded
	}
	if existingPart != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE multipart_parts
			SET size = ?, etag = ?, blob_id = NULL, blob_offset = 0, checksum_value = ?, updated_at = ?
			WHERE id = ?`,
			writtenSize, md5Hex, persistedPartCS, now, existingPart.ID,
		); err != nil {
			return storage.MultipartPart{}, err
		}
	} else {
		if _, err := db.SelectOne[int64](txCtx, `
			INSERT INTO multipart_parts (
				multipart_upload_id, part_number, size, etag,
				blob_id, blob_offset, checksum_value, created_at, updated_at
			) VALUES (?, ?, ?, ?, NULL, 0, ?, ?, ?)
			RETURNING id`,
			uploadRowID, partNumber, writtenSize, md5Hex, persistedPartCS, now, now,
		); err != nil {
			return storage.MultipartPart{}, err
		}
	}

	deltaStaged := writtenSize - oldPartSize
	if _, err := db.Exec(txCtx, `
		UPDATE multipart_uploads
		SET staged_bytes = staged_bytes + ?, updated_at = ?
		WHERE id = ?`,
		deltaStaged, now, uploadRowID,
	); err != nil {
		return storage.MultipartPart{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, updated_at = ?
		WHERE id = ?`,
		deltaStaged, now, bucketID,
	); err != nil {
		return storage.MultipartPart{}, err
	}

	return selectPart(txCtx, uploadRowID, partNumber)
}
