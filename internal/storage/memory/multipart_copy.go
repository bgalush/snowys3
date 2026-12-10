package memory

import (
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

// UploadPartCopy creates a multipart part by slicing and refcounting existing memSegments zero-copy.
func (b *Backend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if err := ctx.Err(); err != nil {
		return storage.MultipartPart{}, err
	}
	if err := validateKey(in.SourceKey); err != nil {
		return storage.MultipartPart{}, err
	}
	if err := validateKey(in.DestKey); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return storage.MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return storage.MultipartPart{}, storage.ErrInvalidRange
	}

	if _, err := b.ensureBucket(ctx, in.SourceBucket); err != nil {
		return storage.MultipartPart{}, err
	}
	if in.DestBucket != in.SourceBucket {
		if _, err := b.ensureBucket(ctx, in.DestBucket); err != nil {
			return storage.MultipartPart{}, err
		}
	}

	var (
		committed  storage.MultipartPart
		mustStream bool
	)
	err := b.qm.Commit(ctx, nil, func(context.Context) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		var txErr error
		committed, mustStream, txErr = b.uploadPartCopyZeroCopyLocked(ctx, in)
		return txErr
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if mustStream {
		return b.uploadPartCopyStreaming(ctx, in)
	}
	return committed, nil
}

func (b *Backend) uploadPartCopyZeroCopyLocked(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, bool, error) {
	srcBucket, srcOK := b.buckets[in.SourceBucket]
	if !srcOK || srcBucket.deleting {
		return storage.MultipartPart{}, false, storage.ErrNoSuchBucket
	}
	dstBucket, dstOK := b.buckets[in.DestBucket]
	if !dstOK || dstBucket.deleting {
		return storage.MultipartPart{}, false, storage.ErrNoSuchBucket
	}

	up, upErr := lookupActiveUploadLocked(dstBucket, in.UploadID, in.DestKey, nowUTC(ctx))
	if upErr != nil {
		return storage.MultipartPart{}, false, upErr
	}
	if err := storage.ValidateUploadPartSSECustomer(up.upload.SSECustomerAlgorithm, up.upload.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, false, err
	}

	srcObj, err := lookupMemObjectForReadLocked(srcBucket, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.MultipartPart{}, false, err
	}
	if err := b.validateObjectReadSSE(srcObj, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, false, err
	}
	if !canMemZeroCopySSE(memObjectSSEMode(srcObj.obj), memUploadSSEMode(up.upload)) {
		return storage.MultipartPart{}, true, nil
	}
	if err := storage.EvaluatePreconditions(&srcObj.obj, in.SourcePreconditions, true); err != nil {
		return storage.MultipartPart{}, false, err
	}

	rangeStart, rangeLen, err := resolveMemCopyPartRange(in.CopySourceRange, srcObj.obj.Size)
	if err != nil {
		return storage.MultipartPart{}, false, err
	}

	oldPart, hadPart := up.parts[in.PartNumber]
	var oldPartSize int64
	if hadPart {
		oldPartSize = oldPart.part.Size
	}
	if dstBucket.bucket.MaxBytes > 0 && dstBucket.bucket.LogicalBytes-oldPartSize+rangeLen > dstBucket.bucket.MaxBytes {
		return storage.MultipartPart{}, false, storage.ErrQuotaExceeded
	}

	partSegs := b.cloneCopyPartSegmentsLocked(srcObj, rangeStart, rangeLen)

	etag, etagErr := b.computeCopyPartETag(srcObj.obj.ETag, in.CopySourceRange != nil, partSegs)
	if etagErr != nil {
		b.releaseSegmentsLocked(partSegs)
		return storage.MultipartPart{}, false, etagErr
	}
	partCS, csErr := b.resolveMemCopyPartChecksum(up.upload.ChecksumAlgorithm, srcObj, in.CopySourceRange != nil, partSegs)
	if csErr != nil {
		b.releaseSegmentsLocked(partSegs)
		return storage.MultipartPart{}, false, csErr
	}

	if hadPart {
		b.releaseSegmentsLocked(oldPart.segments)
	}

	now := time.Now().UTC()
	b.nextPartID++
	part := storage.MultipartPart{
		ID:                   b.nextPartID,
		MultipartUploadID:    up.upload.ID,
		PartNumber:           in.PartNumber,
		Size:                 rangeLen,
		ETag:                 etag,
		Checksum:             partCS,
		SSEAlgorithm:         up.upload.SSEAlgorithm,
		SSECustomerAlgorithm: up.upload.SSECustomerAlgorithm,
		SSECustomerKeyMD5:    up.upload.SSECustomerKeyMD5,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	up.parts[in.PartNumber] = &memPart{
		part:     part,
		segments: partSegs,
	}
	up.upload.StagedBytes = up.upload.StagedBytes - oldPartSize + rangeLen
	up.upload.UpdatedAt = now
	dstBucket.bucket.LogicalBytes = dstBucket.bucket.LogicalBytes - oldPartSize + rangeLen
	if srcBucket.bucket.VersioningStatus != storage.VersioningUnversioned {
		part.CopySourceVersionID = srcObj.obj.VersionID
	}
	return part, false, nil
}

func resolveMemCopyPartRange(r *storage.ByteRange, srcSize int64) (int64, int64, error) {
	if r == nil {
		return 0, srcSize, nil
	}
	resolved, err := r.ResolveCopyRange(srcSize)
	if err != nil {
		return 0, 0, err
	}
	return resolved.Start, resolved.Length, nil
}

func (b *Backend) cloneCopyPartSegmentsLocked(srcObj *memObject, rangeStart, rangeLen int64) []memSegment {
	if srcObj.obj.Size == 0 {
		emptyBlob := b.acquireBlobLocked(storage.EmptySHA256, nil, 0)
		return []memSegment{{blob: emptyBlob, blobOffset: 0, size: 0}}
	}
	partSegs := sliceSegments(srcObj.segments, rangeStart, rangeLen)
	for _, seg := range partSegs {
		seg.blob.refCount++
	}
	return partSegs
}

func (b *Backend) uploadPartCopyStreaming(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	srcBucket, err := b.GetBucket(ctx, in.SourceBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	getOut, err := b.GetObject(ctx, storage.GetObjectInput{
		Bucket:               in.SourceBucket,
		Key:                  in.SourceKey,
		VersionID:            in.SourceVersionID,
		Range:                in.CopySourceRange,
		Preconditions:        in.SourcePreconditions,
		SSECustomerAlgorithm: in.CopySourceSSECustomerAlgorithm,
		SSECustomerKey:       in.CopySourceSSECustomerKey,
		SSECustomerKeyMD5:    in.CopySourceSSECustomerKeyMD5,
	})
	if err != nil {
		if errors.Is(err, storage.ErrNotModified) {
			return storage.MultipartPart{}, storage.ErrPreconditionFailed
		}
		return storage.MultipartPart{}, err
	}
	if getOut.Body != nil {
		defer func() { _ = getOut.Body.Close() }()
	}
	if in.CopySourceRange != nil {
		if _, err := in.CopySourceRange.ResolveCopyRange(getOut.Object.Size); err != nil {
			return storage.MultipartPart{}, err
		}
	}
	contentLen := getOut.Object.Size
	if getOut.ContentRange != nil {
		contentLen = getOut.ContentRange.Length
	}
	part, err := b.UploadPart(ctx, storage.UploadPartInput{
		Bucket:               in.DestBucket,
		Key:                  in.DestKey,
		UploadID:             in.UploadID,
		PartNumber:           in.PartNumber,
		ContentLength:        contentLen,
		Body:                 getOut.Body,
		SSECustomerAlgorithm: in.SSECustomerAlgorithm,
		SSECustomerKey:       in.SSECustomerKey,
		SSECustomerKeyMD5:    in.SSECustomerKeyMD5,
	})
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		part.CopySourceVersionID = getOut.Object.VersionID
	}
	return part, nil
}

func (b *Backend) computeCopyPartETag(srcETag string, hasRange bool, segs []memSegment) (string, error) {
	if !hasRange && !strings.Contains(srcETag, "-") {
		return storage.NormalizeETag(srcETag), nil
	}
	h := md5.New() // #nosec G401 -- S3 UploadPartCopy ETag requires MD5 of copied payload
	rc := b.newMemReader(segs, nil)
	defer func() { _ = rc.Close() }()
	if _, err := io.Copy(h, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (b *Backend) resolveMemCopyPartChecksum(
	uploadAlg storage.ChecksumAlgorithm,
	srcObj *memObject,
	hasRange bool,
	partSegs []memSegment,
) (storage.ChecksumValues, error) {
	if !uploadAlg.Valid() {
		return storage.ChecksumValues{}, nil
	}
	if !hasRange &&
		srcObj.obj.Checksum.Algorithm == uploadAlg &&
		srcObj.obj.Checksum.Type == storage.ChecksumTypeFullObject &&
		srcObj.obj.Checksum.Value != "" {
		return storage.ChecksumValues{
			Algorithm: uploadAlg,
			Value:     srcObj.obj.Checksum.Value,
		}, nil
	}
	csVal, err := b.computeSegmentsChecksum(uploadAlg, partSegs)
	if err != nil {
		return storage.ChecksumValues{}, err
	}
	return storage.ChecksumValues{
		Algorithm: uploadAlg,
		Value:     csVal,
	}, nil
}
