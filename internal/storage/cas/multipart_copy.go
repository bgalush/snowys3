package cas

import (
	"context"
	"crypto/md5" // #nosec G501 -- S3 ETag specification requires MD5
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

type preparedCopyPart struct {
	dstBucketID     int64
	snapSrcObj      storage.Object
	rangeStart      int64
	rangeLen        int64
	partETag        string
	partChecksumAlg storage.ChecksumAlgorithm
	partChecksumVal string
}

type copyPartResult struct {
	part     storage.MultipartPart
	oldBlobs []blobRef
}

type slicedPartSeg struct {
	blobID     int64
	blobOffset int64
	size       int64
}

var errCopySourceChanged = errors.New("copy source object changed concurrently")

// UploadPartCopy performs zero-copy segment slicing from a `cas` source object into a `cas`
// multipart upload part without copying payload bytes on disk. When slicing a range or
// copying from a multipart source, the exact payload MD5 ETag is computed outside the SQLite
// write transaction via lock-free OpenRange reads.
func (b *Backend) UploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput) (storage.MultipartPart, error) {
	if err := validateUploadPartCopyInput(in); err != nil {
		return storage.MultipartPart{}, err
	}

	srcBucketInit, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	dstBucketInit, err := selectCASBucketByName(ctx, in.DestBucket)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	uploadInit, err := selectMultipartUploadRequired(ctx, dstBucketInit.ID, in.DestKey, in.UploadID, dstBucketInit.Name)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if err := storage.ValidateUploadPartSSECustomer(uploadInit.SSECustomerAlgorithm, uploadInit.SSECustomerKeyMD5, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	srcObjInit, err := selectObjectForRead(ctx, srcBucketInit.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return storage.MultipartPart{}, err
	}
	if err := b.validateObjectReadSSE(ctx, srcObjInit, in.CopySourceSSECustomerAlgorithm, in.CopySourceSSECustomerKey, in.CopySourceSSECustomerKeyMD5); err != nil {
		return storage.MultipartPart{}, err
	}
	if !canZeroCopySSE(objectSSEMode(srcObjInit), uploadSSEMode(uploadInit)) {
		return b.uploadPartCopyStreaming(ctx, in, srcBucketInit)
	}

	const maxCopyAttempts = 3

	var res copyPartResult
	for attempt := range maxCopyAttempts {
		prep, retry, err := b.prepareUploadPartCopy(ctx, in, attempt+1 < maxCopyAttempts)
		if err != nil {
			if errors.Is(err, errCopyMustStream) {
				return b.uploadPartCopyStreaming(ctx, in, srcBucketInit)
			}
			return storage.MultipartPart{}, err
		}
		if retry {
			continue
		}

		commitErr := b.quota.WriteGateCommitWithInFlight(ctx, b.gate, nil, prep.dstBucketID, func(txCtx context.Context, otherInFlightBucketBytes int64) error {
			var txErr error
			res, txErr = commitUploadPartCopyTx(txCtx, in, prep, otherInFlightBucketBytes)
			return txErr
		})
		if errors.Is(commitErr, errCopySourceChanged) {
			if attempt+1 < maxCopyAttempts {
				continue
			}
			return storage.MultipartPart{}, storage.ErrConflict
		}
		if errors.Is(commitErr, errCopyMustStream) {
			return b.uploadPartCopyStreaming(ctx, in, srcBucketInit)
		}
		if commitErr != nil {
			return storage.MultipartPart{}, commitErr
		}
		break
	}

	if len(res.oldBlobs) > 0 {
		if err := b.eagerUnlinkBlobs(context.WithoutCancel(ctx), res.oldBlobs); err != nil {
			return storage.MultipartPart{}, err
		}
	}
	return res.part, nil
}

func (b *Backend) uploadPartCopyStreaming(ctx context.Context, in storage.UploadPartCopyInput, srcBucket storage.Bucket) (storage.MultipartPart, error) {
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

func validateUploadPartCopyInput(in storage.UploadPartCopyInput) error {
	if err := validateCASKey(in.SourceKey); err != nil {
		return err
	}
	if err := validateCASKey(in.DestKey); err != nil {
		return err
	}
	if in.PartNumber < 1 || in.PartNumber > storage.MaxMultipartPartNumber {
		return fmt.Errorf("%w: part number %d must be between 1 and %d", storage.ErrInvalidPart, in.PartNumber, storage.MaxMultipartPartNumber)
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return storage.ErrInvalidRange
	}
	return nil
}

func (b *Backend) prepareUploadPartCopy(ctx context.Context, in storage.UploadPartCopyInput, canRetry bool) (preparedCopyPart, bool, error) {
	srcBucketInit, err := selectCASBucketByName(ctx, in.SourceBucket)
	if err != nil {
		return preparedCopyPart{}, false, err
	}
	dstBucketInit, err := selectCASBucketByName(ctx, in.DestBucket)
	if err != nil {
		return preparedCopyPart{}, false, err
	}
	upload, err := selectMultipartUploadRequired(ctx, dstBucketInit.ID, in.DestKey, in.UploadID, dstBucketInit.Name)
	if err != nil {
		return preparedCopyPart{}, false, err
	}

	snapSrcObj, err := selectObjectForRead(ctx, srcBucketInit.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return preparedCopyPart{}, false, err
	}
	if snapSrcObj.CorruptedAt != nil {
		return preparedCopyPart{}, false, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&snapSrcObj, in.SourcePreconditions, true); err != nil {
		return preparedCopyPart{}, false, err
	}

	rangeStart, rangeLen, err := resolveCopyPartRange(in.CopySourceRange, snapSrcObj.Size)
	if err != nil {
		return preparedCopyPart{}, false, err
	}

	partETag, partChecksumVal, retry, err := b.resolveCopyPartDigests(ctx, srcBucketInit.ID, in, snapSrcObj, upload.ChecksumAlgorithm, rangeStart, rangeLen, canRetry)
	if err != nil || retry {
		return preparedCopyPart{}, retry, err
	}

	return preparedCopyPart{
		dstBucketID:     dstBucketInit.ID,
		snapSrcObj:      snapSrcObj,
		rangeStart:      rangeStart,
		rangeLen:        rangeLen,
		partETag:        partETag,
		partChecksumAlg: upload.ChecksumAlgorithm,
		partChecksumVal: partChecksumVal,
	}, false, nil
}

func resolveCopyPartRange(copyRange *storage.ByteRange, objSize int64) (int64, int64, error) {
	if copyRange == nil {
		return 0, objSize, nil
	}
	resolved, err := copyRange.ResolveCopyRange(objSize)
	if err != nil {
		return 0, 0, err
	}
	return resolved.Start, resolved.Length, nil
}

func (b *Backend) resolveCopyPartDigests(
	ctx context.Context,
	srcBucketID int64,
	in storage.UploadPartCopyInput,
	snapSrcObj storage.Object,
	checksumAlg storage.ChecksumAlgorithm,
	rangeStart, rangeLen int64,
	canRetry bool,
) (string, string, bool, error) {
	if rangeLen == 0 {
		var csVal string
		if checksumAlg.Valid() {
			var err error
			csVal, err = storage.ComputeChecksumBase64(checksumAlg, nil)
			if err != nil {
				return "", "", false, err
			}
		}
		return storage.EmptyMD5, csVal, false, nil
	}

	var partETag string
	needMD5 := true
	if !strings.Contains(snapSrcObj.ETag, "-") && in.CopySourceRange == nil {
		partETag = storage.NormalizeETag(snapSrcObj.ETag)
		needMD5 = false
	}

	var partCS string
	needCS := checksumAlg.Valid()
	if needCS && in.CopySourceRange == nil &&
		snapSrcObj.Checksum.Algorithm == checksumAlg &&
		snapSrcObj.Checksum.Type == storage.ChecksumTypeFullObject &&
		snapSrcObj.Checksum.Value != "" {
		partCS = snapSrcObj.Checksum.Value
		needCS = false
	}

	if !needMD5 && !needCS {
		return partETag, partCS, false, nil
	}

	snapSegs, err := selectObjectSegmentsWithBlobs(ctx, snapSrcObj.ID)
	if err != nil {
		return "", "", false, err
	}
	slices := sliceSegmentsForRange(snapSegs, rangeStart, rangeLen)
	for _, sl := range slices {
		if sl.blob.CorruptedAt != nil {
			return "", "", false, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
		}
	}
	algToHash := storage.ChecksumNone
	if needCS {
		algToHash = checksumAlg
	}
	computedMD5, computedCS, err := b.computeSegmentSlicesHashes(ctx, slices, needMD5, algToHash)
	if err != nil {
		if canRetry && errors.Is(err, storage.ErrCorruptedObject) {
			curObj, checkErr := selectObjectForRead(ctx, srcBucketID, in.SourceKey, in.SourceVersionID)
			if checkErr != nil || curObj.ID != snapSrcObj.ID {
				return "", "", true, nil
			}
		}
		return "", "", false, err
	}
	if needMD5 {
		partETag = computedMD5
	}
	if needCS {
		partCS = computedCS
	}
	return partETag, partCS, false, nil
}

func buildCopyPartSegments(srcSegs []segmentWithBlob, sourceKey string, rangeStart, rangeLen int64) ([]slicedPartSeg, map[int64]struct{}, error) {
	var newSegs []slicedPartSeg
	if rangeLen == 0 {
		if len(srcSegs) == 0 {
			return nil, nil, fmt.Errorf("%w: source object %q has no segments", storage.ErrCorruptedObject, sourceKey)
		}
		if srcSegs[0].Blob.CorruptedAt != nil {
			return nil, nil, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, srcSegs[0].Blob.SHA256)
		}
		newSegs = []slicedPartSeg{{blobID: srcSegs[0].BlobID, blobOffset: 0, size: 0}}
	} else {
		slices := sliceSegmentsForRange(srcSegs, rangeStart, rangeLen)
		newSegs = make([]slicedPartSeg, 0, len(slices))
		for _, sl := range slices {
			if sl.blob.CorruptedAt != nil {
				return nil, nil, fmt.Errorf("%w: source blob %s is flagged corrupted", storage.ErrCorruptedObject, sl.blob.SHA256)
			}
			newSegs = append(newSegs, slicedPartSeg{
				blobID:     sl.blob.ID,
				blobOffset: sl.blobOffset,
				size:       sl.length,
			})
		}
	}

	keepIDs := make(map[int64]struct{}, len(newSegs))
	for _, s := range newSegs {
		keepIDs[s.blobID] = struct{}{}
	}
	return newSegs, keepIDs, nil
}

func commitUploadPartCopyTx(
	txCtx context.Context,
	in storage.UploadPartCopyInput,
	prep preparedCopyPart,
	otherInFlightBucketBytes int64,
) (copyPartResult, error) {
	srcBucket, err := selectCASBucketByName(txCtx, in.SourceBucket)
	if err != nil {
		return copyPartResult{}, err
	}
	dstBucket, err := selectCASBucketByName(txCtx, in.DestBucket)
	if err != nil {
		return copyPartResult{}, err
	}

	upload, err := selectMultipartUploadRequired(txCtx, dstBucket.ID, in.DestKey, in.UploadID, dstBucket.Name)
	if err != nil {
		return copyPartResult{}, err
	}

	srcObj, err := selectObjectForRead(txCtx, srcBucket.ID, in.SourceKey, in.SourceVersionID)
	if err != nil {
		return copyPartResult{}, err
	}
	if srcObj.ID != prep.snapSrcObj.ID || srcObj.ETag != prep.snapSrcObj.ETag || srcObj.Size != prep.snapSrcObj.Size {
		return copyPartResult{}, errCopySourceChanged
	}
	if !canZeroCopySSE(objectSSEMode(srcObj), uploadSSEMode(upload)) {
		return copyPartResult{}, errCopyMustStream
	}
	if srcObj.CorruptedAt != nil {
		return copyPartResult{}, fmt.Errorf("%w: source object %q is flagged corrupted", storage.ErrCorruptedObject, in.SourceKey)
	}
	if err := storage.EvaluatePreconditions(&srcObj, in.SourcePreconditions, true); err != nil {
		return copyPartResult{}, err
	}

	srcSegs, err := selectObjectSegmentsWithBlobs(txCtx, srcObj.ID)
	if err != nil {
		return copyPartResult{}, err
	}
	newSegs, keepIDs, err := buildCopyPartSegments(srcSegs, in.SourceKey, prep.rangeStart, prep.rangeLen)
	if err != nil {
		return copyPartResult{}, err
	}

	existingPart, err := selectMultipartPartOptional(txCtx, upload.ID, in.PartNumber)
	if err != nil {
		return copyPartResult{}, err
	}
	var oldPartSize int64
	var oldBlobs []blobRef
	if existingPart != nil {
		oldPartSize = existingPart.Size
		refs, err := selectPartBlobRefs(txCtx, existingPart.ID, existingPart.BlobID)
		if err != nil {
			return copyPartResult{}, err
		}
		oldBlobs = filterBlobRefsExcludingIDs(refs, keepIDs)
	}

	if dstBucket.MaxBytes > 0 && dstBucket.LogicalBytes+otherInFlightBucketBytes-oldPartSize+prep.rangeLen > dstBucket.MaxBytes {
		return copyPartResult{}, storage.ErrQuotaExceeded
	}

	var partBlobID *int64
	var partBlobOffset int64
	if len(newSegs) == 1 {
		id := newSegs[0].blobID
		partBlobID = &id
		partBlobOffset = newSegs[0].blobOffset
	}

	now := date.Now(txCtx).UTC()
	var persistedPartCS *string
	if upload.ChecksumAlgorithm.Valid() {
		persistedPartCS = sqlitecommon.OptionalStringPtr(prep.partChecksumVal)
	}
	var partID int64
	if existingPart != nil {
		if _, err := db.Exec(txCtx, `
			UPDATE multipart_parts
			SET size = ?, etag = ?, blob_id = ?, blob_offset = ?, checksum_value = ?, updated_at = ?
			WHERE id = ?
		`, prep.rangeLen, prep.partETag, partBlobID, partBlobOffset, persistedPartCS, now, existingPart.ID); err != nil {
			return copyPartResult{}, err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM multipart_part_segments WHERE multipart_part_id = ?", existingPart.ID); err != nil {
			return copyPartResult{}, err
		}
		partID = existingPart.ID
	} else {
		partID, err = db.Table("multipart_parts").InsertGetID(txCtx, db.Values{
			"multipart_upload_id": upload.ID,
			"part_number":         in.PartNumber,
			"size":                prep.rangeLen,
			"etag":                prep.partETag,
			"blob_id":             partBlobID,
			"blob_offset":         partBlobOffset,
			"checksum_value":      persistedPartCS,
			"created_at":          now,
			"updated_at":          now,
		})
		if err != nil {
			return copyPartResult{}, err
		}
	}

	segRows := make([]db.Values, 0, len(newSegs))
	for seq, s := range newSegs {
		segRows = append(segRows, db.Values{
			"multipart_part_id": partID,
			"seq":               seq,
			"blob_offset":       s.blobOffset,
			"size":              s.size,
			"blob_id":           s.blobID,
		})
	}
	if err := insertMultipartPartSegmentsBatched(txCtx, segRows); err != nil {
		return copyPartResult{}, err
	}

	deltaBytes := prep.rangeLen - oldPartSize
	if _, err := db.Exec(txCtx, `
		UPDATE multipart_uploads
		SET staged_bytes = staged_bytes + ?, updated_at = ?
		WHERE id = ?
	`, deltaBytes, now, upload.ID); err != nil {
		return copyPartResult{}, err
	}
	if _, err := db.Exec(txCtx, `
		UPDATE buckets
		SET logical_bytes = logical_bytes + ?, updated_at = ?
		WHERE id = ?
	`, deltaBytes, now, dstBucket.ID); err != nil {
		return copyPartResult{}, err
	}

	outPart, err := selectMultipartPartByID(txCtx, partID)
	if err != nil {
		return copyPartResult{}, err
	}
	if upload.ChecksumAlgorithm.Valid() && outPart.Checksum.Value != "" {
		outPart.Checksum.Algorithm = upload.ChecksumAlgorithm
	}
	if srcBucket.VersioningStatus != storage.VersioningUnversioned {
		outPart.CopySourceVersionID = srcObj.VersionID
	}
	outPart.SSEAlgorithm = upload.SSEAlgorithm
	outPart.SSECustomerAlgorithm = upload.SSECustomerAlgorithm
	outPart.SSECustomerKeyMD5 = upload.SSECustomerKeyMD5
	return copyPartResult{part: outPart, oldBlobs: oldBlobs}, nil
}

func (b *Backend) computeSegmentSlicesHashes(ctx context.Context, slices []segmentSlice, needMD5 bool, alg storage.ChecksumAlgorithm) (string, string, error) {
	pinned, err := b.pinAndVerifySlices(ctx, slices)
	if err != nil {
		return "", "", err
	}
	defer b.unpinBlobs(ctx, pinned)

	var (
		writers []io.Writer
		md5H    hash.Hash
		csH     hash.Hash
	)
	if needMD5 {
		md5H = md5.New() // #nosec G401 -- S3 UploadPartCopy ETag requires MD5 of copied payload
		writers = append(writers, md5H)
	}
	if alg.Valid() {
		csH, err = storage.NewChecksumHash(alg)
		if err != nil {
			return "", "", err
		}
		writers = append(writers, csH)
	}
	mw := io.MultiWriter(writers...)

	for _, sl := range slices {
		if sl.length == 0 {
			continue
		}
		rc, err := b.OpenRange(ctx, sl.blob, sl.blobOffset, sl.length)
		if err != nil {
			return "", "", err
		}
		_, copyErr := io.Copy(mw, rc)
		closeErr := rc.Close()
		if copyErr != nil {
			return "", "", copyErr
		}
		if closeErr != nil {
			return "", "", closeErr
		}
	}

	var md5Hex, csB64 string
	if md5H != nil {
		md5Hex = hex.EncodeToString(md5H.Sum(nil))
	}
	if csH != nil {
		csB64 = base64.StdEncoding.EncodeToString(csH.Sum(nil))
	}
	return md5Hex, csB64, nil
}
