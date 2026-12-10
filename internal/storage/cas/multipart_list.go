package cas

import (
	"context"
	"strings"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
)

// ListMultipartUploads lists active multipart uploads ordered by (key COLLATE BINARY, upload_id)
// with optional Prefix and Delimiter CommonPrefix grouping.
func (b *Backend) ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error) {
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	maxUploads, err := resolveListLimit(in.MaxUploads)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	out := storage.ListMultipartUploadsOutput{
		Bucket:         in.Bucket,
		Prefix:         in.Prefix,
		Delimiter:      in.Delimiter,
		KeyMarker:      in.KeyMarker,
		UploadIDMarker: in.UploadIDMarker,
		MaxUploads:     maxUploads,
	}
	if maxUploads == 0 {
		return out, nil
	}

	if in.Delimiter == "" {
		return listMultipartUploadsFlat(ctx, bucket, in, maxUploads, out)
	}
	return listMultipartUploadsDelimited(ctx, bucket, in, maxUploads, out)
}

func listMultipartUploadsFlat(
	ctx context.Context,
	bucket storage.Bucket,
	in storage.ListMultipartUploadsInput,
	maxUploads int,
	out storage.ListMultipartUploadsOutput,
) (storage.ListMultipartUploadsOutput, error) {
	rows, err := selectMultipartUploadListBatch(ctx, bucket.ID, in.Prefix, in.KeyMarker, in.UploadIDMarker, maxUploads+1, in.IncludeExpired)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}
	if len(rows) > maxUploads {
		out.IsTruncated = true
		rows = rows[:maxUploads]
	}
	out.Uploads = make([]storage.MultipartUpload, 0, len(rows))
	for _, row := range rows {
		up, convErr := row.toStorageUpload(bucket.Name)
		if convErr != nil {
			return storage.ListMultipartUploadsOutput{}, convErr
		}
		out.Uploads = append(out.Uploads, up)
	}
	if out.IsTruncated && len(out.Uploads) > 0 {
		last := out.Uploads[len(out.Uploads)-1]
		out.NextKeyMarker = last.Key
		out.NextUploadIDMarker = last.UploadID
	}
	return out, nil
}

type casUploadListAcc struct {
	bucketName    string
	prefix        string
	delimiter     string
	maxUploads    int
	out           *storage.ListMultipartUploadsOutput
	slotCount     int
	activeCP      string
	lastKey       string
	lastUploadID  string
	lastWasPrefix bool
}

func (a *casUploadListAcc) truncate() {
	a.out.IsTruncated = true
	a.out.NextKeyMarker = a.lastKey
	if !a.lastWasPrefix {
		a.out.NextUploadIDMarker = a.lastUploadID
	}
}

func (a *casUploadListAcc) add(row multipartUploadRow) (truncated bool, err error) {
	rest := strings.TrimPrefix(row.Key, a.prefix)
	if idx := strings.Index(rest, a.delimiter); idx >= 0 {
		cp := a.prefix + rest[:idx+len(a.delimiter)]
		if cp == a.activeCP {
			a.lastKey = row.Key
			a.lastUploadID = row.UploadID
			a.lastWasPrefix = true
			return false, nil
		}
		if a.slotCount >= a.maxUploads {
			a.truncate()
			return true, nil
		}
		a.activeCP = cp
		a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
		a.slotCount++
		a.lastKey = row.Key
		a.lastUploadID = row.UploadID
		a.lastWasPrefix = true
		return false, nil
	}

	a.activeCP = ""
	if a.slotCount >= a.maxUploads {
		a.truncate()
		return true, nil
	}
	up, convErr := row.toStorageUpload(a.bucketName)
	if convErr != nil {
		return false, convErr
	}
	a.out.Uploads = append(a.out.Uploads, up)
	a.slotCount++
	a.lastKey = row.Key
	a.lastUploadID = row.UploadID
	a.lastWasPrefix = false
	return false, nil
}

func listMultipartUploadsDelimited(
	ctx context.Context,
	bucket storage.Bucket,
	in storage.ListMultipartUploadsInput,
	maxUploads int,
	out storage.ListMultipartUploadsOutput,
) (storage.ListMultipartUploadsOutput, error) {
	batchLimit := min(max(maxUploads*2, 256), maxListLimit)
	acc := &casUploadListAcc{
		bucketName: bucket.Name,
		prefix:     in.Prefix,
		delimiter:  in.Delimiter,
		maxUploads: maxUploads,
		out:        &out,
	}
	keyMarker := in.KeyMarker
	uploadIDMarker := in.UploadIDMarker

	for {
		rows, err := selectMultipartUploadListBatch(ctx, bucket.ID, in.Prefix, keyMarker, uploadIDMarker, batchLimit, in.IncludeExpired)
		if err != nil {
			return storage.ListMultipartUploadsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			truncated, addErr := acc.add(row)
			if addErr != nil {
				return storage.ListMultipartUploadsOutput{}, addErr
			}
			if truncated {
				return out, nil
			}
		}

		if len(rows) < batchLimit {
			break
		}
		lastRow := rows[len(rows)-1]
		keyMarker = lastRow.Key
		uploadIDMarker = lastRow.UploadID
	}

	return out, nil
}

// ListParts returns uploaded parts for an active multipart upload ordered by part_number ASC.
func (b *Backend) ListParts(ctx context.Context, in storage.ListPartsInput) (storage.ListPartsOutput, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ListPartsOutput{}, err
	}

	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	upload, err := selectMultipartUploadRequired(ctx, bucket.ID, in.Key, in.UploadID, bucket.Name)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	maxParts, err := resolveListLimit(in.MaxParts)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	out := storage.ListPartsOutput{
		Bucket:            in.Bucket,
		Key:               in.Key,
		UploadID:          in.UploadID,
		ChecksumAlgorithm: upload.ChecksumAlgorithm,
		ChecksumType:      upload.ChecksumType,
		PartNumberMarker:  in.PartNumberMarker,
		MaxParts:          maxParts,
	}
	if maxParts == 0 {
		return out, nil
	}

	rows, err := db.Select[multipartPartRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?
	`, upload.ID, in.PartNumberMarker, maxParts+1)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	if len(rows) > maxParts {
		out.IsTruncated = true
		rows = rows[:maxParts]
	}

	out.Parts = make([]storage.MultipartPart, 0, len(rows))
	for _, r := range rows {
		p := r.toStoragePart()
		if upload.ChecksumAlgorithm.Valid() && p.Checksum.Value != "" {
			p.Checksum.Algorithm = upload.ChecksumAlgorithm
		}
		out.Parts = append(out.Parts, p)
	}
	if out.IsTruncated && len(out.Parts) > 0 {
		out.NextPartNumberMarker = out.Parts[len(out.Parts)-1].PartNumber
	}
	return out, nil
}
