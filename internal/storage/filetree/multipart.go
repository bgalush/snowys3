package filetree

import (
	"context"
	"errors"
	"maps"
	"path"
	"strings"

	"github.com/google/uuid"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

func (fb *FiletreeBackend) CreateMultipartUpload(ctx context.Context, in storage.CreateMultipartUploadInput) (storage.MultipartUpload, error) {
	if storage.HasAnySSEWriteParams(in.SSEAlgorithm, in.SSECustomerAlgorithm, in.SSECustomerKey, in.SSECustomerKeyMD5) {
		return storage.MultipartUpload{}, errFiletreeSSENotSupported()
	}
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	checksumAlg, err := storage.ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWriteObjectLockSyntax(in.Retention, in.LegalHold); err != nil {
		return storage.MultipartUpload{}, err
	}
	checksumType, err := storage.ValidateMultipartChecksumConfig(checksumAlg, in.ChecksumType)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	contentType := storage.NormalizeContentType(in.ContentType)
	userMeta, err := storage.NormalizeAndValidateUserMetadata(in.UserMetadata)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	metaJSON, err := sqlitecommon.EncodeUserMetadata(userMeta)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateObjectTags(in.Tags); err != nil {
		return storage.MultipartUpload{}, err
	}
	tagsJSON, err := storage.EncodeTagsJSON(in.Tags)
	if err != nil {
		return storage.MultipartUpload{}, err
	}

	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := storage.ValidateWriteObjectLock(false, in.Retention, in.LegalHold, nowUTC(ctx)); err != nil {
		return storage.MultipartUpload{}, err
	}

	root, err := fb.openBucketRoot(b.Name)
	if err != nil {
		return storage.MultipartUpload{}, err
	}
	defer func() { _ = root.Close() }()

	if err := fb.ensureStaging(root); err != nil {
		return storage.MultipartUpload{}, err
	}
	if err := checkTargetSlotFreeOfDir(root, key); err != nil {
		return storage.MultipartUpload{}, err
	}

	if err := storage.ValidateWebsiteRedirectLocation(in.WebsiteRedirectLocation); err != nil {
		return storage.MultipartUpload{}, err
	}
	uploadID := uuid.NewString()
	outTags := map[string]string{}
	if len(in.Tags) > 0 {
		outTags = maps.Clone(in.Tags)
	}
	return sqlitex.WriteValue(ctx, fb.gate, func(txCtx context.Context) (storage.MultipartUpload, error) {
		now := nowUTC(txCtx)
		expiresAt := now.Add(fb.multipartTTL)
		id, err := db.SelectOne[int64](txCtx, `
			INSERT INTO multipart_uploads (
				upload_id, bucket_id, key, content_type, user_metadata, tags_json,
				cache_control, content_disposition, content_encoding, content_language, expires_at_http,
				website_redirect_location,
				checksum_algorithm, checksum_type,
				staged_bytes, expires_at, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
			RETURNING id`,
			uploadID, b.ID, key, contentType, metaJSON, tagsJSON,
			sqlitecommon.OptionalStringPtr(in.CacheControl), sqlitecommon.OptionalStringPtr(in.ContentDisposition),
			sqlitecommon.OptionalStringPtr(in.ContentEncoding), sqlitecommon.OptionalStringPtr(in.ContentLanguage), sqlitecommon.OptionalStringPtr(in.Expires),
			in.WebsiteRedirectLocation,
			sqlitecommon.OptionalStringPtr(string(checksumAlg)), sqlitecommon.OptionalStringPtr(string(checksumType)),
			expiresAt, now, now,
		)
		if err != nil {
			return storage.MultipartUpload{}, err
		}
		return storage.MultipartUpload{
			ID:                      id,
			UploadID:                uploadID,
			BucketID:                b.ID,
			Bucket:                  b.Name,
			Key:                     key,
			ContentType:             contentType,
			CacheControl:            in.CacheControl,
			ContentDisposition:      in.ContentDisposition,
			ContentEncoding:         in.ContentEncoding,
			ContentLanguage:         in.ContentLanguage,
			Expires:                 in.Expires,
			UserMetadata:            userMeta,
			Tags:                    outTags,
			ChecksumAlgorithm:       checksumAlg,
			ChecksumType:            checksumType,
			WebsiteRedirectLocation: in.WebsiteRedirectLocation,
			StagedBytes:             0,
			ExpiresAt:               expiresAt,
			CreatedAt:               now,
			UpdatedAt:               now,
		}, nil
	})
}

func (fb *FiletreeBackend) AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error {
	key, err := SafePath(in.Key)
	if err != nil {
		return err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return err
	}

	unlockUpload := fb.uploadLock.Lock(in.UploadID)
	defer unlockUpload()

	err = fb.gate.Write(ctx, func(txCtx context.Context) error {
		upload, err := selectUploadForAbort(txCtx, b.ID, key, in.UploadID)
		if err != nil {
			return err
		}
		if _, err := db.Exec(txCtx, "DELETE FROM multipart_uploads WHERE id = ?", upload.ID); err != nil {
			return err
		}
		if upload.StagedBytes != 0 {
			if _, err := db.Exec(txCtx, `
				UPDATE buckets
				SET logical_bytes = MAX(0, logical_bytes - ?), updated_at = ?
				WHERE id = ?`,
				upload.StagedBytes, nowUTC(txCtx), b.ID,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	root, openErr := fb.openBucketRoot(b.Name)
	if openErr == nil {
		_ = root.RemoveAll(path.Join(stagingDirName, "mp-"+in.UploadID))
		_ = root.Close()
	}
	return nil
}

func (fb *FiletreeBackend) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	type expiredUpload struct {
		BucketName string `db:"bucket_name"`
		Key        string `db:"key"`
		UploadID   string `db:"upload_id"`
	}
	rows, err := db.Select[expiredUpload](ctx, `
		SELECT b.name AS bucket_name, u.key, u.upload_id
		FROM multipart_uploads u
		JOIN buckets b ON b.id = u.bucket_id
		WHERE b.storage_type = ? AND u.expires_at <= ?
		ORDER BY u.expires_at ASC
	`, string(storage.StorageFiletree), nowUTC(ctx))
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, r := range rows {
		if err := fb.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
			Bucket:   r.BucketName,
			Key:      r.Key,
			UploadID: r.UploadID,
		}); err != nil {
			if errors.Is(err, storage.ErrNoSuchUpload) || errors.Is(err, storage.ErrNoSuchBucket) {
				continue
			}
			return reaped, err
		}
		reaped++
	}
	return reaped, nil
}

type listUploadsAcc struct {
	prefix               string
	delimiter            string
	maxUploads           int
	out                  *storage.ListMultipartUploadsOutput
	count                int
	activeCP             string
	lastConsumedKey      string
	lastConsumedUploadID string
}

func (a *listUploadsAcc) truncate() bool {
	a.out.IsTruncated = true
	a.out.NextKeyMarker = a.lastConsumedKey
	a.out.NextUploadIDMarker = a.lastConsumedUploadID
	return true
}

func (a *listUploadsAcc) add(u storage.MultipartUpload) bool {
	if a.delimiter != "" {
		rest := strings.TrimPrefix(u.Key, a.prefix)
		if idx := strings.Index(rest, a.delimiter); idx >= 0 {
			cp := a.prefix + rest[:idx+len(a.delimiter)]
			if cp == a.activeCP {
				a.lastConsumedKey = u.Key
				a.lastConsumedUploadID = u.UploadID
				return false
			}
			if a.count >= a.maxUploads {
				return a.truncate()
			}
			a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
			a.count++
			a.activeCP = cp
			a.lastConsumedKey = u.Key
			a.lastConsumedUploadID = u.UploadID
			return false
		}
	}

	if a.count >= a.maxUploads {
		return a.truncate()
	}
	a.activeCP = ""
	a.out.Uploads = append(a.out.Uploads, u)
	a.count++
	a.lastConsumedKey = u.Key
	a.lastConsumedUploadID = u.UploadID
	return false
}

func (fb *FiletreeBackend) ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error) {
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}
	maxUploads, err := normalizeListLimit(in.MaxUploads)
	if err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	out := storage.ListMultipartUploadsOutput{
		Bucket:         b.Name,
		Prefix:         in.Prefix,
		Delimiter:      in.Delimiter,
		KeyMarker:      in.KeyMarker,
		UploadIDMarker: in.UploadIDMarker,
		MaxUploads:     maxUploads,
		Uploads:        []storage.MultipartUpload{},
		CommonPrefixes: []storage.CommonPrefix{},
	}
	if maxUploads == 0 {
		return out, nil
	}

	keyMarker := in.KeyMarker
	uploadIDMarker := in.UploadIDMarker
	acc := &listUploadsAcc{
		prefix:     in.Prefix,
		delimiter:  in.Delimiter,
		maxUploads: maxUploads,
		out:        &out,
	}

	for {
		rows, err := selectUploadPage(ctx, b.ID, in.Prefix, keyMarker, uploadIDMarker, listBatchSize, in.IncludeExpired)
		if err != nil {
			return storage.ListMultipartUploadsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			u, convErr := row.toStorage(b.Name)
			if convErr != nil {
				return storage.ListMultipartUploadsOutput{}, convErr
			}
			if acc.add(u) {
				return out, nil
			}
		}

		last := rows[len(rows)-1]
		keyMarker = last.Key
		uploadIDMarker = last.UploadID
		if len(rows) < listBatchSize {
			break
		}
	}

	return out, nil
}

func (fb *FiletreeBackend) ListParts(ctx context.Context, in storage.ListPartsInput) (storage.ListPartsOutput, error) {
	key, err := SafePath(in.Key)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}
	upload, err := selectUpload(ctx, b.ID, key, in.UploadID)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}
	maxParts, err := normalizeListLimit(in.MaxParts)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	out := storage.ListPartsOutput{
		Bucket:            b.Name,
		Key:               key,
		UploadID:          in.UploadID,
		ChecksumAlgorithm: upload.ChecksumAlgorithm,
		ChecksumType:      upload.ChecksumType,
		PartNumberMarker:  in.PartNumberMarker,
		MaxParts:          maxParts,
		Parts:             []storage.MultipartPart{},
	}
	if maxParts == 0 {
		return out, nil
	}

	rows, err := db.Select[partRow](ctx, `
		SELECT id, multipart_upload_id, part_number, size, etag, blob_id, blob_offset, checksum_value, created_at, updated_at
		FROM multipart_parts
		WHERE multipart_upload_id = ? AND part_number > ?
		ORDER BY part_number ASC
		LIMIT ?`,
		upload.ID, in.PartNumberMarker, maxParts+1,
	)
	if err != nil {
		return storage.ListPartsOutput{}, err
	}

	if len(rows) > maxParts {
		out.IsTruncated = true
		rows = rows[:maxParts]
	}
	for _, r := range rows {
		p := r.toStorage()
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
