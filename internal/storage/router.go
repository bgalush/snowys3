package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
)

// MultipartReaper is optionally implemented by storage backends to abort expired multipart uploads.
type MultipartReaper interface {
	ReapExpiredMultipartUploads(ctx context.Context) (int, error)
}

// Store routes bucket, object, and multipart storage operations across cas, filetree,
// and memory backends, delegating intra-kind zero-copy operations where supported and
// streaming cross-kind (and filetree->filetree) copies.
type Store struct {
	cas      Backend
	filetree Backend
	memory   Backend
}

var (
	_ Backend   = (*Store)(nil)
	_ BlobStore = (*Store)(nil)
)

// NewStore constructs a top-level storage router across the three backend kinds.
func NewStore(casBackend, filetreeBackend, memoryBackend Backend) *Store {
	return &Store{
		cas:      casBackend,
		filetree: filetreeBackend,
		memory:   memoryBackend,
	}
}

// Kind returns the empty StorageType because Store routes across all bucket kinds.
func (s *Store) Kind() StorageType {
	return ""
}

// BackendFor returns the configured Backend for kind or ErrInvalidStorageType.
func (s *Store) BackendFor(kind StorageType) (Backend, error) {
	switch kind {
	case StorageCAS:
		if s.cas == nil {
			return nil, fmt.Errorf("%w: cas backend not configured", ErrInvalidStorageType)
		}
		return s.cas, nil
	case StorageFiletree:
		if s.filetree == nil {
			return nil, fmt.Errorf("%w: filetree backend not configured", ErrInvalidStorageType)
		}
		return s.filetree, nil
	case StorageMemory:
		if s.memory == nil {
			return nil, fmt.Errorf("%w: memory backend not configured", ErrInvalidStorageType)
		}
		return s.memory, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidStorageType, kind)
	}
}

// OpenRange delegates lock-free CAS blob range reads to the configured cas BlobStore.
func (s *Store) OpenRange(ctx context.Context, blob Blob, offset, length int64) (io.ReadCloser, error) {
	if bs, ok := s.cas.(BlobStore); ok {
		return bs.OpenRange(ctx, blob, offset, length)
	}
	return nil, fmt.Errorf("%w: cas blob store not configured", ErrInvalidStorageType)
}

func (s *Store) resolveBucketBackend(ctx context.Context, bucketName string) (Backend, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if bucketName == "" {
		return nil, ErrInvalidBucketName
	}

	// Standalone memory-only configuration (no SQLite-backed backends configured).
	if s.cas == nil && s.filetree == nil {
		if s.memory == nil {
			return nil, ErrNoSuchBucket
		}
		if _, err := s.memory.GetBucket(ctx, bucketName); err != nil {
			return nil, err
		}
		return s.memory, nil
	}

	rawType, err := db.SelectOne[string](ctx, "SELECT storage_type FROM buckets WHERE name = ?", bucketName)
	if err != nil {
		if db.IsNotFound(err) {
			if s.memory != nil {
				if _, memErr := s.memory.GetBucket(ctx, bucketName); memErr == nil {
					return s.memory, nil
				}
			}
			return nil, ErrNoSuchBucket
		}
		return nil, err
	}

	kind, err := ParseStorageType(rawType)
	if err != nil {
		return nil, err
	}
	return s.BackendFor(kind)
}

// CreateBucket validates bucket name and storage type and delegates creation to the target backend.
func (s *Store) CreateBucket(ctx context.Context, in CreateBucketInput) (Bucket, error) {
	if !naming.ValidBucketName(in.Name) {
		return Bucket{}, ErrInvalidBucketName
	}
	if !in.StorageType.Valid() {
		return Bucket{}, fmt.Errorf("%w: %q", ErrInvalidStorageType, in.StorageType)
	}
	b, err := s.BackendFor(in.StorageType)
	if err != nil {
		return Bucket{}, err
	}
	return b.CreateBucket(ctx, in)
}

// GetBucket resolves the bucket's storage backend and returns its metadata.
func (s *Store) GetBucket(ctx context.Context, name string) (Bucket, error) {
	b, err := s.resolveBucketBackend(ctx, name)
	if err != nil {
		return Bucket{}, err
	}
	return b.GetBucket(ctx, name)
}

// ListBuckets returns all buckets across configured backends ordered by name ASC,
// overlaying live RAM counters for memory buckets.
func (s *Store) ListBuckets(ctx context.Context) ([]Bucket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.cas == nil && s.filetree == nil {
		if s.memory == nil {
			return nil, nil
		}
		return s.memory.ListBuckets(ctx)
	}

	type bucketRow struct {
		ID                      int64     `db:"id"`
		Name                    string    `db:"name"`
		StorageType             string    `db:"storage_type"`
		OwnerID                 *int64    `db:"owner_id"`
		AnonymousAccess         string    `db:"anonymous_access"`
		CORSRules               *string   `db:"cors_rules"`
		VersioningStatus        string    `db:"versioning_status"`
		ObjectLockEnabled       bool      `db:"object_lock_enabled"`
		ObjectLockDefaultMode   *string   `db:"object_lock_default_mode"`
		ObjectLockDefaultDays   *int      `db:"object_lock_default_days"`
		ObjectLockDefaultYears  *int      `db:"object_lock_default_years"`
		DefaultSSEAlgorithm     *string   `db:"default_sse_algorithm"`
		PublicAccessBlockConfig string    `db:"public_access_block_config"`
		WebsiteConfig           string    `db:"website_config"`
		NotificationConfig      string    `db:"notification_config"`
		LifecycleJSON           *string   `db:"lifecycle_json"`
		MaxBytes                int64     `db:"max_bytes"`
		MaxObjects              int64     `db:"max_objects"`
		LogicalBytes            int64     `db:"logical_bytes"`
		ObjectCount             int64     `db:"object_count"`
		DirtyScan               bool      `db:"dirty_scan"`
		CreatedAt               time.Time `db:"created_at"`
		UpdatedAt               time.Time `db:"updated_at"`
	}

	rows, err := db.Select[bucketRow](ctx, `
		SELECT id, name, storage_type, owner_id, anonymous_access, cors_rules,
		       versioning_status, object_lock_enabled, object_lock_default_mode,
		       object_lock_default_days, object_lock_default_years, default_sse_algorithm,
		       public_access_block_config, website_config, notification_config, lifecycle_json, max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
		       created_at, updated_at
		FROM buckets
		ORDER BY name COLLATE BINARY ASC
	`)
	if err != nil {
		return nil, err
	}

	out := make([]Bucket, 0, len(rows))
	for _, r := range rows {
		var cors string
		if r.CORSRules != nil {
			cors = *r.CORSRules
		}
		var lifecycle string
		if r.LifecycleJSON != nil {
			lifecycle = *r.LifecycleJSON
		}
		var defaultSSE string
		if r.DefaultSSEAlgorithm != nil {
			defaultSSE = *r.DefaultSSEAlgorithm
		}
		pab, pabErr := DecodePublicAccessBlockJSON(r.PublicAccessBlockConfig)
		if pabErr != nil {
			return nil, pabErr
		}
		websiteCfg, webErr := DecodeWebsiteConfigJSON(r.WebsiteConfig)
		if webErr != nil {
			return nil, webErr
		}
		bkt := Bucket{
			ID:                  r.ID,
			Name:                r.Name,
			StorageType:         StorageType(r.StorageType),
			OwnerID:             r.OwnerID,
			AnonymousAccess:     AnonymousAccess(r.AnonymousAccess),
			CORSRules:           cors,
			VersioningStatus:    r.VersioningStatus,
			ObjectLockEnabled:   r.ObjectLockEnabled,
			ObjectLockDefault:   ObjectLockDefaultFromColumns(r.ObjectLockDefaultMode, r.ObjectLockDefaultDays, r.ObjectLockDefaultYears),
			DefaultSSEAlgorithm: defaultSSE,
			PublicAccessBlock:   pab,
			WebsiteConfig:       websiteCfg,
			NotificationConfig:  r.NotificationConfig,
			LifecycleJSON:       lifecycle,
			MaxBytes:            r.MaxBytes,
			MaxObjects:          r.MaxObjects,
			LogicalBytes:        r.LogicalBytes,
			ObjectCount:         r.ObjectCount,
			DirtyScan:           r.DirtyScan,
			CreatedAt:           r.CreatedAt,
			UpdatedAt:           r.UpdatedAt,
		}
		if bkt.StorageType == StorageMemory && s.memory != nil {
			if live, liveErr := s.memory.GetBucket(ctx, bkt.Name); liveErr == nil {
				bkt = live
			}
		}
		out = append(out, bkt)
	}
	return out, nil
}

// UpdateBucket resolves the bucket's storage backend and applies mutable bucket metadata updates.
func (s *Store) UpdateBucket(ctx context.Context, in UpdateBucketInput) (Bucket, error) {
	if err := ValidateUpdateBucketInput(in); err != nil {
		return Bucket{}, err
	}
	b, err := s.resolveBucketBackend(ctx, in.Name)
	if err != nil {
		return Bucket{}, err
	}
	return b.UpdateBucket(ctx, in)
}

// ReapExpiredMultipartUploads aborts expired multipart uploads across all configured backends.
func (s *Store) ReapExpiredMultipartUploads(ctx context.Context) (int, error) {
	total := 0
	for _, b := range []Backend{s.cas, s.filetree, s.memory} {
		if b == nil {
			continue
		}
		reaper, ok := b.(MultipartReaper)
		if !ok {
			continue
		}
		n, err := reaper.ReapExpiredMultipartUploads(ctx)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// DeleteBucket resolves the bucket's storage backend and deletes the empty bucket.
type bucketPurger interface {
	PurgeBucket(ctx context.Context, name string, bypassGovernance bool) error
}

// TryAtomicPurgeBucket atomically validates Object Lock immutability and purges
// all objects, multipart uploads, and the bucket row when the bucket's backend
// supports atomic lock-checked purging (cas, memory). Returns handled=false when
// the backend (such as filetree) requires paginated object deletion.
func (s *Store) TryAtomicPurgeBucket(ctx context.Context, name string, bypassGovernance bool) (bool, error) {
	b, err := s.resolveBucketBackend(ctx, name)
	if err != nil {
		return false, err
	}
	purger, ok := b.(bucketPurger)
	if !ok {
		return false, nil
	}
	return true, purger.PurgeBucket(ctx, name, bypassGovernance)
}

func (s *Store) DeleteBucket(ctx context.Context, name string) error {
	b, err := s.resolveBucketBackend(ctx, name)
	if err != nil {
		return err
	}
	return b.DeleteBucket(ctx, name)
}

// SetBucketVersioning validates status and routes bucket versioning state updates to the bucket's backend.
func (s *Store) SetBucketVersioning(ctx context.Context, bucket string, status string) error {
	if err := ValidateVersioningStatus(status); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.SetBucketVersioning(ctx, bucket, status)
}

// PutObject routes object creation/overwrite to the bucket's backend.
func (s *Store) PutObject(ctx context.Context, in PutObjectInput) (Object, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return Object{}, err
	}
	return b.PutObject(ctx, in)
}

// GetObject routes object reads to the bucket's backend.
func (s *Store) GetObject(ctx context.Context, in GetObjectInput) (GetObjectOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return GetObjectOutput{}, err
	}
	return b.GetObject(ctx, in)
}

// HeadObject routes object metadata lookups to the bucket's backend.
func (s *Store) HeadObject(ctx context.Context, in HeadObjectInput) (Object, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return Object{}, err
	}
	return b.HeadObject(ctx, in)
}

// ListObjectParts routes completed-object part metadata queries to the bucket's backend.
func (s *Store) ListObjectParts(ctx context.Context, in ListObjectPartsInput) (ListObjectPartsOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListObjectPartsOutput{}, err
	}
	return b.ListObjectParts(ctx, in)
}

// DeleteObject routes object deletion to the bucket's backend.
func (s *Store) DeleteObject(ctx context.Context, in DeleteObjectInput) (DeleteObjectOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return DeleteObjectOutput{}, err
	}
	return b.DeleteObject(ctx, in)
}

// ListObjectsV2 routes object listing to the bucket's backend.
func (s *Store) ListObjectsV2(ctx context.Context, in ListObjectsInput) (ListObjectsOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListObjectsOutput{}, err
	}
	return b.ListObjectsV2(ctx, in)
}

// ListObjectVersions routes versioned object listing to the bucket's backend.
func (s *Store) ListObjectVersions(ctx context.Context, in ListObjectVersionsInput) (ListObjectVersionsOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListObjectVersionsOutput{}, err
	}
	return b.ListObjectVersions(ctx, in)
}

// CopyObject dispatches intra-cas and intra-memory copies zero-copy, and streams cross-kind
// and filetree->filetree copies from source GetObject into destination PutObject.
func (s *Store) CopyObject(ctx context.Context, in CopyObjectInput) (Object, error) {
	replaceTags, err := ParseTaggingDirective(in.TaggingDirective)
	if err != nil {
		return Object{}, err
	}
	if replaceTags {
		if err := ValidateObjectTags(in.Tags); err != nil {
			return Object{}, err
		}
	}

	srcB, err := s.resolveBucketBackend(ctx, in.SourceBucket)
	if err != nil {
		return Object{}, err
	}
	dstB, err := s.resolveBucketBackend(ctx, in.DestBucket)
	if err != nil {
		return Object{}, err
	}

	if in.ChecksumAlgorithm != ChecksumNone {
		parsedAlg, parseErr := ParseChecksumAlgorithm(string(in.ChecksumAlgorithm))
		if parseErr != nil {
			return Object{}, parseErr
		}
		in.ChecksumAlgorithm = parsedAlg
	}

	if srcB.Kind() == dstB.Kind() && (srcB.Kind() == StorageCAS || srcB.Kind() == StorageMemory) {
		return srcB.CopyObject(ctx, in)
	}
	if srcB.Kind() == StorageFiletree && dstB.Kind() == StorageFiletree && in.SourceBucket == in.DestBucket && in.SourceKey == in.DestKey {
		return srcB.CopyObject(ctx, in)
	}

	if in.ReplaceMetadata {
		if _, err := NormalizeAndValidateUserMetadata(in.UserMetadata); err != nil {
			return Object{}, err
		}
	}

	srcBucket, err := srcB.GetBucket(ctx, in.SourceBucket)
	if err != nil {
		return Object{}, err
	}

	getOut, err := srcB.GetObject(ctx, GetObjectInput{
		Bucket:               in.SourceBucket,
		Key:                  in.SourceKey,
		VersionID:            in.SourceVersionID,
		Preconditions:        in.SourcePreconditions,
		SSECustomerAlgorithm: in.CopySourceSSECustomerAlgorithm,
		SSECustomerKey:       in.CopySourceSSECustomerKey,
		SSECustomerKeyMD5:    in.CopySourceSSECustomerKeyMD5,
	})
	if err != nil {
		if errors.Is(err, ErrNotModified) {
			return Object{}, ErrPreconditionFailed
		}
		return Object{}, err
	}
	if getOut.Body != nil {
		defer func() { _ = getOut.Body.Close() }()
	}

	contentType := getOut.Object.ContentType
	cacheControl := getOut.Object.CacheControl
	contentDisposition := getOut.Object.ContentDisposition
	contentEncoding := getOut.Object.ContentEncoding
	contentLanguage := getOut.Object.ContentLanguage
	expires := getOut.Object.Expires
	userMeta := getOut.Object.UserMetadata
	websiteRedirect := getOut.Object.WebsiteRedirectLocation
	if in.ReplaceMetadata {
		contentType = in.ContentType
		cacheControl = in.CacheControl
		contentDisposition = in.ContentDisposition
		contentEncoding = in.ContentEncoding
		contentLanguage = in.ContentLanguage
		expires = in.Expires
		userMeta = in.UserMetadata
		websiteRedirect = ""
	}
	if in.HasWebsiteRedirectLocation {
		websiteRedirect = in.WebsiteRedirectLocation
	}
	if err := ValidateWebsiteRedirectLocation(websiteRedirect); err != nil {
		return Object{}, err
	}

	var tags map[string]string
	if replaceTags {
		tags = in.Tags
	} else if getOut.Object.TagCount > 0 {
		tagOut, tagErr := srcB.GetObjectTagging(ctx, GetObjectTaggingInput{
			Bucket:    in.SourceBucket,
			Key:       in.SourceKey,
			VersionID: getOut.Object.VersionID,
		})
		if tagErr != nil {
			return Object{}, tagErr
		}
		tags = tagOut.Tags
	}

	targetChecksumAlg := in.ChecksumAlgorithm
	if targetChecksumAlg == ChecksumNone && getOut.Object.Checksum.Algorithm.Valid() {
		targetChecksumAlg = getOut.Object.Checksum.Algorithm
	}

	dstObj, err := dstB.PutObject(ctx, PutObjectInput{
		Bucket:                  in.DestBucket,
		Key:                     in.DestKey,
		ContentLength:           getOut.Object.Size,
		Body:                    getOut.Body,
		ContentType:             contentType,
		CacheControl:            cacheControl,
		ContentDisposition:      contentDisposition,
		ContentEncoding:         contentEncoding,
		ContentLanguage:         contentLanguage,
		Expires:                 expires,
		UserMetadata:            userMeta,
		Tags:                    tags,
		Preconditions:           in.DestPreconditions,
		Checksum:                ChecksumSpec{Algorithm: targetChecksumAlg},
		Retention:               in.Retention,
		LegalHold:               in.LegalHold,
		SSEAlgorithm:            in.SSEAlgorithm,
		SSECustomerAlgorithm:    in.SSECustomerAlgorithm,
		SSECustomerKey:          in.SSECustomerKey,
		SSECustomerKeyMD5:       in.SSECustomerKeyMD5,
		WebsiteRedirectLocation: websiteRedirect,
	})
	if err != nil {
		return Object{}, err
	}
	if srcBucket.VersioningStatus != VersioningUnversioned {
		dstObj.CopySourceVersionID = getOut.Object.VersionID
	}
	return dstObj, nil
}

// RenameObject enforces same-bucket rename semantics and delegates to the bucket's backend.
func (s *Store) RenameObject(ctx context.Context, in RenameObjectInput) (Object, error) {
	bucketName := in.Bucket
	if bucketName == "" {
		bucketName = in.SourceBucket
	}
	if in.Bucket != "" && in.SourceBucket != "" && in.Bucket != in.SourceBucket {
		return Object{}, fmt.Errorf("%w: rename requires same source and destination bucket", ErrInvalidArgument)
	}
	if in.SourceVersionID != "" {
		return Object{}, fmt.Errorf("%w: versionId is not supported on rename", ErrInvalidArgument)
	}

	b, err := s.resolveBucketBackend(ctx, bucketName)
	if err != nil {
		return Object{}, err
	}
	in.Bucket = bucketName
	in.SourceBucket = bucketName
	return b.RenameObject(ctx, in)
}

// CreateMultipartUpload routes multipart upload creation to the bucket's backend.
func (s *Store) CreateMultipartUpload(ctx context.Context, in CreateMultipartUploadInput) (MultipartUpload, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return MultipartUpload{}, err
	}
	return b.CreateMultipartUpload(ctx, in)
}

// UploadPart routes part uploads to the bucket's backend.
func (s *Store) UploadPart(ctx context.Context, in UploadPartInput) (MultipartPart, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return MultipartPart{}, err
	}
	return b.UploadPart(ctx, in)
}

// UploadPartCopy dispatches intra-cas and intra-memory part copies zero-copy, and streams
// cross-kind and filetree->filetree part copies from source GetObject into destination UploadPart.
func (s *Store) UploadPartCopy(ctx context.Context, in UploadPartCopyInput) (MultipartPart, error) {
	if in.PartNumber < 1 || in.PartNumber > MaxMultipartPartNumber {
		return MultipartPart{}, fmt.Errorf("%w: part number %d must be between 1 and %d", ErrInvalidPart, in.PartNumber, MaxMultipartPartNumber)
	}
	if in.CopySourceRange != nil && (in.CopySourceRange.Suffix != 0 || in.CopySourceRange.End < 0) {
		return MultipartPart{}, ErrInvalidRange
	}

	srcB, err := s.resolveBucketBackend(ctx, in.SourceBucket)
	if err != nil {
		return MultipartPart{}, err
	}
	dstB, err := s.resolveBucketBackend(ctx, in.DestBucket)
	if err != nil {
		return MultipartPart{}, err
	}

	if srcB.Kind() == dstB.Kind() && (srcB.Kind() == StorageCAS || srcB.Kind() == StorageMemory) {
		return srcB.UploadPartCopy(ctx, in)
	}

	srcBucket, err := srcB.GetBucket(ctx, in.SourceBucket)
	if err != nil {
		return MultipartPart{}, err
	}

	getOut, err := srcB.GetObject(ctx, GetObjectInput{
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
		if errors.Is(err, ErrNotModified) {
			return MultipartPart{}, ErrPreconditionFailed
		}
		return MultipartPart{}, err
	}
	if getOut.Body != nil {
		defer func() { _ = getOut.Body.Close() }()
	}
	if in.CopySourceRange != nil {
		if _, err := in.CopySourceRange.ResolveCopyRange(getOut.Object.Size); err != nil {
			return MultipartPart{}, err
		}
	}

	contentLen := getOut.Object.Size
	if getOut.ContentRange != nil {
		contentLen = getOut.ContentRange.Length
	}

	part, err := dstB.UploadPart(ctx, UploadPartInput{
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
		return MultipartPart{}, err
	}
	if srcBucket.VersioningStatus != VersioningUnversioned {
		part.CopySourceVersionID = getOut.Object.VersionID
	}
	return part, nil
}

// CompleteMultipartUpload routes multipart completion to the bucket's backend.
func (s *Store) CompleteMultipartUpload(ctx context.Context, in CompleteMultipartUploadInput) (Object, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return Object{}, err
	}
	return b.CompleteMultipartUpload(ctx, in)
}

// AbortMultipartUpload routes multipart abort to the bucket's backend.
func (s *Store) AbortMultipartUpload(ctx context.Context, in AbortMultipartUploadInput) error {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return err
	}
	return b.AbortMultipartUpload(ctx, in)
}

// ListMultipartUploads routes active multipart upload listing to the bucket's backend.
func (s *Store) ListMultipartUploads(ctx context.Context, in ListMultipartUploadsInput) (ListMultipartUploadsOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListMultipartUploadsOutput{}, err
	}
	return b.ListMultipartUploads(ctx, in)
}

// ListParts routes multipart part listing to the bucket's backend.
func (s *Store) ListParts(ctx context.Context, in ListPartsInput) (ListPartsOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListPartsOutput{}, err
	}
	return b.ListParts(ctx, in)
}

// GetObjectTagging routes object tag lookup to the bucket's backend.
func (s *Store) GetObjectTagging(ctx context.Context, in GetObjectTaggingInput) (ObjectTaggingOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectTaggingOutput{}, err
	}
	return b.GetObjectTagging(ctx, in)
}

// PutObjectTagging routes object tag replacement to the bucket's backend.
func (s *Store) PutObjectTagging(ctx context.Context, in PutObjectTaggingInput) (ObjectTaggingOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectTaggingOutput{}, err
	}
	return b.PutObjectTagging(ctx, in)
}

// DeleteObjectTagging routes object tag deletion to the bucket's backend.
func (s *Store) DeleteObjectTagging(ctx context.Context, in DeleteObjectTaggingInput) (ObjectTaggingOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectTaggingOutput{}, err
	}
	return b.DeleteObjectTagging(ctx, in)
}

// GetBucketTagging routes bucket tag lookup to the bucket's backend.
func (s *Store) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return nil, err
	}
	return b.GetBucketTagging(ctx, bucket)
}

// PutBucketTagging routes bucket tag replacement to the bucket's backend.
func (s *Store) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutBucketTagging(ctx, bucket, tags)
}

// DeleteBucketTagging routes bucket tag deletion to the bucket's backend.
func (s *Store) DeleteBucketTagging(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.DeleteBucketTagging(ctx, bucket)
}

// GetBucketLifecycle routes bucket lifecycle configuration lookup to the bucket's backend.
func (s *Store) GetBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return "", err
	}
	return b.GetBucketLifecycle(ctx, bucket)
}

// PutBucketLifecycle routes bucket lifecycle configuration updates to the bucket's backend.
func (s *Store) PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutBucketLifecycle(ctx, bucket, lifecycleJSON)
}

// DeleteBucketLifecycle routes bucket lifecycle configuration deletion to the bucket's backend.
func (s *Store) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.DeleteBucketLifecycle(ctx, bucket)
}

// ListLifecycleObjectPage routes bounded lifecycle object page scans to the bucket's backend.
func (s *Store) ListLifecycleObjectPage(ctx context.Context, in ListLifecycleObjectPageInput) (ListLifecycleObjectPageOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListLifecycleObjectPageOutput{}, err
	}
	return b.ListLifecycleObjectPage(ctx, in)
}

// GetObjectLockConfiguration routes bucket Object Lock configuration lookup to the bucket's backend.
func (s *Store) GetObjectLockConfiguration(ctx context.Context, bucket string) (ObjectLockConfig, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return ObjectLockConfig{}, err
	}
	return b.GetObjectLockConfiguration(ctx, bucket)
}

// PutObjectLockConfiguration routes bucket Object Lock configuration updates to the bucket's backend.
func (s *Store) PutObjectLockConfiguration(ctx context.Context, bucket string, cfg ObjectLockConfig) error {
	if err := ValidateObjectLockConfig(cfg); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutObjectLockConfiguration(ctx, bucket, cfg)
}

// GetObjectRetention routes object retention lookup to the bucket's backend.
func (s *Store) GetObjectRetention(ctx context.Context, in GetObjectRetentionInput) (ObjectRetention, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectRetention{}, err
	}
	return b.GetObjectRetention(ctx, in)
}

// PutObjectRetention routes object retention updates to the bucket's backend.
func (s *Store) PutObjectRetention(ctx context.Context, in PutObjectRetentionInput) error {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return err
	}
	return b.PutObjectRetention(ctx, in)
}

// GetObjectLegalHold routes object legal hold lookup to the bucket's backend.
func (s *Store) GetObjectLegalHold(ctx context.Context, in GetObjectLegalHoldInput) (ObjectLegalHold, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectLegalHold{}, err
	}
	return b.GetObjectLegalHold(ctx, in)
}

// PutObjectLegalHold routes object legal hold updates to the bucket's backend.
func (s *Store) PutObjectLegalHold(ctx context.Context, in PutObjectLegalHoldInput) error {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return err
	}
	return b.PutObjectLegalHold(ctx, in)
}

// GetBucketEncryption routes bucket default SSE configuration lookup to the bucket's backend.
func (s *Store) GetBucketEncryption(ctx context.Context, bucket string) (string, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return "", err
	}
	return b.GetBucketEncryption(ctx, bucket)
}

// PutBucketEncryption validates the algorithm and routes bucket default SSE updates to the bucket's backend.
func (s *Store) PutBucketEncryption(ctx context.Context, bucket string, algorithm string) error {
	if err := ValidateBucketEncryptionAlgorithm(algorithm); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutBucketEncryption(ctx, bucket, algorithm)
}

// DeleteBucketEncryption routes bucket default SSE deletion to the bucket's backend.
func (s *Store) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.DeleteBucketEncryption(ctx, bucket)
}

// GetPublicAccessBlock routes bucket Public Access Block configuration lookup to the bucket's backend.
func (s *Store) GetPublicAccessBlock(ctx context.Context, bucket string) (PublicAccessBlock, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return PublicAccessBlock{}, err
	}
	return b.GetPublicAccessBlock(ctx, bucket)
}

// PutPublicAccessBlock routes bucket Public Access Block configuration updates to the bucket's backend.
func (s *Store) PutPublicAccessBlock(ctx context.Context, bucket string, cfg PublicAccessBlock) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutPublicAccessBlock(ctx, bucket, cfg)
}

// DeletePublicAccessBlock routes bucket Public Access Block deletion to the bucket's backend.
func (s *Store) DeletePublicAccessBlock(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.DeletePublicAccessBlock(ctx, bucket)
}

// GetBucketWebsite routes bucket Static Website Hosting configuration lookup to the bucket's backend.
func (s *Store) GetBucketWebsite(ctx context.Context, bucket string) (WebsiteConfig, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return WebsiteConfig{}, err
	}
	return b.GetBucketWebsite(ctx, bucket)
}

// PutBucketWebsite validates cfg and routes bucket Static Website Hosting updates to the bucket's backend.
func (s *Store) PutBucketWebsite(ctx context.Context, bucket string, cfg WebsiteConfig) error {
	if err := ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutBucketWebsite(ctx, bucket, cfg)
}

// DeleteBucketWebsite routes bucket Static Website Hosting deletion to the bucket's backend.
func (s *Store) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.DeleteBucketWebsite(ctx, bucket)
}

// GetBucketNotification routes bucket event notification configuration lookup to the bucket's backend.
func (s *Store) GetBucketNotification(ctx context.Context, bucket string) (NotificationConfig, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return NotificationConfig{}, err
	}
	return b.GetBucketNotification(ctx, bucket)
}

// PutBucketNotification validates cfg and routes bucket event notification updates to the bucket's backend.
func (s *Store) PutBucketNotification(ctx context.Context, bucket string, cfg NotificationConfig) error {
	norm, err := NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.PutBucketNotification(ctx, bucket, norm)
}

// DeleteBucketNotification clears the bucket's event notification configuration idempotently.
func (s *Store) DeleteBucketNotification(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	return b.DeleteBucketNotification(ctx, bucket)
}
