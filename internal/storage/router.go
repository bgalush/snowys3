package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/sqlitex"
)

// Store routes bucket, object, and multipart storage operations across cas, filetree,
// and memory backends, centralizes SQLite bucket-configuration CRUD, enforces backend
// capability guards, delegates intra-kind zero-copy operations where supported, and
// streams cross-kind (and filetree->filetree) copies.
type Store struct {
	cas          CoreBackend
	filetree     CoreBackend
	memory       CoreBackend
	bucketConfig *sqliteBucketConfigStore
	completedMP  *completedMultipartCache
}

var (
	_ Backend   = (*Store)(nil)
	_ BlobStore = (*Store)(nil)
)

// NewStore constructs a top-level storage router across the three backend kinds.
func NewStore(casBackend, filetreeBackend, memoryBackend CoreBackend) *Store {
	casBackend = normalizeBackend(casBackend)
	filetreeBackend = normalizeBackend(filetreeBackend)
	memoryBackend = normalizeBackend(memoryBackend)

	var gate *sqlitex.WriterGate
	for _, b := range []CoreBackend{casBackend, filetreeBackend, memoryBackend} {
		if b == nil {
			continue
		}
		if provider, ok := b.(WriterGateProvider); ok {
			if g := provider.WriterGate(); g != nil {
				gate = g
				break
			}
		}
	}
	return &Store{
		cas:          casBackend,
		filetree:     filetreeBackend,
		memory:       memoryBackend,
		bucketConfig: newSQLiteBucketConfigStore(gate),
		completedMP:  newCompletedMultipartCache(),
	}
}

func normalizeBackend(b CoreBackend) CoreBackend {
	if b == nil {
		return nil
	}
	v := reflect.ValueOf(b)
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return nil
	}
	return b
}

// Kind returns the empty StorageType because Store routes across all bucket kinds.
func (s *Store) Kind() StorageType {
	return ""
}

// BackendFor returns the configured CoreBackend for kind or ErrInvalidStorageType.
func (s *Store) BackendFor(kind StorageType) (CoreBackend, error) {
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

func (s *Store) resolveBucketBackend(ctx context.Context, bucketName string) (CoreBackend, error) {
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

func (s *Store) useSQLiteBucketConfig(target CoreBackend) bool {
	if s.bucketConfig == nil {
		return false
	}
	// If a standalone gate-less memory backend is paired with SQLite backends in tests,
	// only use SQLite bucket-config CRUD for memory when memory itself has a WriterGate.
	if target.Kind() == StorageMemory {
		provider, ok := target.(WriterGateProvider)
		return ok && provider.WriterGate() != nil
	}
	return true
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

	rows, err := ListSQLiteBucketRows(ctx)
	if err != nil {
		return nil, err
	}

	out := make([]Bucket, 0, len(rows))
	for _, r := range rows {
		bkt, convErr := r.ToBucket()
		if convErr != nil {
			return nil, convErr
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
	for _, b := range []CoreBackend{s.cas, s.filetree, s.memory} {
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

// TryAtomicPurgeBucket atomically validates Object Lock immutability and purges
// all objects, multipart uploads, and the bucket row when the bucket's backend
// implements PurgeableBackend (cas, memory). Returns handled=false when the backend
// (such as filetree) requires paginated object deletion.
func (s *Store) TryAtomicPurgeBucket(ctx context.Context, name string, bypassGovernance bool) (bool, error) {
	b, err := s.resolveBucketBackend(ctx, name)
	if err != nil {
		return false, err
	}
	purger, ok := b.(PurgeableBackend)
	if !ok {
		return false, nil
	}
	if err := purger.PurgeBucket(ctx, name, bypassGovernance); err != nil {
		return true, err
	}
	s.completedMP.invalidateBucket(name)
	return true, nil
}

// DeleteBucket resolves the bucket's storage backend and deletes the empty bucket.
func (s *Store) DeleteBucket(ctx context.Context, name string) error {
	b, err := s.resolveBucketBackend(ctx, name)
	if err != nil {
		return err
	}
	if err := b.DeleteBucket(ctx, name); err != nil {
		return err
	}
	s.completedMP.invalidateBucket(name)
	return nil
}

// SetBucketVersioning validates status and updates bucket versioning state for backends
// implementing VersionedBackend.
func (s *Store) SetBucketVersioning(ctx context.Context, bucket string, status VersioningStatus) error {
	if err := ValidateVersioningStatus(status); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	vb, ok := b.(VersionedBackend)
	if !ok || !vb.SupportsVersioning() {
		return NewS3Error(ErrInvalidBucketState, fmt.Sprintf("%s buckets do not support object versioning", b.Kind()))
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.setBucketVersioning(ctx, bucket, b, status)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.SetBucketVersioning(ctx, bucket, status)
	}
	return NewS3Error(ErrInvalidBucketState, fmt.Sprintf("%s buckets do not support object versioning", b.Kind()))
}

// PutObject routes object creation/overwrite to the bucket's backend.
func (s *Store) PutObject(ctx context.Context, in PutObjectInput) (Object, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return Object{}, err
	}
	obj, err := b.PutObject(ctx, in)
	if err != nil {
		return Object{}, err
	}
	if obj.VersionID == "" || obj.VersionID == NullVersionID {
		s.completedMP.invalidateKey(in.Bucket, in.Key, "")
	}
	return obj, nil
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
	out, err := b.DeleteObject(ctx, in)
	if err != nil {
		return DeleteObjectOutput{}, err
	}
	s.completedMP.invalidateKey(in.Bucket, in.Key, in.VersionID)
	return out, nil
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
	obj, err := s.copyObject(ctx, in)
	if err == nil && (obj.VersionID == "" || obj.VersionID == NullVersionID) {
		s.completedMP.invalidateKey(in.DestBucket, in.DestKey, "")
	}
	return obj, err
}

func (s *Store) copyObject(ctx context.Context, in CopyObjectInput) (Object, error) {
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
	obj, err := b.RenameObject(ctx, in)
	if err != nil {
		return Object{}, err
	}
	s.completedMP.invalidateKey(bucketName, in.SourceKey, "")
	s.completedMP.invalidateKey(bucketName, in.DestKey, "")
	return obj, nil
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

// CompleteMultipartUpload routes multipart completion to the bucket's backend
// with bounded idempotent retry support for identical retries.
func (s *Store) CompleteMultipartUpload(ctx context.Context, in CompleteMultipartUploadInput) (Object, error) {
	obj, _, err := s.CompleteMultipartUploadWithStatus(ctx, in)
	return obj, err
}

// CompleteMultipartUploadWithStatus completes a multipart upload and reports via replayed
// whether the response was served idempotently from a recent identical completion.
func (s *Store) CompleteMultipartUploadWithStatus(ctx context.Context, in CompleteMultipartUploadInput) (Object, bool, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return Object{}, false, err
	}
	if in.Key != "" && in.UploadID != "" {
		if bkt, bErr := b.GetBucket(ctx, in.Bucket); bErr == nil {
			unlock, lockErr := s.completedMP.acquire(ctx, completedMultipartKey{
				bucketID: bkt.ID,
				key:      in.Key,
				uploadID: in.UploadID,
			})
			if lockErr != nil {
				return Object{}, false, lockErr
			}
			defer unlock()

			if replayedObj, replayErr, hit := s.completedMP.lookup(date.Now(ctx).UTC(), bkt.ID, in); hit {
				return replayedObj, true, replayErr
			}
		}
	}
	obj, err := b.CompleteMultipartUpload(ctx, in)
	if err == nil {
		if obj.VersionID == "" || obj.VersionID == NullVersionID {
			s.completedMP.invalidateKey(in.Bucket, in.Key, "")
		}
		s.completedMP.record(date.Now(ctx).UTC(), in.Bucket, in, obj)
		return obj, false, nil
	}
	return Object{}, false, err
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

// GetBucketTagging returns the bucket's tag set via the centralized SQLite store (or standalone memory adapter).
func (s *Store) GetBucketTagging(ctx context.Context, bucket string) (map[string]string, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return nil, err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getBucketTagging(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetBucketTagging(ctx, bucket)
	}
	return nil, ErrNoSuchTagSet
}

// PutBucketTagging validates and persists bucket tags via the centralized SQLite store (or standalone memory adapter).
func (s *Store) PutBucketTagging(ctx context.Context, bucket string, tags map[string]string) error {
	if err := ValidateBucketTags(tags); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putBucketTagging(ctx, bucket, b, tags)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutBucketTagging(ctx, bucket, tags)
	}
	return ErrNoSuchBucket
}

// DeleteBucketTagging clears all bucket tags via the centralized SQLite store (or standalone memory adapter).
func (s *Store) DeleteBucketTagging(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deleteBucketTagging(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeleteBucketTagging(ctx, bucket)
	}
	return ErrNoSuchBucket
}

// GetBucketLifecycle returns the bucket's lifecycle JSON via the centralized SQLite store (or standalone memory adapter).
func (s *Store) GetBucketLifecycle(ctx context.Context, bucket string) (string, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return "", err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getBucketLifecycle(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetBucketLifecycle(ctx, bucket)
	}
	return "", ErrNoSuchLifecycleConfiguration
}

// PutBucketLifecycle validates and persists bucket lifecycle JSON via the centralized SQLite store (or standalone memory adapter).
func (s *Store) PutBucketLifecycle(ctx context.Context, bucket string, lifecycleJSON string) error {
	if err := ValidateLifecycleJSON(lifecycleJSON); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putBucketLifecycle(ctx, bucket, b, lifecycleJSON)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutBucketLifecycle(ctx, bucket, lifecycleJSON)
	}
	return ErrNoSuchBucket
}

// DeleteBucketLifecycle clears the bucket's lifecycle configuration via the centralized SQLite store (or standalone memory adapter).
func (s *Store) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deleteBucketLifecycle(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeleteBucketLifecycle(ctx, bucket)
	}
	return ErrNoSuchBucket
}

// ListLifecycleObjectPage routes bounded lifecycle object page scans to the bucket's backend.
func (s *Store) ListLifecycleObjectPage(ctx context.Context, in ListLifecycleObjectPageInput) (ListLifecycleObjectPageOutput, error) {
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ListLifecycleObjectPageOutput{}, err
	}
	return b.ListLifecycleObjectPage(ctx, in)
}

// GetObjectLockConfiguration returns bucket Object Lock configuration or ErrObjectLockConfigurationNotFound.
func (s *Store) GetObjectLockConfiguration(ctx context.Context, bucket string) (ObjectLockConfig, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return ObjectLockConfig{}, err
	}
	if _, ok := b.(LockableBackend); !ok {
		return ObjectLockConfig{}, ErrObjectLockConfigurationNotFound
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getObjectLockConfiguration(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetObjectLockConfiguration(ctx, bucket)
	}
	return ObjectLockConfig{}, ErrObjectLockConfigurationNotFound
}

// PutObjectLockConfiguration validates and persists bucket Object Lock configuration on lockable backends.
func (s *Store) PutObjectLockConfiguration(ctx context.Context, bucket string, cfg ObjectLockConfig) error {
	if err := ValidateObjectLockConfig(cfg); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if _, ok := b.(LockableBackend); !ok {
		return NewS3Error(ErrInvalidBucketState, fmt.Sprintf("%s buckets do not support object lock", b.Kind()))
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putObjectLockConfiguration(ctx, bucket, b, cfg)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutObjectLockConfiguration(ctx, bucket, cfg)
	}
	return NewS3Error(ErrInvalidBucketState, fmt.Sprintf("%s buckets do not support object lock", b.Kind()))
}

// GetObjectRetention routes object retention lookup to lockable backends, rejecting non-lockable backends cleanly.
func (s *Store) GetObjectRetention(ctx context.Context, in GetObjectRetentionInput) (ObjectRetention, error) {
	if in.Key == "" {
		return ObjectRetention{}, ErrInvalidKey
	}
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectRetention{}, err
	}
	lb, ok := b.(LockableBackend)
	if !ok {
		return ObjectRetention{}, NewS3Error(ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	return lb.GetObjectRetention(ctx, in)
}

// PutObjectRetention validates syntax and routes object retention updates to lockable backends.
func (s *Store) PutObjectRetention(ctx context.Context, in PutObjectRetentionInput) error {
	if in.Key == "" {
		return ErrInvalidKey
	}
	if in.Retention != nil {
		if err := ValidateWriteObjectLockSyntax(in.Retention, ""); err != nil {
			return err
		}
	}
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return err
	}
	lb, ok := b.(LockableBackend)
	if !ok {
		return NewS3Error(ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	return lb.PutObjectRetention(ctx, in)
}

// GetObjectLegalHold routes object legal hold lookup to lockable backends.
func (s *Store) GetObjectLegalHold(ctx context.Context, in GetObjectLegalHoldInput) (ObjectLegalHold, error) {
	if in.Key == "" {
		return ObjectLegalHold{}, ErrInvalidKey
	}
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return ObjectLegalHold{}, err
	}
	lb, ok := b.(LockableBackend)
	if !ok {
		return ObjectLegalHold{}, NewS3Error(ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	return lb.GetObjectLegalHold(ctx, in)
}

// PutObjectLegalHold validates status and routes object legal hold updates to lockable backends.
func (s *Store) PutObjectLegalHold(ctx context.Context, in PutObjectLegalHoldInput) error {
	if in.Key == "" {
		return ErrInvalidKey
	}
	if err := ValidateLegalHoldStatus(in.Status); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, in.Bucket)
	if err != nil {
		return err
	}
	lb, ok := b.(LockableBackend)
	if !ok {
		return NewS3Error(ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	return lb.PutObjectLegalHold(ctx, in)
}

// GetBucketEncryption returns bucket default SSE algorithm or ErrServerSideEncryptionConfigurationNotFound.
func (s *Store) GetBucketEncryption(ctx context.Context, bucket string) (SSEAlgorithm, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return SSEAlgorithmNone, err
	}
	if _, ok := b.(EncryptedBackend); !ok {
		return SSEAlgorithmNone, ErrServerSideEncryptionConfigurationNotFound
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getBucketEncryption(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetBucketEncryption(ctx, bucket)
	}
	return SSEAlgorithmNone, ErrServerSideEncryptionConfigurationNotFound
}

// PutBucketEncryption validates algorithm and backend encryption capability before persisting default SSE.
func (s *Store) PutBucketEncryption(ctx context.Context, bucket string, algorithm SSEAlgorithm) error {
	if err := ValidateBucketEncryptionAlgorithm(algorithm); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	eb, ok := b.(EncryptedBackend)
	if !ok {
		return NewS3Error(ErrInvalidBucketState, fmt.Sprintf("%s buckets do not support server-side encryption", b.Kind()))
	}
	if !eb.CanEncrypt() {
		return ErrSSENotConfigured
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putBucketEncryption(ctx, bucket, b, algorithm)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutBucketEncryption(ctx, bucket, algorithm)
	}
	return NewS3Error(ErrInvalidBucketState, fmt.Sprintf("%s buckets do not support server-side encryption", b.Kind()))
}

// DeleteBucketEncryption clears default SSE idempotently.
func (s *Store) DeleteBucketEncryption(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if _, ok := b.(EncryptedBackend); !ok {
		return nil
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deleteBucketEncryption(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeleteBucketEncryption(ctx, bucket)
	}
	return nil
}

// GetPublicAccessBlock returns bucket Public Access Block configuration.
func (s *Store) GetPublicAccessBlock(ctx context.Context, bucket string) (PublicAccessBlock, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return PublicAccessBlock{}, err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getPublicAccessBlock(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetPublicAccessBlock(ctx, bucket)
	}
	return PublicAccessBlock{}, ErrNoSuchPublicAccessBlockConfiguration
}

// PutPublicAccessBlock persists bucket Public Access Block configuration.
func (s *Store) PutPublicAccessBlock(ctx context.Context, bucket string, cfg PublicAccessBlock) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putPublicAccessBlock(ctx, bucket, b, cfg)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutPublicAccessBlock(ctx, bucket, cfg)
	}
	return ErrNoSuchBucket
}

// DeletePublicAccessBlock clears bucket Public Access Block configuration idempotently.
func (s *Store) DeletePublicAccessBlock(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deletePublicAccessBlock(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeletePublicAccessBlock(ctx, bucket)
	}
	return ErrNoSuchBucket
}

// GetBucketWebsite returns bucket Static Website Hosting configuration.
func (s *Store) GetBucketWebsite(ctx context.Context, bucket string) (WebsiteConfig, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return WebsiteConfig{}, err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getBucketWebsite(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetBucketWebsite(ctx, bucket)
	}
	return WebsiteConfig{}, ErrNoSuchWebsiteConfiguration
}

// PutBucketWebsite validates and persists bucket Static Website Hosting configuration.
func (s *Store) PutBucketWebsite(ctx context.Context, bucket string, cfg WebsiteConfig) error {
	if err := ValidateWebsiteConfig(cfg); err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putBucketWebsite(ctx, bucket, b, cfg)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutBucketWebsite(ctx, bucket, cfg)
	}
	return ErrNoSuchBucket
}

// DeleteBucketWebsite clears bucket Static Website Hosting configuration idempotently.
func (s *Store) DeleteBucketWebsite(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deleteBucketWebsite(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeleteBucketWebsite(ctx, bucket)
	}
	return ErrNoSuchBucket
}

// GetBucketNotification returns bucket event notification configuration.
func (s *Store) GetBucketNotification(ctx context.Context, bucket string) (NotificationConfig, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return NotificationConfig{}, err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getBucketNotification(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetBucketNotification(ctx, bucket)
	}
	return NotificationConfig{Rules: []NotificationRule{}}, nil
}

// PutBucketNotification validates and persists bucket event notification configuration.
func (s *Store) PutBucketNotification(ctx context.Context, bucket string, cfg NotificationConfig) error {
	norm, err := NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return err
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putBucketNotification(ctx, bucket, b, norm)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutBucketNotification(ctx, bucket, norm)
	}
	return ErrNoSuchBucket
}

// DeleteBucketNotification clears bucket event notification configuration idempotently.
func (s *Store) DeleteBucketNotification(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deleteBucketNotification(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeleteBucketNotification(ctx, bucket)
	}
	return ErrNoSuchBucket
}

// GetBucketOwnershipControls returns bucket Object Ownership controls or ErrOwnershipControlsNotFound.
func (s *Store) GetBucketOwnershipControls(ctx context.Context, bucket string) (string, error) {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return "", err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.getBucketOwnershipControls(ctx, bucket)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.GetBucketOwnershipControls(ctx, bucket)
	}
	return "", ErrOwnershipControlsNotFound
}

// PutBucketOwnershipControls validates and persists bucket Object Ownership controls.
func (s *Store) PutBucketOwnershipControls(ctx context.Context, bucket string, ownership string) error {
	if ownership != ObjectOwnershipBucketOwnerEnforced {
		return fmt.Errorf("%w: unsupported object ownership %q", ErrInvalidArgument, ownership)
	}
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.putBucketOwnershipControls(ctx, bucket, b, ownership)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.PutBucketOwnershipControls(ctx, bucket, ownership)
	}
	return ErrNoSuchBucket
}

// DeleteBucketOwnershipControls clears bucket Object Ownership controls idempotently.
func (s *Store) DeleteBucketOwnershipControls(ctx context.Context, bucket string) error {
	b, err := s.resolveBucketBackend(ctx, bucket)
	if err != nil {
		return err
	}
	if s.useSQLiteBucketConfig(b) {
		return s.bucketConfig.deleteBucketOwnershipControls(ctx, bucket, b)
	}
	if cfgB, ok := b.(BucketConfigBackend); ok {
		return cfgB.DeleteBucketOwnershipControls(ctx, bucket)
	}
	return ErrNoSuchBucket
}
