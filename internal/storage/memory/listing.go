package memory

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

// ListObjectsV2 lists objects in strict UTF-8 byte order with delimiter grouping and pagination.
func (b *Backend) ListObjectsV2(ctx context.Context, in storage.ListObjectsInput) (storage.ListObjectsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListObjectsOutput{}, err
	}

	maxKeys := 1000
	if in.MaxKeys != nil {
		if *in.MaxKeys < 0 {
			return storage.ListObjectsOutput{}, fmt.Errorf("%w: max-keys cannot be negative", storage.ErrInvalidArgument)
		}
		maxKeys = min(*in.MaxKeys, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListObjectsOutput{}, err
	}

	out := storage.ListObjectsOutput{
		Name:              in.Bucket,
		Prefix:            in.Prefix,
		Delimiter:         in.Delimiter,
		ContinuationToken: in.ContinuationToken,
		StartAfter:        in.StartAfter,
		MaxKeys:           maxKeys,
	}
	if maxKeys == 0 {
		return out, nil
	}

	marker := in.StartAfter
	if in.ContinuationToken != "" {
		marker = in.ContinuationToken
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListObjectsOutput{}, storage.ErrNoSuchBucket
	}

	keys := collectSortedKeysAfter(mb.objects, in.Prefix, marker)

	seenPrefixes := make(map[string]struct{})
	var lastEmittedKey string
	var activeCP string
	var activeCPLastKey string

	for _, k := range keys {
		if activeCP != "" && strings.HasPrefix(k, activeCP) {
			activeCPLastKey = k
			continue
		}
		activeCP = ""

		if out.KeyCount >= maxKeys {
			out.IsTruncated = true
			out.NextContinuationToken = firstNonEmpty(activeCPLastKey, lastEmittedKey)
			break
		}

		if in.Delimiter != "" {
			if cp, matched := matchCommonPrefix(k, in.Prefix, in.Delimiter); matched {
				if cp <= marker {
					continue
				}
				if _, seen := seenPrefixes[cp]; seen {
					activeCPLastKey = k
					continue
				}
				seenPrefixes[cp] = struct{}{}
				out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
				out.KeyCount++
				lastEmittedKey = k
				activeCP = cp
				activeCPLastKey = k
				continue
			}
		}

		activeCPLastKey = ""
		out.Contents = append(out.Contents, cloneObject(mb.objects[k][0].obj))
		out.KeyCount++
		lastEmittedKey = k
	}

	return out, nil
}

// ListObjectVersions lists object versions and delete markers ordered by key ASC
// and newest-first within each key, with delimiter grouping and cursor pagination.
func (b *Backend) ListObjectVersions(ctx context.Context, in storage.ListObjectVersionsInput) (storage.ListObjectVersionsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}
	if in.VersionIDMarker != "" && in.KeyMarker == "" {
		return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: version-id-marker requires key-marker", storage.ErrInvalidArgument)
	}

	maxKeys := 1000
	if in.MaxKeys != nil {
		if *in.MaxKeys < 0 {
			return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: max-keys cannot be negative", storage.ErrInvalidArgument)
		}
		maxKeys = min(*in.MaxKeys, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	out := storage.ListObjectVersionsOutput{
		Name:            in.Bucket,
		Prefix:          in.Prefix,
		Delimiter:       in.Delimiter,
		KeyMarker:       in.KeyMarker,
		VersionIDMarker: in.VersionIDMarker,
		MaxKeys:         maxKeys,
	}
	if maxKeys == 0 {
		return out, nil
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListObjectVersionsOutput{}, storage.ErrNoSuchBucket
	}

	keys := collectSortedVersionKeys(mb.objects, in.Prefix, in.KeyMarker, in.VersionIDMarker)
	acc := sqlitecommon.NewVersionListAcc(in, maxKeys, &out)

	for _, k := range keys {
		versions := mb.objects[k]
		startIdx := versionStartIndex(k, versions, in.KeyMarker, in.VersionIDMarker)
		if startIdx < 0 {
			continue
		}
		for _, v := range versions[startIdx:] {
			if acc.Add(sqlitecommon.VersionListItem{
				Key:            v.obj.Key,
				VersionID:      v.obj.VersionID,
				IsLatest:       v.obj.IsLatest,
				IsDeleteMarker: v.obj.IsDeleteMarker,
				Size:           v.obj.Size,
				ETag:           v.obj.ETag,
				LastModified:   v.obj.UpdatedAt,
				Retention:      storage.CloneObjectRetention(v.obj.Retention),
				LegalHold:      v.obj.LegalHold,
			}) {
				return out, nil
			}
		}
	}

	return out, nil
}

// ListLifecycleObjectPage returns a bounded page of distinct object keys strictly
// greater than in.AfterKey with deep-cloned version histories ordered newest-first.
func (b *Backend) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	limit := storage.NormalizeLifecyclePageLimit(in.Limit)

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListLifecycleObjectPageOutput{}, storage.ErrNoSuchBucket
	}

	keys := make([]string, 0, len(mb.objects))
	for k, versions := range mb.objects {
		if len(versions) == 0 {
			continue
		}
		if in.AfterKey != "" && k <= in.AfterKey {
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return storage.ListLifecycleObjectPageOutput{}, nil
	}
	slices.Sort(keys)

	hasMore := len(keys) > limit
	if hasMore {
		keys = keys[:limit]
	}

	groups := make([]storage.LifecycleKeyGroup, 0, len(keys))
	for _, k := range keys {
		srcVersions := mb.objects[k]
		versions := make([]storage.LifecycleObjectVersion, 0, len(srcVersions))
		for _, mo := range srcVersions {
			var (
				retMode     storage.LockMode
				retainUntil *time.Time
			)
			if mo.obj.Retention != nil {
				retMode = mo.obj.Retention.Mode
				t := mo.obj.Retention.RetainUntilDate.UTC()
				retainUntil = &t
			}
			versions = append(versions, storage.LifecycleObjectVersion{
				Key:             mo.obj.Key,
				VersionID:       mo.obj.VersionID,
				IsLatest:        mo.obj.IsLatest,
				IsDeleteMarker:  mo.obj.IsDeleteMarker,
				Size:            mo.obj.Size,
				ETag:            mo.obj.ETag,
				CreatedAt:       mo.obj.CreatedAt,
				UpdatedAt:       mo.obj.UpdatedAt,
				NoncurrentSince: cloneTimePtr(mo.obj.NoncurrentSince),
				Tags:            cloneMap(mo.tags),
				RetentionMode:   retMode,
				RetainUntilDate: retainUntil,
				LegalHoldStatus: mo.obj.LegalHold,
			})
		}
		groups = append(groups, storage.LifecycleKeyGroup{
			Key:      k,
			Versions: versions,
		})
	}

	out := storage.ListLifecycleObjectPageOutput{
		Keys:    groups,
		HasMore: hasMore,
	}
	if hasMore {
		out.NextAfterKey = keys[len(keys)-1]
	}
	return out, nil
}

// ListMultipartUploads lists active multipart uploads ordered by (key, upload_id) with delimiter grouping.
func (b *Backend) ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListMultipartUploadsOutput{}, err
	}

	maxUploads := 1000
	if in.MaxUploads != nil {
		if *in.MaxUploads < 0 {
			return storage.ListMultipartUploadsOutput{}, fmt.Errorf("%w: max-uploads cannot be negative", storage.ErrInvalidArgument)
		}
		maxUploads = min(*in.MaxUploads, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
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

	b.mu.Lock()
	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		b.mu.Unlock()
		return storage.ListMultipartUploadsOutput{}, storage.ErrNoSuchBucket
	}
	items := collectSortedUploadsLocked(mb, in, nowUTC(ctx))
	b.mu.Unlock()

	paginateMultipartUploads(items, in, maxUploads, &out)
	return out, nil
}

// ListParts lists staged parts for a multipart upload ordered by part_number ASC.
func (b *Backend) ListParts(ctx context.Context, in storage.ListPartsInput) (storage.ListPartsOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListPartsOutput{}, err
	}
	if err := validateKey(in.Key); err != nil {
		return storage.ListPartsOutput{}, err
	}

	maxParts := 1000
	if in.MaxParts != nil {
		if *in.MaxParts < 0 {
			return storage.ListPartsOutput{}, fmt.Errorf("%w: max-parts cannot be negative", storage.ErrInvalidArgument)
		}
		maxParts = min(*in.MaxParts, 1000)
	}

	if _, err := b.ensureBucket(ctx, in.Bucket); err != nil {
		return storage.ListPartsOutput{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	mb, exists := b.buckets[in.Bucket]
	if !exists || mb.deleting {
		return storage.ListPartsOutput{}, storage.ErrNoSuchBucket
	}
	up, upErr := lookupActiveUploadLocked(mb, in.UploadID, in.Key, nowUTC(ctx))
	if upErr != nil {
		return storage.ListPartsOutput{}, upErr
	}

	out := storage.ListPartsOutput{
		Bucket:            in.Bucket,
		Key:               in.Key,
		UploadID:          in.UploadID,
		ChecksumAlgorithm: up.upload.ChecksumAlgorithm,
		ChecksumType:      up.upload.ChecksumType,
		PartNumberMarker:  in.PartNumberMarker,
		MaxParts:          maxParts,
	}
	if maxParts == 0 {
		return out, nil
	}

	parts := make([]storage.MultipartPart, 0, len(up.parts))
	for _, mp := range up.parts {
		if mp.part.PartNumber > in.PartNumberMarker {
			parts = append(parts, mp.part)
		}
	}
	slices.SortFunc(parts, func(a, b storage.MultipartPart) int {
		return a.PartNumber - b.PartNumber
	})

	if len(parts) > maxParts {
		out.IsTruncated = true
		parts = parts[:maxParts]
		out.NextPartNumberMarker = parts[len(parts)-1].PartNumber
	}
	out.Parts = parts
	return out, nil
}

func uploadMatchesListFilter(u storage.MultipartUpload, in storage.ListMultipartUploadsInput, now time.Time) bool {
	if !in.IncludeExpired && !u.ExpiresAt.IsZero() && !now.Before(u.ExpiresAt) {
		return false
	}
	if !strings.HasPrefix(u.Key, in.Prefix) {
		return false
	}
	if in.KeyMarker == "" {
		return true
	}
	if in.UploadIDMarker == "" {
		return u.Key > in.KeyMarker
	}
	return u.Key > in.KeyMarker || (u.Key == in.KeyMarker && u.UploadID > in.UploadIDMarker)
}

func collectSortedUploadsLocked(mb *memBucket, in storage.ListMultipartUploadsInput, now time.Time) []storage.MultipartUpload {
	items := make([]storage.MultipartUpload, 0, len(mb.uploads))
	for _, up := range mb.uploads {
		if uploadMatchesListFilter(up.upload, in, now) {
			items = append(items, cloneMultipartUpload(up.upload))
		}
	}
	slices.SortFunc(items, func(a, b storage.MultipartUpload) int {
		if c := strings.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		return strings.Compare(a.UploadID, b.UploadID)
	})
	return items
}

func paginateMultipartUploads(items []storage.MultipartUpload, in storage.ListMultipartUploadsInput, maxUploads int, out *storage.ListMultipartUploadsOutput) {
	seenPrefixes := make(map[string]struct{})
	emitted := 0
	var lastKey, lastUploadID string
	var activeCP, activeCPLastKey, activeCPLastUploadID string

	for _, u := range items {
		if activeCP != "" && strings.HasPrefix(u.Key, activeCP) {
			activeCPLastKey = u.Key
			activeCPLastUploadID = u.UploadID
			continue
		}
		activeCP = ""

		if emitted >= maxUploads {
			out.IsTruncated = true
			if activeCPLastKey != "" {
				out.NextKeyMarker = activeCPLastKey
				out.NextUploadIDMarker = activeCPLastUploadID
			} else {
				out.NextKeyMarker = lastKey
				out.NextUploadIDMarker = lastUploadID
			}
			return
		}

		if in.Delimiter != "" {
			if cp, matched := matchCommonPrefix(u.Key, in.Prefix, in.Delimiter); matched {
				if _, seen := seenPrefixes[cp]; seen {
					activeCPLastKey = u.Key
					activeCPLastUploadID = u.UploadID
					continue
				}
				seenPrefixes[cp] = struct{}{}
				out.CommonPrefixes = append(out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
				emitted++
				lastKey = u.Key
				lastUploadID = u.UploadID
				activeCP = cp
				activeCPLastKey = u.Key
				activeCPLastUploadID = u.UploadID
				continue
			}
		}

		activeCPLastKey = ""
		activeCPLastUploadID = ""
		out.Uploads = append(out.Uploads, u)
		emitted++
		lastKey = u.Key
		lastUploadID = u.UploadID
	}
}

func versionStartIndex(key string, versions []*memObject, keyMarker, versionIDMarker string) int {
	if keyMarker == "" || key != keyMarker || versionIDMarker == "" {
		return 0
	}
	idx := findMemVersionIdxLocked(versions, versionIDMarker)
	if idx < 0 {
		return -1
	}
	return idx + 1
}

func collectSortedKeysAfter(objs map[string][]*memObject, prefix, marker string) []string {
	keys := make([]string, 0, len(objs))
	for k, versions := range objs {
		if len(versions) == 0 || versions[0].obj.IsDeleteMarker {
			continue
		}
		if strings.HasPrefix(k, prefix) && k > marker {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func collectSortedVersionKeys(objs map[string][]*memObject, prefix, keyMarker, versionIDMarker string) []string {
	keys := make([]string, 0, len(objs))
	for k, versions := range objs {
		if len(versions) == 0 || !strings.HasPrefix(k, prefix) {
			continue
		}
		if keyMarker != "" {
			if versionIDMarker == "" {
				if k <= keyMarker {
					continue
				}
			} else if k < keyMarker {
				continue
			}
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func matchCommonPrefix(key, prefix, delimiter string) (string, bool) {
	rest := key[len(prefix):]
	idx := strings.Index(rest, delimiter)
	if idx < 0 {
		return "", false
	}
	return prefix + rest[:idx+len(delimiter)], true
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
