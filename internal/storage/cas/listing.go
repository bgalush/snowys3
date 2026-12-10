package cas

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

// ListObjectsV2 lists objects in strict UTF-8 byte order (COLLATE BINARY) with prefix filtering
// and S3 Delimiter CommonPrefix grouping.
func (b *Backend) ListObjectsV2(ctx context.Context, in storage.ListObjectsInput) (storage.ListObjectsOutput, error) {
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}

	maxKeys, err := resolveListLimit(in.MaxKeys)
	if err != nil {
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

	cursor := in.StartAfter
	if in.ContinuationToken != "" {
		cursor = in.ContinuationToken
	}

	if in.Delimiter == "" {
		return listObjectsFlat(ctx, bucket.ID, in.Prefix, cursor, maxKeys, out)
	}
	return listObjectsDelimited(ctx, bucket.ID, in.Prefix, in.Delimiter, cursor, maxKeys, out)
}

func listObjectsFlat(ctx context.Context, bucketID int64, prefix, cursor string, maxKeys int, out storage.ListObjectsOutput) (storage.ListObjectsOutput, error) {
	rows, err := selectObjectListBatch(ctx, bucketID, prefix, cursor, maxKeys+1)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}
	if len(rows) > maxKeys {
		out.IsTruncated = true
		rows = rows[:maxKeys]
	}
	out.Contents = make([]storage.Object, 0, len(rows))
	for _, row := range rows {
		obj, convErr := row.toStorageObject()
		if convErr != nil {
			return storage.ListObjectsOutput{}, convErr
		}
		out.Contents = append(out.Contents, obj)
	}
	out.KeyCount = len(out.Contents)
	if out.IsTruncated && len(out.Contents) > 0 {
		out.NextContinuationToken = out.Contents[len(out.Contents)-1].Key
	}
	return out, nil
}

type casObjectListAcc struct {
	prefix    string
	delimiter string
	cursor    string
	maxKeys   int
	out       *storage.ListObjectsOutput
	slotCount int
	activeCP  string
	lastKey   string
}

func (a *casObjectListAcc) add(row objectRow) (truncated bool, err error) {
	rest := strings.TrimPrefix(row.Key, a.prefix)
	if idx := strings.Index(rest, a.delimiter); idx >= 0 {
		cp := a.prefix + rest[:idx+len(a.delimiter)]
		if cp <= a.cursor || cp == a.activeCP {
			a.lastKey = row.Key
			return false, nil
		}
		if a.slotCount >= a.maxKeys {
			a.truncate()
			return true, nil
		}
		a.activeCP = cp
		a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
		a.slotCount++
		a.lastKey = row.Key
		return false, nil
	}

	a.activeCP = ""
	if a.slotCount >= a.maxKeys {
		a.truncate()
		return true, nil
	}
	obj, convErr := row.toStorageObject()
	if convErr != nil {
		return false, convErr
	}
	a.out.Contents = append(a.out.Contents, obj)
	a.slotCount++
	a.lastKey = row.Key
	return false, nil
}

func (a *casObjectListAcc) truncate() {
	a.out.IsTruncated = true
	a.out.NextContinuationToken = a.lastKey
	a.out.KeyCount = len(a.out.Contents) + len(a.out.CommonPrefixes)
}

func listObjectsDelimited(ctx context.Context, bucketID int64, prefix, delimiter, cursor string, maxKeys int, out storage.ListObjectsOutput) (storage.ListObjectsOutput, error) {
	batchLimit := min(max(maxKeys*2, 256), maxListLimit)
	acc := &casObjectListAcc{
		prefix:    prefix,
		delimiter: delimiter,
		cursor:    cursor,
		maxKeys:   maxKeys,
		out:       &out,
	}
	batchCur := cursor

	for {
		rows, err := selectObjectListBatch(ctx, bucketID, prefix, batchCur, batchLimit)
		if err != nil {
			return storage.ListObjectsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			truncated, addErr := acc.add(row)
			if addErr != nil {
				return storage.ListObjectsOutput{}, addErr
			}
			if truncated {
				return out, nil
			}
		}

		if len(rows) < batchLimit {
			break
		}
		batchCur = rows[len(rows)-1].Key
	}

	out.KeyCount = len(out.Contents) + len(out.CommonPrefixes)
	return out, nil
}

// ListObjectVersions lists object versions and delete markers ordered by key ASC
// (COLLATE BINARY) and newest-first within each key (created_at DESC, id DESC).
func (b *Backend) ListObjectVersions(ctx context.Context, in storage.ListObjectVersionsInput) (storage.ListObjectVersionsOutput, error) {
	if in.VersionIDMarker != "" && in.KeyMarker == "" {
		return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: version-id-marker requires key-marker", storage.ErrInvalidArgument)
	}
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	maxKeys, err := resolveListLimit(in.MaxKeys)
	if err != nil {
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

	cur, err := resolveVersionCursor(ctx, bucket.ID, in.KeyMarker, in.VersionIDMarker)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	batchLimit := min(max(maxKeys*2, 256), maxListLimit)
	if in.Delimiter == "" {
		batchLimit = maxKeys + 1
	}

	acc := sqlitecommon.NewVersionListAcc(in, maxKeys, &out)

	for {
		rows, err := selectObjectVersionBatch(ctx, bucket.ID, in.Prefix, cur, batchLimit)
		if err != nil {
			return storage.ListObjectVersionsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			if acc.Add(row.toVersionListItem()) {
				return out, nil
			}
		}

		if len(rows) < batchLimit {
			break
		}
		lastRow := rows[len(rows)-1]
		cur = versionCursor{
			key:       lastRow.Key,
			hasSub:    true,
			createdAt: lastRow.CreatedAt.UTC(),
			id:        lastRow.ID,
		}
	}

	return out, nil
}

// ListLifecycleObjectPage returns a bounded page of distinct object keys strictly
// greater than in.AfterKey (COLLATE BINARY) with all of their versions ordered newest-first,
// without acquiring the SQLite WriterGate.
func (b *Backend) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	bucket, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	limit := storage.NormalizeLifecyclePageLimit(in.Limit)

	var (
		keyQuery string
		keyArgs  []any
	)
	if in.AfterKey == "" {
		keyQuery = `
			SELECT DISTINCT key
			FROM objects
			WHERE bucket_id = ?
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?
		`
		keyArgs = []any{bucket.ID, limit + 1}
	} else {
		keyQuery = `
			SELECT DISTINCT key
			FROM objects
			WHERE bucket_id = ? AND key > ? COLLATE BINARY
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?
		`
		keyArgs = []any{bucket.ID, in.AfterKey, limit + 1}
	}

	keys, err := db.Select[string](ctx, keyQuery, keyArgs...)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	if len(keys) == 0 {
		return storage.ListLifecycleObjectPageOutput{}, nil
	}

	hasMore := len(keys) > limit
	if hasMore {
		keys = keys[:limit]
	}
	firstKey := keys[0]
	lastKey := keys[len(keys)-1]

	type lifecycleRow struct {
		Key             string     `db:"key"`
		VersionID       string     `db:"version_id"`
		IsLatest        bool       `db:"is_latest"`
		IsDeleteMarker  bool       `db:"is_delete_marker"`
		NoncurrentSince *time.Time `db:"noncurrent_since"`
		Size            int64      `db:"size"`
		ETag            string     `db:"etag"`
		TagsJSON        string     `db:"tags_json"`
		RetentionMode   *string    `db:"retention_mode"`
		RetainUntilDate *time.Time `db:"retain_until_date"`
		LegalHoldStatus *string    `db:"legal_hold_status"`
		CreatedAt       time.Time  `db:"created_at"`
		UpdatedAt       time.Time  `db:"updated_at"`
	}

	rows, err := db.Select[lifecycleRow](ctx, `
		SELECT key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, tags_json,
		       retention_mode, retain_until_date, legal_hold_status, created_at, updated_at
		FROM objects
		WHERE bucket_id = ? AND key >= ? COLLATE BINARY AND key <= ? COLLATE BINARY
		ORDER BY key COLLATE BINARY ASC, created_at DESC, id DESC
	`, bucket.ID, firstKey, lastKey)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	groups := make([]storage.LifecycleKeyGroup, 0, len(keys))
	for _, r := range rows {
		tags, err := storage.DecodeTagsJSON(r.TagsJSON)
		if err != nil {
			return storage.ListLifecycleObjectPageOutput{}, err
		}
		ver := storage.LifecycleObjectVersion{
			Key:             r.Key,
			VersionID:       r.VersionID,
			IsLatest:        r.IsLatest,
			IsDeleteMarker:  r.IsDeleteMarker,
			Size:            r.Size,
			ETag:            r.ETag,
			CreatedAt:       r.CreatedAt,
			UpdatedAt:       r.UpdatedAt,
			NoncurrentSince: r.NoncurrentSince,
			Tags:            tags,
			RetentionMode:   storage.LockMode(sqlitecommon.DerefString(r.RetentionMode)),
			RetainUntilDate: r.RetainUntilDate,
			LegalHoldStatus: storage.LegalHoldStatus(sqlitecommon.DerefString(r.LegalHoldStatus)),
		}
		if len(groups) == 0 || groups[len(groups)-1].Key != r.Key {
			groups = append(groups, storage.LifecycleKeyGroup{
				Key:      r.Key,
				Versions: []storage.LifecycleObjectVersion{ver},
			})
			continue
		}
		g := &groups[len(groups)-1]
		if ver.IsLatest && len(g.Versions) > 0 && !g.Versions[0].IsLatest {
			g.Versions = append([]storage.LifecycleObjectVersion{ver}, g.Versions...)
		} else {
			g.Versions = append(g.Versions, ver)
		}
	}

	out := storage.ListLifecycleObjectPageOutput{
		Keys:    groups,
		HasMore: hasMore,
	}
	if hasMore {
		out.NextAfterKey = lastKey
	}
	return out, nil
}
