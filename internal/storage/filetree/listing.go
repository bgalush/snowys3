package filetree

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

type listObjectsAcc struct {
	prefix          string
	delimiter       string
	origCursor      string
	maxKeys         int
	out             *storage.ListObjectsOutput
	activeCP        string
	lastConsumedKey string
}

func (a *listObjectsAcc) truncate() bool {
	a.out.IsTruncated = true
	a.out.NextContinuationToken = a.lastConsumedKey
	return true
}

func (a *listObjectsAcc) add(obj storage.Object) bool {
	if a.delimiter != "" {
		rest := strings.TrimPrefix(obj.Key, a.prefix)
		if idx := strings.Index(rest, a.delimiter); idx >= 0 {
			cp := a.prefix + rest[:idx+len(a.delimiter)]
			if cp <= a.origCursor || cp == a.activeCP {
				a.lastConsumedKey = obj.Key
				return false
			}
			if a.out.KeyCount >= a.maxKeys {
				return a.truncate()
			}
			a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
			a.out.KeyCount++
			a.activeCP = cp
			a.lastConsumedKey = obj.Key
			return false
		}
	}

	if a.out.KeyCount >= a.maxKeys {
		return a.truncate()
	}
	a.activeCP = ""
	a.out.Contents = append(a.out.Contents, obj)
	a.out.KeyCount++
	a.lastConsumedKey = obj.Key
	return false
}

func (fb *FiletreeBackend) ListObjectsV2(ctx context.Context, in storage.ListObjectsInput) (storage.ListObjectsOutput, error) {
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}
	maxKeys, err := normalizeListLimit(in.MaxKeys)
	if err != nil {
		return storage.ListObjectsOutput{}, err
	}

	out := storage.ListObjectsOutput{
		Name:              b.Name,
		Prefix:            in.Prefix,
		Delimiter:         in.Delimiter,
		ContinuationToken: in.ContinuationToken,
		StartAfter:        in.StartAfter,
		MaxKeys:           maxKeys,
		Contents:          []storage.Object{},
		CommonPrefixes:    []storage.CommonPrefix{},
	}
	if maxKeys == 0 {
		return out, nil
	}

	origCursor := in.StartAfter
	if in.ContinuationToken != "" {
		origCursor = in.ContinuationToken
	}
	batchCur := origCursor

	acc := &listObjectsAcc{
		prefix:     in.Prefix,
		delimiter:  in.Delimiter,
		origCursor: origCursor,
		maxKeys:    maxKeys,
		out:        &out,
	}

	for {
		rows, err := selectObjectPage(ctx, b.ID, in.Prefix, batchCur, listBatchSize)
		if err != nil {
			return storage.ListObjectsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			obj, convErr := row.toStorage()
			if convErr != nil {
				return storage.ListObjectsOutput{}, convErr
			}
			if acc.add(obj) {
				return out, nil
			}
		}

		batchCur = rows[len(rows)-1].Key
		if len(rows) < listBatchSize {
			break
		}
	}

	return out, nil
}

func (fb *FiletreeBackend) ListObjectVersions(ctx context.Context, in storage.ListObjectVersionsInput) (storage.ListObjectVersionsOutput, error) {
	if in.VersionIDMarker != "" && in.KeyMarker == "" {
		return storage.ListObjectVersionsOutput{}, fmt.Errorf("%w: version-id-marker requires key-marker", storage.ErrInvalidArgument)
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}
	maxKeys, err := normalizeListLimit(in.MaxKeys)
	if err != nil {
		return storage.ListObjectVersionsOutput{}, err
	}

	out := storage.ListObjectVersionsOutput{
		Name:            b.Name,
		Prefix:          in.Prefix,
		Delimiter:       in.Delimiter,
		KeyMarker:       in.KeyMarker,
		VersionIDMarker: in.VersionIDMarker,
		MaxKeys:         maxKeys,
		Versions:        []storage.ObjectVersion{},
		DeleteMarkers:   []storage.DeleteMarkerEntry{},
		CommonPrefixes:  []storage.CommonPrefix{},
	}
	if maxKeys == 0 {
		return out, nil
	}

	batchCur := in.KeyMarker
	acc := sqlitecommon.NewVersionListAcc(in, maxKeys, &out)

	for {
		rows, err := selectObjectPage(ctx, b.ID, in.Prefix, batchCur, listBatchSize)
		if err != nil {
			return storage.ListObjectVersionsOutput{}, err
		}
		if len(rows) == 0 {
			break
		}

		for _, row := range rows {
			if acc.Add(sqlitecommon.VersionListItem{
				Key:          row.Key,
				VersionID:    storage.NullVersionID,
				IsLatest:     true,
				Size:         row.Size,
				ETag:         row.ETag,
				LastModified: row.UpdatedAt,
			}) {
				return out, nil
			}
		}

		batchCur = rows[len(rows)-1].Key
		if len(rows) < listBatchSize {
			break
		}
	}

	return out, nil
}

func (fb *FiletreeBackend) ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error) {
	if err := ctx.Err(); err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	b, err := fb.getBucket(ctx, in.Bucket)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}

	limit := storage.NormalizeLifecyclePageLimit(in.Limit)

	type lifecycleRow struct {
		Key             string     `db:"key"`
		VersionID       string     `db:"version_id"`
		IsLatest        bool       `db:"is_latest"`
		IsDeleteMarker  bool       `db:"is_delete_marker"`
		NoncurrentSince *time.Time `db:"noncurrent_since"`
		Size            int64      `db:"size"`
		ETag            string     `db:"etag"`
		TagsJSON        string     `db:"tags_json"`
		CreatedAt       time.Time  `db:"created_at"`
		UpdatedAt       time.Time  `db:"updated_at"`
	}

	var (
		query string
		args  []any
	)
	if in.AfterKey == "" {
		query = `
			SELECT key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, tags_json, created_at, updated_at
			FROM objects
			WHERE bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?`
		args = []any{b.ID, limit + 1}
	} else {
		query = `
			SELECT key, version_id, is_latest, is_delete_marker, noncurrent_since, size, etag, tags_json, created_at, updated_at
			FROM objects
			WHERE bucket_id = ? AND is_latest = 1 AND is_delete_marker = 0 AND key > ? COLLATE BINARY
			ORDER BY key COLLATE BINARY ASC
			LIMIT ?`
		args = []any{b.ID, in.AfterKey, limit + 1}
	}

	rows, err := db.Select[lifecycleRow](ctx, query, args...)
	if err != nil {
		return storage.ListLifecycleObjectPageOutput{}, err
	}
	if len(rows) == 0 {
		return storage.ListLifecycleObjectPageOutput{}, nil
	}

	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}

	groups := make([]storage.LifecycleKeyGroup, 0, len(rows))
	for _, r := range rows {
		tags, err := storage.DecodeTagsJSON(r.TagsJSON)
		if err != nil {
			return storage.ListLifecycleObjectPageOutput{}, err
		}
		groups = append(groups, storage.LifecycleKeyGroup{
			Key: r.Key,
			Versions: []storage.LifecycleObjectVersion{
				{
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
				},
			},
		})
	}

	out := storage.ListLifecycleObjectPageOutput{
		Keys:    groups,
		HasMore: hasMore,
	}
	if hasMore {
		out.NextAfterKey = rows[len(rows)-1].Key
	}
	return out, nil
}

func normalizeListLimit(raw *int) (int, error) {
	if raw == nil {
		return maxListLimit, nil
	}
	if *raw < 0 {
		return 0, fmt.Errorf("%w: negative max limit %d", storage.ErrInvalidArgument, *raw)
	}
	if *raw > maxListLimit {
		return maxListLimit, nil
	}
	return *raw, nil
}
