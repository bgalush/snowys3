package storage

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/db"
)

// SQLiteBucketRow is the canonical SQLite row projection for the `buckets` table,
// shared across storage.Store, SQLiteBucketConfigStore, cas, filetree, and memory.
type SQLiteBucketRow struct {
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
	OwnershipControls       *string   `db:"ownership_controls"`
	TagsJSON                string    `db:"tags_json"`
	LifecycleJSON           *string   `db:"lifecycle_json"`
	MaxBytes                int64     `db:"max_bytes"`
	MaxObjects              int64     `db:"max_objects"`
	LogicalBytes            int64     `db:"logical_bytes"`
	ObjectCount             int64     `db:"object_count"`
	DirtyScan               bool      `db:"dirty_scan"`
	CreatedAt               time.Time `db:"created_at"`
	UpdatedAt               time.Time `db:"updated_at"`
}

const sqliteBucketSelectColumns = `
	id, name, storage_type, owner_id, anonymous_access, cors_rules,
	versioning_status, object_lock_enabled, object_lock_default_mode,
	object_lock_default_days, object_lock_default_years, default_sse_algorithm,
	public_access_block_config, website_config, notification_config, ownership_controls, tags_json,
	lifecycle_json, max_bytes, max_objects, logical_bytes, object_count, dirty_scan,
	created_at, updated_at
`

// ToBucket converts a SQLiteBucketRow into a domain Bucket.
func (r SQLiteBucketRow) ToBucket() (Bucket, error) {
	var cors string
	if r.CORSRules != nil {
		cors = *r.CORSRules
	}
	var lifecycle string
	if r.LifecycleJSON != nil {
		lifecycle = *r.LifecycleJSON
	}
	var defaultSSE SSEAlgorithm
	if r.DefaultSSEAlgorithm != nil {
		defaultSSE = SSEAlgorithm(*r.DefaultSSEAlgorithm)
	}
	pab, err := DecodePublicAccessBlockJSON(r.PublicAccessBlockConfig)
	if err != nil {
		return Bucket{}, err
	}
	websiteCfg, err := DecodeWebsiteConfigJSON(r.WebsiteConfig)
	if err != nil {
		return Bucket{}, err
	}
	var ownershipControls string
	if r.OwnershipControls != nil {
		ownershipControls = *r.OwnershipControls
	}
	return Bucket{
		ID:                  r.ID,
		Name:                r.Name,
		StorageType:         StorageType(r.StorageType),
		OwnerID:             r.OwnerID,
		AnonymousAccess:     AnonymousAccess(r.AnonymousAccess),
		CORSRules:           cors,
		VersioningStatus:    VersioningStatus(r.VersioningStatus),
		ObjectLockEnabled:   r.ObjectLockEnabled,
		ObjectLockDefault:   ObjectLockDefaultFromColumns(r.ObjectLockDefaultMode, r.ObjectLockDefaultDays, r.ObjectLockDefaultYears),
		DefaultSSEAlgorithm: defaultSSE,
		PublicAccessBlock:   pab,
		WebsiteConfig:       websiteCfg,
		NotificationConfig:  r.NotificationConfig,
		OwnershipControls:   ownershipControls,
		LifecycleJSON:       lifecycle,
		MaxBytes:            r.MaxBytes,
		MaxObjects:          r.MaxObjects,
		LogicalBytes:        r.LogicalBytes,
		ObjectCount:         r.ObjectCount,
		DirtyScan:           r.DirtyScan,
		CreatedAt:           r.CreatedAt,
		UpdatedAt:           r.UpdatedAt,
	}, nil
}

// SelectSQLiteBucketRowByID loads a bucket row from SQLite by primary key ID, returning ErrNoSuchBucket if missing.
func SelectSQLiteBucketRowByID(ctx context.Context, id int64) (SQLiteBucketRow, error) {
	row, err := db.SelectOne[SQLiteBucketRow](ctx, `
		SELECT `+sqliteBucketSelectColumns+`
		FROM buckets
		WHERE id = ?
	`, id)
	if err != nil {
		if db.IsNotFound(err) {
			return SQLiteBucketRow{}, ErrNoSuchBucket
		}
		return SQLiteBucketRow{}, err
	}
	return row, nil
}

// SelectSQLiteBucketRowByName loads a bucket row from SQLite by name, returning ErrNoSuchBucket if missing.
func SelectSQLiteBucketRowByName(ctx context.Context, name string) (SQLiteBucketRow, error) {
	row, err := db.SelectOne[SQLiteBucketRow](ctx, `
		SELECT `+sqliteBucketSelectColumns+`
		FROM buckets
		WHERE name = ?
	`, name)
	if err != nil {
		if db.IsNotFound(err) {
			return SQLiteBucketRow{}, ErrNoSuchBucket
		}
		return SQLiteBucketRow{}, err
	}
	return row, nil
}

// SelectSQLiteBucketRowByNameAndKind loads a bucket row by name and verifies its StorageType matches kind.
func SelectSQLiteBucketRowByNameAndKind(ctx context.Context, name string, kind StorageType) (SQLiteBucketRow, error) {
	row, err := SelectSQLiteBucketRowByName(ctx, name)
	if err != nil {
		return SQLiteBucketRow{}, err
	}
	if StorageType(row.StorageType) != kind {
		return SQLiteBucketRow{}, fmt.Errorf("%w: bucket %q is %q, not %s", ErrConflict, name, row.StorageType, kind)
	}
	return row, nil
}

// ListSQLiteBucketRows lists all bucket rows ordered by name COLLATE BINARY ASC.
func ListSQLiteBucketRows(ctx context.Context) ([]SQLiteBucketRow, error) {
	return db.Select[SQLiteBucketRow](ctx, `
		SELECT `+sqliteBucketSelectColumns+`
		FROM buckets
		ORDER BY name COLLATE BINARY ASC
	`)
}
