package cas

import (
	"context"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/sqlitecommon"
)

// GetObjectRetention returns the retention configuration of an object version in a `cas` bucket.
func (b *Backend) GetObjectRetention(ctx context.Context, in storage.GetObjectRetentionInput) (storage.ObjectRetention, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectRetention{}, err
	}
	bkt, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ObjectRetention{}, err
	}
	if !bkt.ObjectLockEnabled {
		return storage.ObjectRetention{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	row, err := sqlitecommon.SelectObjectRowForSubresource(ctx, bkt.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectRetention{}, err
	}
	ret := storage.ObjectRetentionFromColumns(row.RetentionMode, row.RetainUntilDate)
	if ret == nil {
		return storage.ObjectRetention{}, storage.ErrNoSuchObjectLockConfiguration
	}
	return *ret, nil
}

// PutObjectRetention atomically validates WORM transitions and updates retention on an object version
// in a `cas` bucket without modifying LastModified.
func (b *Backend) PutObjectRetention(ctx context.Context, in storage.PutObjectRetentionInput) error {
	if err := validateCASKey(in.Key); err != nil {
		return err
	}
	if in.Retention != nil {
		if err := storage.ValidateWriteObjectLockSyntax(in.Retention, ""); err != nil {
			return err
		}
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return err
		}
		if !bkt.ObjectLockEnabled {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
		}
		row, err := sqlitecommon.SelectObjectRowForSubresource(txCtx, bkt.ID, in.Key, in.VersionID)
		if err != nil {
			return err
		}
		existing := storage.ObjectRetentionFromColumns(row.RetentionMode, row.RetainUntilDate)
		nextRet, err := storage.ValidateRetentionTransition(existing, in.Retention, in.BypassGovernanceRetention, date.Now(txCtx).UTC())
		if err != nil {
			return err
		}
		retMode, retainUntil := storage.RetentionColumns(nextRet)
		_, err = db.Exec(txCtx, `
			UPDATE objects
			SET retention_mode = ?, retain_until_date = ?
			WHERE id = ?
		`, retMode, retainUntil, row.ID)
		return err
	})
}

// GetObjectLegalHold returns the legal hold status of an object version in a `cas` bucket.
func (b *Backend) GetObjectLegalHold(ctx context.Context, in storage.GetObjectLegalHoldInput) (storage.ObjectLegalHold, error) {
	if err := validateCASKey(in.Key); err != nil {
		return storage.ObjectLegalHold{}, err
	}
	bkt, err := selectCASBucketByName(ctx, in.Bucket)
	if err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if !bkt.ObjectLockEnabled {
		return storage.ObjectLegalHold{}, storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	row, err := sqlitecommon.SelectObjectRowForSubresource(ctx, bkt.ID, in.Key, in.VersionID)
	if err != nil {
		return storage.ObjectLegalHold{}, err
	}
	if row.LegalHoldStatus == nil || *row.LegalHoldStatus == "" {
		return storage.ObjectLegalHold{}, storage.ErrNoSuchObjectLockConfiguration
	}
	return storage.ObjectLegalHold{Status: storage.LegalHoldStatus(*row.LegalHoldStatus)}, nil
}

// PutObjectLegalHold sets the legal hold status ("ON" or "OFF") on an object version
// in a `cas` bucket without modifying LastModified.
func (b *Backend) PutObjectLegalHold(ctx context.Context, in storage.PutObjectLegalHoldInput) error {
	if err := validateCASKey(in.Key); err != nil {
		return err
	}
	if err := storage.ValidateLegalHoldStatus(in.Status); err != nil {
		return err
	}
	return b.gate.Write(ctx, func(txCtx context.Context) error {
		bkt, err := selectCASBucketByName(txCtx, in.Bucket)
		if err != nil {
			return err
		}
		if !bkt.ObjectLockEnabled {
			return storage.NewS3Error(storage.ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
		}
		row, err := sqlitecommon.SelectObjectRowForSubresource(txCtx, bkt.ID, in.Key, in.VersionID)
		if err != nil {
			return err
		}
		_, err = db.Exec(txCtx, "UPDATE objects SET legal_hold_status = ? WHERE id = ?", string(in.Status), row.ID)
		return err
	})
}
