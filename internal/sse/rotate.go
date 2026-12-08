package sse

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
)

// DefaultRotateBatchSize is the default number of rows processed per bounded
// WriterGate transaction during key rotation.
const DefaultRotateBatchSize = 256

// RotateResult summarizes the outcome of a database key-rotation pass.
type RotateResult struct {
	RewrappedBlobs       int64 `json:"rewrapped_blobs"`
	RewrappedCredentials int64 `json:"rewrapped_credentials"`
	SkippedCurrent       int64 `json:"skipped_current"`
}

// CredentialRewrapper re-wraps an encv1: S3 credential secret onto the current master key.
// Implemented by *s3auth.SecretCodec once ReencodeSecret is exposed.
type CredentialRewrapper interface {
	HasPersistentKey() bool
	ReencodeSecret(accessKeyID string, userID int64, stored string) (newStored string, rotated bool, err error)
}

type blobRotateRow struct {
	ID          int64   `db:"id"`
	WrappedDEK  string  `db:"wrapped_dek"`
	NoncePrefix *string `db:"nonce_prefix"`
}

type blobRotateUpdate struct {
	id         int64
	oldWrapped string
	newWrapped string
}

type credRotateRow struct {
	ID              int64  `db:"id"`
	UserID          int64  `db:"user_id"`
	AccessKeyID     string `db:"access_key_id"`
	SecretAccessKey string `db:"secret_access_key"`
}

type credRotateUpdate struct {
	id        int64
	oldStored string
	newStored string
}

// RotateDatabaseKeys re-wraps all blobs.wrapped_dek rows and encv1: s3_credentials
// rows encrypted under a previous master key onto the current persistent master key.
// Work executes in bounded batches, acquiring gate.Write only for the update batch
// and releasing WriterGate between batches so live traffic is never starved.
//
// Both keyRing and credCodec MUST hold persistent keys; ephemeral or disabled rings
// fail closed with ErrRotationRequiresPersistentKey.
func RotateDatabaseKeys(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	keyRing *KeyRing,
	credCodec CredentialRewrapper,
	batchSize int,
) (RotateResult, error) {
	var res RotateResult
	if keyRing == nil || !keyRing.HasPersistentKey() || credCodec == nil || !credCodec.HasPersistentKey() {
		return res, ErrRotationRequiresPersistentKey
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if batchSize <= 0 {
		batchSize = DefaultRotateBatchSize
	}

	if err := rotateBlobBatchLoop(ctx, gate, keyRing, batchSize, &res); err != nil {
		return res, err
	}
	if err := rotateCredentialBatchLoop(ctx, gate, credCodec, batchSize, &res); err != nil {
		return res, err
	}
	return res, nil
}

func rotateBlobBatchLoop(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	keyRing *KeyRing,
	batchSize int,
	res *RotateResult,
) error {
	var lastID int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		rows, err := db.Select[blobRotateRow](ctx, `
			SELECT id, wrapped_dek, nonce_prefix
			FROM blobs
			WHERE wrapped_dek IS NOT NULL AND id > ?
			ORDER BY id ASC
			LIMIT ?
		`, lastID, batchSize)
		if err != nil {
			return fmt.Errorf("sse: query encrypted blobs: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}

		updates, skipped, err := prepareBlobUpdates(keyRing, rows)
		if err != nil {
			return err
		}
		res.SkippedCurrent += skipped

		if len(updates) > 0 {
			applied, err := applyBlobUpdates(ctx, gate, updates)
			if err != nil {
				return err
			}
			res.RewrappedBlobs += applied
		}

		lastID = rows[len(rows)-1].ID
		if len(rows) < batchSize {
			return nil
		}
	}
}

func prepareBlobUpdates(keyRing *KeyRing, rows []blobRotateRow) ([]blobRotateUpdate, int64, error) {
	updates := make([]blobRotateUpdate, 0, len(rows))
	var skipped int64

	for _, row := range rows {
		if row.NoncePrefix == nil {
			return nil, skipped, fmt.Errorf("sse: blob %d missing nonce_prefix: %w", row.ID, ErrInvalidNoncePrefix)
		}
		noncePrefix, err := DecodeNoncePrefix(*row.NoncePrefix)
		if err != nil {
			return nil, skipped, fmt.Errorf("sse: blob %d invalid nonce_prefix: %w", row.ID, err)
		}
		newWrapped, rotated, err := keyRing.RewrapDEK(row.WrappedDEK, noncePrefix)
		if err != nil {
			return nil, skipped, fmt.Errorf("sse: rewrap blob %d DEK: %w", row.ID, err)
		}
		if !rotated {
			skipped++
			continue
		}
		updates = append(updates, blobRotateUpdate{
			id:         row.ID,
			oldWrapped: row.WrappedDEK,
			newWrapped: newWrapped,
		})
	}
	return updates, skipped, nil
}

func applyBlobUpdates(ctx context.Context, gate *sqlitex.WriterGate, updates []blobRotateUpdate) (int64, error) {
	now := rotateNowUTC(ctx)
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
		var applied int64
		for _, u := range updates {
			execRes, err := db.Exec(txCtx, `
				UPDATE blobs
				SET wrapped_dek = ?, updated_at = ?
				WHERE id = ? AND wrapped_dek = ?
			`, u.newWrapped, now, u.id, u.oldWrapped)
			if err != nil {
				return applied, fmt.Errorf("sse: update blob %d wrapped_dek: %w", u.id, err)
			}
			affected, _ := execRes.RowsAffected()
			applied += affected
		}
		return applied, nil
	})
}

func rotateCredentialBatchLoop(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	credCodec CredentialRewrapper,
	batchSize int,
	res *RotateResult,
) error {
	var lastID int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		rows, err := db.Select[credRotateRow](ctx, `
			SELECT id, user_id, access_key_id, secret_access_key
			FROM s3_credentials
			WHERE secret_access_key LIKE 'encv1:%' AND id > ?
			ORDER BY id ASC
			LIMIT ?
		`, lastID, batchSize)
		if err != nil {
			return fmt.Errorf("sse: query encrypted s3_credentials: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}

		updates, skipped, err := prepareCredentialUpdates(credCodec, rows)
		if err != nil {
			return err
		}
		res.SkippedCurrent += skipped

		if len(updates) > 0 {
			applied, err := applyCredentialUpdates(ctx, gate, updates)
			if err != nil {
				return err
			}
			res.RewrappedCredentials += applied
		}

		lastID = rows[len(rows)-1].ID
		if len(rows) < batchSize {
			return nil
		}
	}
}

func prepareCredentialUpdates(credCodec CredentialRewrapper, rows []credRotateRow) ([]credRotateUpdate, int64, error) {
	updates := make([]credRotateUpdate, 0, len(rows))
	var skipped int64

	for _, row := range rows {
		newStored, rotated, err := credCodec.ReencodeSecret(row.AccessKeyID, row.UserID, row.SecretAccessKey)
		if err != nil {
			return nil, skipped, fmt.Errorf("sse: rewrap credential %d: %w", row.ID, err)
		}
		if !rotated {
			skipped++
			continue
		}
		updates = append(updates, credRotateUpdate{
			id:        row.ID,
			oldStored: row.SecretAccessKey,
			newStored: newStored,
		})
	}
	return updates, skipped, nil
}

func applyCredentialUpdates(ctx context.Context, gate *sqlitex.WriterGate, updates []credRotateUpdate) (int64, error) {
	now := rotateNowUTC(ctx)
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
		var applied int64
		for _, u := range updates {
			execRes, err := db.Exec(txCtx, `
				UPDATE s3_credentials
				SET secret_access_key = ?, updated_at = ?
				WHERE id = ? AND secret_access_key = ?
			`, u.newStored, now, u.id, u.oldStored)
			if err != nil {
				return applied, fmt.Errorf("sse: update s3_credentials %d: %w", u.id, err)
			}
			affected, _ := execRes.RowsAffected()
			applied += affected
		}
		return applied, nil
	})
}

func rotateNowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}
