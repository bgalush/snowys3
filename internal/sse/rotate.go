package sse

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/webhook"
)

// DefaultRotateBatchSize is the default number of rows processed per bounded
// WriterGate transaction during key rotation.
const DefaultRotateBatchSize = 256

const maxRecordedFailedIDs = 100

// ErrPartialRotation indicates that rotation completed its pass across all
// eligible tables/batches while skipping one or more undecryptable or malformed rows.
// The returned RotateResult contains exact counts of committed re-wraps, skipped
// already-current rows, and failed rows (with capped failed ID lists).
var ErrPartialRotation = errors.New("sse: one or more stored keys could not be rotated")

// RotateOptions configures a database key-rotation pass.
type RotateOptions struct {
	BatchSize    int
	DryRun       bool
	WebhookCodec WebhookRewrapper
}

// RotateResult summarizes the outcome of a database key-rotation pass.
type RotateResult struct {
	RewrappedBlobs       int64    `json:"rewrapped_blobs"`
	RewrappedCredentials int64    `json:"rewrapped_credentials"`
	RewrappedWebhooks    int64    `json:"rewrapped_webhooks"`
	SkippedCurrent       int64    `json:"skipped_current"`
	FailedBlobs          int64    `json:"failed_blobs,omitempty"`
	FailedCredentials    int64    `json:"failed_credentials,omitempty"`
	FailedWebhooks       int64    `json:"failed_webhooks,omitempty"`
	FailedBlobIDs        []int64  `json:"failed_blob_ids,omitempty"`
	FailedCredentialIDs  []int64  `json:"failed_credential_ids,omitempty"`
	FailedWebhookNames   []string `json:"failed_webhook_names,omitempty"`
}

// HasProgressOrFailures reports whether any rows were inspected, re-wrapped, or failed.
func (r RotateResult) HasProgressOrFailures() bool {
	return r.RewrappedBlobs > 0 ||
		r.RewrappedCredentials > 0 ||
		r.RewrappedWebhooks > 0 ||
		r.SkippedCurrent > 0 ||
		r.FailedBlobs > 0 ||
		r.FailedCredentials > 0 ||
		r.FailedWebhooks > 0
}

// CredentialRewrapper upgrades legacy plain: values or re-wraps encv1: S3
// credential secrets and session tokens onto the current persistent master key.
// Implemented by *s3auth.SecretCodec.
type CredentialRewrapper interface {
	HasPersistentKey() bool
	ReencodeSecret(accessKeyID string, userID int64, stored string) (newStored string, rotated bool, err error)
	ReencodeSessionToken(accessKeyID string, userID int64, stored string) (newStored string, rotated bool, err error)
}

// WebhookRewrapper re-wraps an encv1: webhook signing secret or auth token onto the current master key.
// Implemented by *webhook.SecretCodec.
type WebhookRewrapper interface {
	HasPersistentKey() bool
	ReencodeSecret(name, field, stored string) (newStored string, rotated bool, err error)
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
	ID              int64   `db:"id"`
	UserID          int64   `db:"user_id"`
	AccessKeyID     string  `db:"access_key_id"`
	SecretAccessKey string  `db:"secret_access_key"`
	SessionToken    *string `db:"session_token"`
}

type credRotateUpdate struct {
	id        int64
	oldStored string
	newStored string
	oldToken  *string
	newToken  *string
}

type webhookRotateRow struct {
	Name               string `db:"name"`
	EncryptedSecret    string `db:"encrypted_secret"`
	EncryptedAuthToken string `db:"encrypted_auth_token"`
}

type webhookRotateUpdate struct {
	name      string
	oldSecret string
	newSecret string
	oldToken  string
	newToken  string
}

type sqliteTableColumn struct {
	Name string `db:"name"`
}

// RotateDatabaseKeys re-wraps all blobs.wrapped_dek rows and encv1: s3_credentials
// rows encrypted under a previous master key onto the current persistent master key.
// Work executes in bounded batches, acquiring gate.Write only for the update batch
// and releasing WriterGate between batches so live traffic is never starved.
//
// Per-row decrypt or metadata errors do not abort rotation of remaining rows: every
// decryptable previous-key row is re-wrapped, and any failed rows are counted and
// returned alongside ErrPartialRotation wrapped with the first underlying row error.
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
	return RotateDatabaseKeysWithOptions(ctx, gate, keyRing, credCodec, RotateOptions{
		BatchSize: batchSize,
	})
}

// RotateDatabaseKeysWithOptions runs RotateDatabaseKeys with configurable batch size
// and optional side-effect-free dry-run evaluation.
func RotateDatabaseKeysWithOptions(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	keyRing *KeyRing,
	credCodec CredentialRewrapper,
	opts RotateOptions,
) (RotateResult, error) {
	var res RotateResult
	if keyRing == nil || !keyRing.HasPersistentKey() || credCodec == nil || !credCodec.HasPersistentKey() {
		return res, ErrRotationRequiresPersistentKey
	}
	if opts.WebhookCodec != nil && !opts.WebhookCodec.HasPersistentKey() {
		return res, ErrRotationRequiresPersistentKey
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultRotateBatchSize
	}

	var firstRowErr error

	hasWrappedDEKCol, err := tableHasColumn(ctx, "blobs", "wrapped_dek")
	if err != nil {
		return res, fmt.Errorf("sse: inspect blobs schema: %w", err)
	}
	if hasWrappedDEKCol {
		blobRowErr, err := rotateBlobBatchLoop(ctx, gate, keyRing, batchSize, opts.DryRun, &res)
		if err != nil {
			return res, err
		}
		if blobRowErr != nil && firstRowErr == nil {
			firstRowErr = blobRowErr
		}
	}

	credRowErr, err := rotateCredentialBatchLoop(ctx, gate, credCodec, batchSize, opts.DryRun, &res)
	if err != nil {
		return res, err
	}
	if credRowErr != nil && firstRowErr == nil {
		firstRowErr = credRowErr
	}

	if opts.WebhookCodec != nil {
		hasWebhooksTable, err := tableHasColumn(ctx, "webhooks", "encrypted_secret")
		if err != nil {
			return res, fmt.Errorf("sse: inspect webhooks schema: %w", err)
		}
		if hasWebhooksTable {
			webhookRowErr, err := rotateWebhookBatchLoop(ctx, gate, opts.WebhookCodec, batchSize, opts.DryRun, &res)
			if err != nil {
				return res, err
			}
			if webhookRowErr != nil && firstRowErr == nil {
				firstRowErr = webhookRowErr
			}
		}
	}

	if res.FailedBlobs > 0 || res.FailedCredentials > 0 || res.FailedWebhooks > 0 {
		if firstRowErr != nil {
			return res, fmt.Errorf("%w: %w", ErrPartialRotation, firstRowErr)
		}
		return res, ErrPartialRotation
	}
	return res, nil
}

func tableHasColumn(ctx context.Context, table, column string) (bool, error) {
	cols, err := db.Select[sqliteTableColumn](ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return false, err
	}
	for _, col := range cols {
		if strings.EqualFold(col.Name, column) {
			return true, nil
		}
	}
	return false, nil
}

func rotateBlobBatchLoop(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	keyRing *KeyRing,
	batchSize int,
	dryRun bool,
	res *RotateResult,
) (firstRowErr error, fatalErr error) {
	var lastID int64
	for {
		if err := ctx.Err(); err != nil {
			return firstRowErr, err
		}

		rows, err := db.Select[blobRotateRow](ctx, `
			SELECT id, wrapped_dek, nonce_prefix
			FROM blobs
			WHERE wrapped_dek IS NOT NULL AND id > ?
			ORDER BY id ASC
			LIMIT ?
		`, lastID, batchSize)
		if err != nil {
			return firstRowErr, fmt.Errorf("sse: query encrypted blobs: %w", err)
		}
		if len(rows) == 0 {
			return firstRowErr, nil
		}

		updates, skipped, failedIDs, rowErr := prepareBlobUpdates(keyRing, rows)
		res.SkippedCurrent += skipped
		if len(failedIDs) > 0 {
			res.FailedBlobs += int64(len(failedIDs))
			res.FailedBlobIDs = appendCappedIDs(res.FailedBlobIDs, failedIDs, maxRecordedFailedIDs)
		}
		if rowErr != nil && firstRowErr == nil {
			firstRowErr = rowErr
		}

		if len(updates) > 0 {
			if dryRun {
				res.RewrappedBlobs += int64(len(updates))
			} else {
				applied, err := applyBlobUpdates(ctx, gate, updates)
				if err != nil {
					return firstRowErr, err
				}
				res.RewrappedBlobs += applied
			}
		}

		lastID = rows[len(rows)-1].ID
		if len(rows) < batchSize {
			return firstRowErr, nil
		}
	}
}

func prepareBlobUpdates(keyRing *KeyRing, rows []blobRotateRow) (updates []blobRotateUpdate, skipped int64, failedIDs []int64, firstErr error) {
	updates = make([]blobRotateUpdate, 0, len(rows))

	for _, row := range rows {
		if row.NoncePrefix == nil {
			failedIDs = append(failedIDs, row.ID)
			if firstErr == nil {
				firstErr = fmt.Errorf("sse: blob %d missing nonce_prefix: %w", row.ID, ErrInvalidNoncePrefix)
			}
			continue
		}
		noncePrefix, err := DecodeNoncePrefix(*row.NoncePrefix)
		if err != nil {
			failedIDs = append(failedIDs, row.ID)
			if firstErr == nil {
				firstErr = fmt.Errorf("sse: blob %d invalid nonce_prefix: %w", row.ID, err)
			}
			continue
		}
		newWrapped, rotated, err := keyRing.RewrapDEK(row.WrappedDEK, noncePrefix)
		if err != nil {
			failedIDs = append(failedIDs, row.ID)
			if firstErr == nil {
				firstErr = fmt.Errorf("sse: rewrap blob %d DEK: %w", row.ID, err)
			}
			continue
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
	return updates, skipped, failedIDs, firstErr
}

func applyBlobUpdates(ctx context.Context, gate *sqlitex.WriterGate, updates []blobRotateUpdate) (int64, error) {
	// Intentionally do NOT modify blobs.updated_at here: re-wrapping the DEK does not
	// alter the on-disk ciphertext or plaintext DEK, and blobs.updated_at serves as the
	// background bit-rot scrubber's optimistic-concurrency token for disk-level heals.
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
		var applied int64
		for _, u := range updates {
			execRes, err := db.Exec(txCtx, `
				UPDATE blobs
				SET wrapped_dek = ?
				WHERE id = ? AND wrapped_dek = ?
			`, u.newWrapped, u.id, u.oldWrapped)
			if err != nil {
				return applied, fmt.Errorf("sse: update blob %d wrapped_dek: %w", u.id, err)
			}
			affected, err := execRes.RowsAffected()
			if err != nil {
				return applied, fmt.Errorf("sse: blob %d rows affected: %w", u.id, err)
			}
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
	dryRun bool,
	res *RotateResult,
) (firstRowErr error, fatalErr error) {
	hasSessionTokenCol, err := tableHasColumn(ctx, "s3_credentials", "session_token")
	if err != nil {
		return nil, fmt.Errorf("sse: inspect s3_credentials schema: %w", err)
	}

	var lastID int64
	for {
		if err := ctx.Err(); err != nil {
			return firstRowErr, err
		}

		query := `
			SELECT id, user_id, access_key_id, secret_access_key
			FROM s3_credentials
			WHERE id > ?
			ORDER BY id ASC
			LIMIT ?
		`
		if hasSessionTokenCol {
			query = `
				SELECT id, user_id, access_key_id, secret_access_key, session_token
				FROM s3_credentials
				WHERE id > ?
				ORDER BY id ASC
				LIMIT ?
			`
		}
		rows, err := db.Select[credRotateRow](ctx, query, lastID, batchSize)
		if err != nil {
			return firstRowErr, fmt.Errorf("sse: query s3_credentials: %w", err)
		}
		if len(rows) == 0 {
			return firstRowErr, nil
		}

		updates, skipped, failedIDs, rowErr := prepareCredentialUpdates(credCodec, rows)
		res.SkippedCurrent += skipped
		if len(failedIDs) > 0 {
			res.FailedCredentials += int64(len(failedIDs))
			res.FailedCredentialIDs = appendCappedIDs(res.FailedCredentialIDs, failedIDs, maxRecordedFailedIDs)
		}
		if rowErr != nil && firstRowErr == nil {
			firstRowErr = rowErr
		}

		if len(updates) > 0 {
			if dryRun {
				res.RewrappedCredentials += int64(len(updates))
			} else {
				applied, err := applyCredentialUpdates(ctx, gate, updates, hasSessionTokenCol)
				if err != nil {
					return firstRowErr, err
				}
				res.RewrappedCredentials += applied
			}
		}

		lastID = rows[len(rows)-1].ID
		if len(rows) < batchSize {
			return firstRowErr, nil
		}
	}
}

func prepareCredentialUpdates(credCodec CredentialRewrapper, rows []credRotateRow) (updates []credRotateUpdate, skipped int64, failedIDs []int64, firstErr error) {
	updates = make([]credRotateUpdate, 0, len(rows))

	for _, row := range rows {
		newStored, secretRotated, err := credCodec.ReencodeSecret(row.AccessKeyID, row.UserID, row.SecretAccessKey)
		if err != nil {
			failedIDs = append(failedIDs, row.ID)
			if firstErr == nil {
				firstErr = fmt.Errorf("sse: rewrap credential %d: %w", row.ID, err)
			}
			continue
		}

		newToken := row.SessionToken
		tokenRotated := false
		if row.SessionToken != nil && *row.SessionToken != "" {
			rotatedToken, changed, tokErr := credCodec.ReencodeSessionToken(row.AccessKeyID, row.UserID, *row.SessionToken)
			if tokErr != nil {
				failedIDs = append(failedIDs, row.ID)
				if firstErr == nil {
					firstErr = fmt.Errorf("sse: rewrap credential %d session_token: %w", row.ID, tokErr)
				}
				continue
			}
			if changed {
				tokenRotated = true
				t := rotatedToken
				newToken = &t
			}
		}

		if !secretRotated && !tokenRotated {
			skipped++
			continue
		}
		updates = append(updates, credRotateUpdate{
			id:        row.ID,
			oldStored: row.SecretAccessKey,
			newStored: newStored,
			oldToken:  row.SessionToken,
			newToken:  newToken,
		})
	}
	return updates, skipped, failedIDs, firstErr
}

func applyCredentialUpdates(ctx context.Context, gate *sqlitex.WriterGate, updates []credRotateUpdate, hasSessionTokenCol bool) (int64, error) {
	now := rotateNowUTC(ctx)
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
		var applied int64
		for _, u := range updates {
			var (
				execRes sql.Result
				err     error
			)
			if hasSessionTokenCol {
				execRes, err = db.Exec(txCtx, `
					UPDATE s3_credentials
					SET secret_access_key = ?, session_token = ?, updated_at = ?
					WHERE id = ? AND secret_access_key = ? AND session_token IS ?
				`, u.newStored, u.newToken, now, u.id, u.oldStored, u.oldToken)
			} else {
				execRes, err = db.Exec(txCtx, `
					UPDATE s3_credentials
					SET secret_access_key = ?, updated_at = ?
					WHERE id = ? AND secret_access_key = ?
				`, u.newStored, now, u.id, u.oldStored)
			}
			if err != nil {
				return applied, fmt.Errorf("sse: update s3_credentials %d: %w", u.id, err)
			}
			affected, err := execRes.RowsAffected()
			if err != nil {
				return applied, fmt.Errorf("sse: s3_credentials %d rows affected: %w", u.id, err)
			}
			applied += affected
		}
		return applied, nil
	})
}

func appendCappedIDs(dst, src []int64, limit int) []int64 {
	if len(dst) >= limit || len(src) == 0 {
		return dst
	}
	remaining := limit - len(dst)
	if len(src) > remaining {
		src = src[:remaining]
	}
	return append(dst, src...)
}

func appendCappedStrings(dst, src []string, limit int) []string {
	if len(dst) >= limit || len(src) == 0 {
		return dst
	}
	remaining := limit - len(dst)
	if len(src) > remaining {
		src = src[:remaining]
	}
	return append(dst, src...)
}

func rotateWebhookBatchLoop(
	ctx context.Context,
	gate *sqlitex.WriterGate,
	webhookCodec WebhookRewrapper,
	batchSize int,
	dryRun bool,
	res *RotateResult,
) (firstRowErr error, fatalErr error) {
	lastName := ""
	for {
		if err := ctx.Err(); err != nil {
			return firstRowErr, err
		}

		rows, err := db.Select[webhookRotateRow](ctx, `
			SELECT name, encrypted_secret, encrypted_auth_token
			FROM webhooks
			WHERE (encrypted_secret != '' OR encrypted_auth_token != '') AND name > ?
			ORDER BY name ASC
			LIMIT ?
		`, lastName, batchSize)
		if err != nil {
			return firstRowErr, fmt.Errorf("sse: query encrypted webhooks: %w", err)
		}
		if len(rows) == 0 {
			return firstRowErr, nil
		}

		updates, skipped, failedNames, rowErr := prepareWebhookUpdates(webhookCodec, rows)
		res.SkippedCurrent += skipped
		if len(failedNames) > 0 {
			res.FailedWebhooks += int64(len(failedNames))
			res.FailedWebhookNames = appendCappedStrings(res.FailedWebhookNames, failedNames, maxRecordedFailedIDs)
		}
		if rowErr != nil && firstRowErr == nil {
			firstRowErr = rowErr
		}

		if len(updates) > 0 {
			if dryRun {
				res.RewrappedWebhooks += int64(len(updates))
			} else {
				applied, err := applyWebhookUpdates(ctx, gate, updates)
				if err != nil {
					return firstRowErr, err
				}
				res.RewrappedWebhooks += applied
			}
		}

		lastName = rows[len(rows)-1].Name
		if len(rows) < batchSize {
			return firstRowErr, nil
		}
	}
}

func prepareWebhookUpdates(codec WebhookRewrapper, rows []webhookRotateRow) (updates []webhookRotateUpdate, skipped int64, failedNames []string, firstErr error) {
	updates = make([]webhookRotateUpdate, 0, len(rows))

	for _, row := range rows {
		newSecret, secretRotated, err := codec.ReencodeSecret(row.Name, webhook.SecretFieldSigning, row.EncryptedSecret)
		if err != nil {
			failedNames = append(failedNames, row.Name)
			if firstErr == nil {
				firstErr = fmt.Errorf("sse: rewrap webhook %q secret: %w", row.Name, err)
			}
			continue
		}
		newToken, tokenRotated, err := codec.ReencodeSecret(row.Name, webhook.SecretFieldAuthToken, row.EncryptedAuthToken)
		if err != nil {
			failedNames = append(failedNames, row.Name)
			if firstErr == nil {
				firstErr = fmt.Errorf("sse: rewrap webhook %q auth_token: %w", row.Name, err)
			}
			continue
		}
		if !secretRotated && !tokenRotated {
			skipped++
			continue
		}
		updates = append(updates, webhookRotateUpdate{
			name:      row.Name,
			oldSecret: row.EncryptedSecret,
			newSecret: newSecret,
			oldToken:  row.EncryptedAuthToken,
			newToken:  newToken,
		})
	}
	return updates, skipped, failedNames, firstErr
}

func applyWebhookUpdates(ctx context.Context, gate *sqlitex.WriterGate, updates []webhookRotateUpdate) (int64, error) {
	now := rotateNowUTC(ctx)
	return sqlitex.WriteValue(ctx, gate, func(txCtx context.Context) (int64, error) {
		var applied int64
		for _, u := range updates {
			execRes, err := db.Exec(txCtx, `
				UPDATE webhooks
				SET encrypted_secret = ?, encrypted_auth_token = ?, updated_at = ?
				WHERE name = ? AND encrypted_secret = ? AND encrypted_auth_token = ?
			`, u.newSecret, u.newToken, now, u.name, u.oldSecret, u.oldToken)
			if err != nil {
				return applied, fmt.Errorf("sse: update webhook %q secrets: %w", u.name, err)
			}
			affected, err := execRes.RowsAffected()
			if err != nil {
				return applied, fmt.Errorf("sse: webhook %q rows affected: %w", u.name, err)
			}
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
