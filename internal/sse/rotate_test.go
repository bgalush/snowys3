package sse_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/tests"
)

type blobExpect struct {
	id          int64
	dek, prefix []byte
}

type credExpect struct {
	id                             int64
	accessKey, rawSecret, rawToken string
}

func mustExec(t *testing.T, ctx context.Context, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(ctx, query, args...); err != nil {
		t.Fatalf("db.Exec(%s): %v", query, err)
	}
}

func mustSelectOne[T any](t *testing.T, ctx context.Context, query string, args ...any) T {
	t.Helper()
	row, err := db.SelectOne[T](ctx, query, args...)
	if err != nil {
		t.Fatalf("db.SelectOne(%s): %v", query, err)
	}
	return row
}

func mustCredCodec(t *testing.T, persistent bool, key string, prev ...string) *s3auth.SecretCodec {
	t.Helper()
	c, err := s3auth.NewSecretCodec(persistent, key, prev...)
	if err != nil {
		t.Fatalf("s3auth.NewSecretCodec: %v", err)
	}
	return c
}

func mustWebhookCodec(t *testing.T, persistent bool, key string, prev ...string) *webhook.SecretCodec {
	t.Helper()
	c, err := webhook.NewSecretCodec(persistent, key, prev...)
	if err != nil {
		t.Fatalf("webhook.NewSecretCodec: %v", err)
	}
	return c
}

func seedUser(t *testing.T, ctx context.Context, id int64, username string, ts time.Time) {
	t.Helper()
	mustExec(t, ctx, `INSERT INTO users (id, username, kind, role, created_at, updated_at) VALUES (?, ?, 'human', 'admin', ?, ?)`, id, username, ts, ts)
}

func seedEncryptedBlob(t *testing.T, ctx context.Context, id int64, ring *sse.KeyRing, ts time.Time, missingPrefix bool) blobExpect {
	t.Helper()
	dek, prefix, wrapped := wrapFreshDEK(t, ring)
	var prefixArg any
	if !missingPrefix {
		encPrefix, err := sse.EncodeNoncePrefix(prefix)
		if err != nil {
			t.Fatalf("EncodeNoncePrefix: %v", err)
		}
		prefixArg = encPrefix
	}
	sha := hex.EncodeToString(randomBytes(t, 32))
	mustExec(t, ctx,
		`INSERT INTO blobs (id, sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5, created_at, updated_at) VALUES (?, ?, 100, 116, ?, ?, ?, 65536, ?, NULL, ?, ?)`,
		id, sha, sse.EncodingAES256GCMv1, "cas/blobs/"+sha[:2]+"/"+sha, wrapped, prefixArg, ts, ts)
	return blobExpect{id: id, dek: dek, prefix: prefix}
}

func seedUnkeyedBlob(t *testing.T, ctx context.Context, id int64, isSSEC bool, ts time.Time) {
	t.Helper()
	sha := hex.EncodeToString(randomBytes(t, 32))
	var enc, md5Val any = sse.EncodingRaw, nil
	if isSSEC {
		enc, md5Val = sse.EncodingAES256GCMv1, "dummyMD5=="
	}
	mustExec(t, ctx,
		`INSERT INTO blobs (id, sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5, created_at, updated_at) VALUES (?, ?, 100, 100, ?, ?, NULL, 0, NULL, ?, ?, ?)`,
		id, sha, enc, "cas/blobs/"+sha[:2]+"/"+sha, md5Val, ts, ts)
}

func seedEncryptedCred(t *testing.T, ctx context.Context, id int64, codec *s3auth.SecretCodec, rawToken string, ts time.Time) credExpect {
	t.Helper()
	ak, rawSec := fmt.Sprintf("SNOWYKEY%04d", id), fmt.Sprintf("secret-material-%04d", id)
	stored, err := codec.EncodeSecret(ak, 1, rawSec)
	if err != nil {
		t.Fatalf("EncodeSecret %d: %v", id, err)
	}
	var storedTok *string
	if rawToken != "" {
		tok, err := codec.EncodeSessionToken(ak, 1, rawToken)
		if err != nil {
			t.Fatalf("EncodeSessionToken %d: %v", id, err)
		}
		storedTok = &tok
	}
	seedRawCred(t, ctx, id, ak, stored, storedTok, ts)
	return credExpect{id: id, accessKey: ak, rawSecret: rawSec, rawToken: rawToken}
}

func seedRawCred(t *testing.T, ctx context.Context, id int64, ak, storedSecret string, storedTok *string, ts time.Time) {
	t.Helper()
	mustExec(t, ctx,
		`INSERT INTO s3_credentials (id, user_id, name, access_key_id, secret_access_key, session_token, grants, created_at, updated_at) VALUES (?, 1, ?, ?, ?, ?, '[]', ?, ?)`,
		id, fmt.Sprintf("cred-%d", id), ak, storedSecret, storedTok, ts, ts)
}

func seedEncryptedWebhook(t *testing.T, ctx context.Context, name, url, encSec, encTok string, ts time.Time) {
	t.Helper()
	mustExec(t, ctx,
		`INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)`,
		name, url, encSec, encTok, ts, ts)
}

func assertBlobUnwrapsWith(t *testing.T, ctx context.Context, ring *sse.KeyRing, exp blobExpect, wantUpdatedAt time.Time) {
	t.Helper()
	row := mustSelectOne[struct {
		WrappedDEK string    `db:"wrapped_dek"`
		UpdatedAt  time.Time `db:"updated_at"`
	}](t, ctx, `SELECT wrapped_dek, updated_at FROM blobs WHERE id = ?`, exp.id)
	assertUnwrapDEK(t, fmt.Sprintf("blob %d", exp.id), ring, row.WrappedDEK, exp.prefix, exp.dek, false)
	if !wantUpdatedAt.IsZero() && !row.UpdatedAt.UTC().Equal(wantUpdatedAt) {
		t.Fatalf("blob %d updated_at changed from %v to %v (must remain untouched for concurrent scrubber)", exp.id, wantUpdatedAt, row.UpdatedAt.UTC())
	}
}

func assertCredDecryptsWith(t *testing.T, ctx context.Context, codec *s3auth.SecretCodec, exp credExpect) {
	t.Helper()
	row := mustSelectOne[struct {
		Secret       string  `db:"secret_access_key"`
		SessionToken *string `db:"session_token"`
	}](t, ctx, `SELECT secret_access_key, session_token FROM s3_credentials WHERE access_key_id = ?`, exp.accessKey)
	if !bytes.HasPrefix([]byte(row.Secret), []byte("encv1:")) {
		t.Fatalf("cred %s secret_access_key = %q, want encv1: prefix", exp.accessKey, row.Secret)
	}
	gotSec, err := codec.DecodeSecret(exp.accessKey, 1, row.Secret)
	if err != nil || string(gotSec) != exp.rawSecret {
		t.Fatalf("cred %s decode under current-only key failed: got=%q err=%v", exp.accessKey, string(gotSec), err)
	}
	clear(gotSec)
	if exp.rawToken == "" {
		return
	}
	if row.SessionToken == nil || !bytes.HasPrefix([]byte(*row.SessionToken), []byte("encv1:")) {
		t.Fatalf("cred %s session_token = %v, want encv1: prefix", exp.accessKey, row.SessionToken)
	}
	gotTok, err := codec.DecodeSessionToken(exp.accessKey, 1, *row.SessionToken)
	if err != nil || string(gotTok) != exp.rawToken {
		t.Fatalf("cred %s session_token decode failed: got=%q err=%v", exp.accessKey, string(gotTok), err)
	}
	clear(gotTok)
}

func assertRotateResult(t *testing.T, label string, got, want sse.RotateResult) {
	t.Helper()
	if got.RewrappedBlobs != want.RewrappedBlobs || got.RewrappedCredentials != want.RewrappedCredentials ||
		got.RewrappedWebhooks != want.RewrappedWebhooks || got.SkippedCurrent != want.SkippedCurrent ||
		got.FailedBlobs != want.FailedBlobs || got.FailedCredentials != want.FailedCredentials ||
		got.FailedWebhooks != want.FailedWebhooks || !slices.Equal(got.FailedBlobIDs, want.FailedBlobIDs) ||
		!slices.Equal(got.FailedCredentialIDs, want.FailedCredentialIDs) || !slices.Equal(got.FailedWebhookNames, want.FailedWebhookNames) {
		t.Fatalf("%s: got %+v, want %+v", label, got, want)
	}
}

func TestRotateDatabaseKeysGuards(t *testing.T) {
	t.Parallel()
	ctx := tests.New(t).Context()
	gate := sqlitex.NewWriterGate()

	k1 := newB64Key(t)
	persistRing, disabledRing := mustKeyRing(t, true, k1), mustKeyRing(t, false, "")
	ephRing, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	plainCodec, persistCodec := mustCredCodec(t, false, ""), mustCredCodec(t, true, k1)

	for _, tc := range []struct {
		name string
		ring *sse.KeyRing
		cred sse.CredentialRewrapper
	}{
		{"nil ring", nil, persistCodec},
		{"disabled ring", disabledRing, persistCodec},
		{"ephemeral ring", ephRing, persistCodec},
		{"nil cred codec", persistRing, nil},
		{"non-persistent cred codec", persistRing, plainCodec},
	} {
		_, err := sse.RotateDatabaseKeys(ctx, gate, tc.ring, tc.cred, 10)
		assertSSEErr(t, "RotateDatabaseKeys("+tc.name+")", err, sse.ErrRotationRequiresPersistentKey)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = sse.RotateDatabaseKeys(canceledCtx, gate, persistRing, persistCodec, 10)
	assertSSEErr(t, "canceled RotateDatabaseKeys", err, context.Canceled)
}

func TestRotateDatabaseKeysMultiBatchAndIdempotent(t *testing.T) {
	t.Parallel()
	ctx := tests.New(t).Context()
	gate := sqlitex.NewWriterGate()

	kOld1, kOld2, kCurrent := newB64Key(t), newHexKey(t), newB64Key(t)
	ringOld1, ringOld2 := mustKeyRing(t, true, kOld1), mustKeyRing(t, true, kOld2)
	ringCurrent, ringRotate := mustKeyRing(t, true, kCurrent), mustKeyRing(t, true, kCurrent, kOld2, kOld1)

	credOld1, credOld2 := mustCredCodec(t, true, kOld1), mustCredCodec(t, true, kOld2)
	credCurrent, credRotate := mustCredCodec(t, true, kCurrent), mustCredCodec(t, true, kCurrent, kOld2, kOld1)
	credPlain := mustCredCodec(t, false, "")

	now := time.Now().UTC()
	seedUser(t, ctx, 1, "admin", now)

	// 5 SSE-S3 blobs (2 old1, 2 old2, 1 current) + 1 raw blob + 1 SSE-C blob (both NULL wrapped_dek).
	expectedBlobs := []blobExpect{
		seedEncryptedBlob(t, ctx, 1, ringOld1, now, false),
		seedEncryptedBlob(t, ctx, 3, ringOld2, now, false),
		seedEncryptedBlob(t, ctx, 4, ringCurrent, now, false),
		seedEncryptedBlob(t, ctx, 6, ringOld1, now, false),
		seedEncryptedBlob(t, ctx, 7, ringOld2, now, false),
	}
	seedUnkeyedBlob(t, ctx, 2, false, now) // raw
	seedUnkeyedBlob(t, ctx, 5, true, now)  // SSE-C

	// 5 credentials (2 old1, 1 old2, 1 current, 1 plain:) + 1 current-secret row with legacy bare session_token.
	expectedCreds := []credExpect{
		seedEncryptedCred(t, ctx, 1, credOld1, "old1-session-token", now),
		seedEncryptedCred(t, ctx, 2, credOld2, "", now),
		seedEncryptedCred(t, ctx, 3, credCurrent, "current-session-token", now),
		seedEncryptedCred(t, ctx, 4, credPlain, "legacy-plain-session-token", now),
		seedEncryptedCred(t, ctx, 5, credOld1, "", now),
	}
	bareSec, err := credCurrent.EncodeSecret("SNOWYKEY0006", 1, "secret-material-0006")
	if err != nil {
		t.Fatalf("EncodeSecret 6: %v", err)
	}
	bareTok := "legacy-bare-session-token"
	seedRawCred(t, ctx, 6, "SNOWYKEY0006", bareSec, &bareTok, now)
	expectedCreds = append(expectedCreds, credExpect{id: 6, accessKey: "SNOWYKEY0006", rawSecret: "secret-material-0006", rawToken: bareTok})

	// Small batchSize=2 exercises multi-batch pagination & WriterGate release; upgrades plain: & bare tokens.
	res, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRotate, 2)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys: %v", err)
	}
	assertRotateResult(t, "pass 1", res, sse.RotateResult{RewrappedBlobs: 4, RewrappedCredentials: 5, SkippedCurrent: 2})

	// Second pass is completely idempotent: 0 rewrapped, all 11 encrypted rows skipped.
	res2, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRotate, 2)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys pass 2: %v", err)
	}
	assertRotateResult(t, "pass 2", res2, sse.RotateResult{SkippedCurrent: 11})

	for _, exp := range expectedBlobs {
		assertBlobUnwrapsWith(t, ctx, ringCurrent, exp, time.Time{})
	}
	for _, exp := range expectedCreds {
		assertCredDecryptsWith(t, ctx, credCurrent, exp)
	}
}

func TestRotateDatabaseKeysContinuesPastUndecryptableRowsAndPreservesBlobUpdatedAt(t *testing.T) {
	t.Parallel()
	ctx := tests.New(t).Context()
	gate := sqlitex.NewWriterGate()

	kOld, kNew, kLost := newB64Key(t), newB64Key(t), newB64Key(t)
	ringOld, ringLost := mustKeyRing(t, true, kOld), mustKeyRing(t, true, kLost)
	ringRotate, ringNewOnly := mustKeyRing(t, true, kNew, kOld), mustKeyRing(t, true, kNew)

	credOld, credLost := mustCredCodec(t, true, kOld), mustCredCodec(t, true, kLost)
	credRotate, credNewOnly := mustCredCodec(t, true, kNew, kOld), mustCredCodec(t, true, kNew)

	initialUpdatedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	seedUser(t, ctx, 1, "partial-admin", initialUpdatedAt)

	// Blob 1: missing nonce_prefix; Blob 2: old; Blob 3: lost key; Blob 4: old; Blob 5: current.
	seedEncryptedBlob(t, ctx, 1, ringOld, initialUpdatedAt, true)
	blob2 := seedEncryptedBlob(t, ctx, 2, ringOld, initialUpdatedAt, false)
	seedEncryptedBlob(t, ctx, 3, ringLost, initialUpdatedAt, false)
	blob4 := seedEncryptedBlob(t, ctx, 4, ringOld, initialUpdatedAt, false)
	seedEncryptedBlob(t, ctx, 5, ringNewOnly, initialUpdatedAt, false)

	// Cred 1: lost key; Cred 2: old key.
	seedEncryptedCred(t, ctx, 1, credLost, "", initialUpdatedAt)
	cred2 := seedEncryptedCred(t, ctx, 2, credOld, "", initialUpdatedAt)

	wantPartial := sse.RotateResult{
		RewrappedBlobs: 2, RewrappedCredentials: 1, SkippedCurrent: 1,
		FailedBlobs: 2, FailedCredentials: 1,
		FailedBlobIDs: []int64{1, 3}, FailedCredentialIDs: []int64{1},
	}

	dryRes, dryErr := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{BatchSize: 2, DryRun: true})
	assertSSEErr(t, "dry-run", dryErr, sse.ErrPartialRotation)
	assertRotateResult(t, "dry-run", dryRes, wantPartial)

	res, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRotate, 2)
	assertSSEErr(t, "live rotate", err, sse.ErrPartialRotation)
	assertRotateResult(t, "live rotate", res, wantPartial)

	// Valid blobs 2 and 4 must decrypt under kNew ALONE AND keep their original blobs.updated_at!
	assertBlobUnwrapsWith(t, ctx, ringNewOnly, blob2, initialUpdatedAt)
	assertBlobUnwrapsWith(t, ctx, ringNewOnly, blob4, initialUpdatedAt)
	assertCredDecryptsWith(t, ctx, credNewOnly, cred2)
}

func TestRotateDatabaseKeysWorksOnPre0007SchemaWithoutWrappedDEK(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "v040.sqlite")
	database, err := db.Open(db.Config{URL: "sqlite://" + filepath.ToSlash(dbPath), MaxConnections: 2}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := database.Context(context.Background())

	// Minimal pre-0007 tables: blobs has NO wrapped_dek column; s3_credentials has encv1: secret.
	mustExec(t, ctx, `CREATE TABLE blobs (id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, encoding TEXT NOT NULL DEFAULT 'raw', storage_key TEXT NOT NULL, created_at DATETIME, updated_at DATETIME)`)
	mustExec(t, ctx, `CREATE TABLE s3_credentials (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, access_key_id TEXT NOT NULL, secret_access_key TEXT NOT NULL, updated_at DATETIME)`)

	kOld, kNew := newB64Key(t), newB64Key(t)
	credOld, credRotate, credNewOnly := mustCredCodec(t, true, kOld), mustCredCodec(t, true, kNew, kOld), mustCredCodec(t, true, kNew)
	ringRotate := mustKeyRing(t, true, kNew, kOld)

	stored, err := credOld.EncodeSecret("SNOWYV040KEY1", 7, "v040-secret")
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	mustExec(t, ctx, `INSERT INTO s3_credentials (id, user_id, access_key_id, secret_access_key, updated_at) VALUES (1, 7, 'SNOWYV040KEY1', ?, CURRENT_TIMESTAMP)`, stored)

	res, err := sse.RotateDatabaseKeys(ctx, sqlitex.NewWriterGate(), ringRotate, credRotate, 10)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys on pre-0007 schema: %v", err)
	}
	assertRotateResult(t, "pre-0007", res, sse.RotateResult{RewrappedCredentials: 1})

	updated := mustSelectOne[struct {
		Secret string `db:"secret_access_key"`
	}](t, ctx, `SELECT secret_access_key FROM s3_credentials WHERE id = 1`)
	dec, err := credNewOnly.DecodeSecret("SNOWYV040KEY1", 7, updated.Secret)
	if err != nil || string(dec) != "v040-secret" {
		t.Fatalf("decode rotated pre-0007 cred failed: %q err=%v", string(dec), err)
	}
	clear(dec)
}

func TestRotateDatabaseKeysWebhooksDryRunIdempotentAndPartial(t *testing.T) {
	t.Parallel()
	ctx := tests.New(t).Context()
	gate := sqlitex.NewWriterGate()

	kOld, kNew, kRogue := newB64Key(t), newB64Key(t), newB64Key(t)
	ringRotate, credRotate := mustKeyRing(t, true, kNew, kOld), mustCredCodec(t, true, kNew, kOld)
	whOld, whNew := mustWebhookCodec(t, true, kOld), mustWebhookCodec(t, true, kNew)
	whRogue, whRotate := mustWebhookCodec(t, true, kRogue), mustWebhookCodec(t, true, kNew, kOld)

	now := time.Now().UTC().Truncate(time.Second)
	oldSec, _ := whOld.EncodeSecret("alpha", webhook.SecretFieldSigning, []byte("whsec_YWxwaGE="))
	oldTok, _ := whOld.EncodeSecret("alpha", webhook.SecretFieldAuthToken, []byte("tok-alpha"))
	curSec, _ := whNew.EncodeSecret("bravo", webhook.SecretFieldSigning, []byte("whsec_YnJhdm8="))
	rogueSec, _ := whRogue.EncodeSecret("charlie", webhook.SecretFieldSigning, []byte("whsec_cm9ndWU="))

	seedEncryptedWebhook(t, ctx, "alpha", "https://hooks.example.com/a", oldSec, oldTok, now)
	seedEncryptedWebhook(t, ctx, "bravo", "https://hooks.example.com/b", curSec, "", now)
	seedEncryptedWebhook(t, ctx, "empty", "https://hooks.example.com/e", "", "", now)
	seedEncryptedWebhook(t, ctx, "charlie", "https://hooks.example.com/c", rogueSec, "", now)

	wantPartial := sse.RotateResult{RewrappedWebhooks: 1, SkippedCurrent: 1, FailedWebhooks: 1, FailedWebhookNames: []string{"charlie"}}

	dryRes, dryErr := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{BatchSize: 2, DryRun: true, WebhookCodec: whRotate})
	assertSSEErr(t, "webhook dry-run", dryErr, sse.ErrPartialRotation)
	assertRotateResult(t, "webhook dry-run", dryRes, wantPartial)

	res, err := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{BatchSize: 2, WebhookCodec: whRotate})
	assertSSEErr(t, "webhook real pass", err, sse.ErrPartialRotation)
	assertRotateResult(t, "webhook real pass", res, wantPartial)

	// Verify alpha now decrypts with kNew ONLY.
	alphaRow := mustSelectOne[struct {
		Sec string `db:"encrypted_secret"`
		Tok string `db:"encrypted_auth_token"`
	}](t, ctx, `SELECT encrypted_secret, encrypted_auth_token FROM webhooks WHERE name = 'alpha'`)
	decSec, err := whNew.DecodeSecret("alpha", webhook.SecretFieldSigning, alphaRow.Sec)
	if err != nil || string(decSec) != "whsec_YWxwaGE=" {
		t.Fatalf("alpha secret under kNew = (%q, %v)", decSec, err)
	}
	clear(decSec)
	decTok, err := whNew.DecodeSecret("alpha", webhook.SecretFieldAuthToken, alphaRow.Tok)
	if err != nil || string(decTok) != "tok-alpha" {
		t.Fatalf("alpha token under kNew = (%q, %v)", decTok, err)
	}
	clear(decTok)

	// Delete rogue row and verify second pass is clean & idempotent.
	mustExec(t, ctx, `DELETE FROM webhooks WHERE name = 'charlie'`)
	res2, err := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{BatchSize: 2, WebhookCodec: whRotate})
	if err != nil {
		t.Fatalf("second pass err = %v", err)
	}
	assertRotateResult(t, "webhook pass 2", res2, sse.RotateResult{SkippedCurrent: 2})
}
