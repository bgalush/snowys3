package sse_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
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

func ensureBlobEncryptionColumns(t *testing.T, ctx context.Context) {
	t.Helper()
	// Migration 0007 lands from migration-7a; add the additive columns if absent
	// so rotate_test.go exercises real SQLite queries in isolation.
	stmts := []string{
		`ALTER TABLE blobs ADD COLUMN wrapped_dek TEXT`,
		`ALTER TABLE blobs ADD COLUMN chunk_size INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE blobs ADD COLUMN nonce_prefix TEXT`,
		`ALTER TABLE blobs ADD COLUMN sse_customer_key_md5 TEXT`,
	}
	for _, stmt := range stmts {
		_, _ = db.Exec(ctx, stmt)
	}
}

func TestRotateDatabaseKeysGuards(t *testing.T) {
	t.Parallel()
	client := tests.New(t)
	ctx := client.Context()
	gate := sqlitex.NewWriterGate()

	k1 := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	persistRing, err := sse.NewKeyRing(true, k1)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	disabledRing, err := sse.NewKeyRing(false, "")
	if err != nil {
		t.Fatalf("NewKeyRing disabled: %v", err)
	}
	ephRing, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}

	plainCodec, err := s3auth.NewSecretCodec(false, "")
	if err != nil {
		t.Fatalf("NewSecretCodec plain: %v", err)
	}
	persistCodec, err := s3auth.NewSecretCodec(true, k1)
	if err != nil {
		t.Fatalf("NewSecretCodec persist: %v", err)
	}
	goodRewrapper := persistCodec
	nonPersistRewrapper := plainCodec

	for _, tc := range []struct {
		name string
		ring *sse.KeyRing
		cred sse.CredentialRewrapper
	}{
		{name: "nil ring", ring: nil, cred: goodRewrapper},
		{name: "disabled ring", ring: disabledRing, cred: goodRewrapper},
		{name: "ephemeral ring", ring: ephRing, cred: goodRewrapper},
		{name: "nil cred codec", ring: persistRing, cred: nil},
		{name: "non-persistent cred codec", ring: persistRing, cred: nonPersistRewrapper},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sse.RotateDatabaseKeys(ctx, gate, tc.ring, tc.cred, 10)
			if !errors.Is(err, sse.ErrRotationRequiresPersistentKey) {
				t.Fatalf("RotateDatabaseKeys(%s) err = %v, want ErrRotationRequiresPersistentKey", tc.name, err)
			}
		})
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sse.RotateDatabaseKeys(canceledCtx, gate, persistRing, goodRewrapper, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled RotateDatabaseKeys err = %v, want context.Canceled", err)
	}
}

func TestRotateDatabaseKeysMultiBatchAndIdempotent(t *testing.T) {
	t.Parallel()
	client := tests.New(t)
	ctx := client.Context()
	ensureBlobEncryptionColumns(t, ctx)
	gate := sqlitex.NewWriterGate()

	kOld1 := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	kOld2 := "hex:" + hex.EncodeToString(randomBytes(t, 32))
	kCurrent := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))

	ringOld1, _ := sse.NewKeyRing(true, kOld1)
	ringOld2, _ := sse.NewKeyRing(true, kOld2)
	ringCurrent, _ := sse.NewKeyRing(true, kCurrent)
	ringRotate, err := sse.NewKeyRing(true, kCurrent, kOld2, kOld1)
	if err != nil {
		t.Fatalf("NewKeyRing rotate: %v", err)
	}

	credOld1, _ := s3auth.NewSecretCodec(true, kOld1)
	credOld2, _ := s3auth.NewSecretCodec(true, kOld2)
	credCurrent, _ := s3auth.NewSecretCodec(true, kCurrent)
	credRotateAll, _ := s3auth.NewSecretCodec(true, kCurrent, kOld2, kOld1)
	credPlain, _ := s3auth.NewSecretCodec(false, "")
	credRewrapper := credRotateAll

	now := time.Now().UTC()

	// Seed a user for s3_credentials FK.
	if _, err := db.Exec(ctx, `
		INSERT INTO users (id, username, kind, role, created_at, updated_at)
		VALUES (1, 'admin', 'human', 'admin', ?, ?)
	`, now, now); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	// Track expected plaintext DEKs for 5 SSE-S3 blobs (2 old1, 2 old2, 1 current)
	// plus 1 raw blob and 1 SSE-C blob (both have NULL wrapped_dek and must be untouched).
	type blobExpect struct {
		id     int64
		dek    []byte
		prefix []byte
	}
	var expectedBlobs []blobExpect

	insertBlob := func(id int64, ring *sse.KeyRing, isSSEC bool) {
		sha := hex.EncodeToString(randomBytes(t, 32))
		if ring == nil {
			var enc, md5Val any = sse.EncodingRaw, nil
			if isSSEC {
				enc = sse.EncodingAES256GCMv1
				md5Val = "dummyMD5=="
			}
			if _, err := db.Exec(ctx, `
				INSERT INTO blobs (id, sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5, created_at, updated_at)
				VALUES (?, ?, 100, 100, ?, ?, NULL, 0, NULL, ?, ?, ?)
			`, id, sha, enc, "cas/blobs/"+sha[:2]+"/"+sha, md5Val, now, now); err != nil {
				t.Fatalf("insert unkeyed blob %d: %v", id, err)
			}
			return
		}
		dek, _ := sse.GenerateDEK()
		prefix, _ := sse.GenerateNoncePrefix()
		wrapped, err := ring.WrapDEK(dek, prefix)
		if err != nil {
			t.Fatalf("WrapDEK %d: %v", id, err)
		}
		encPrefix, _ := sse.EncodeNoncePrefix(prefix)
		if _, err := db.Exec(ctx, `
			INSERT INTO blobs (id, sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, sse_customer_key_md5, created_at, updated_at)
			VALUES (?, ?, 100, 116, ?, ?, ?, 65536, ?, NULL, ?, ?)
		`, id, sha, sse.EncodingAES256GCMv1, "cas/blobs/"+sha[:2]+"/"+sha, wrapped, encPrefix, now, now); err != nil {
			t.Fatalf("insert encrypted blob %d: %v", id, err)
		}
		expectedBlobs = append(expectedBlobs, blobExpect{id: id, dek: dek, prefix: prefix})
	}

	insertBlob(1, ringOld1, false)
	insertBlob(2, nil, false) // raw
	insertBlob(3, ringOld2, false)
	insertBlob(4, ringCurrent, false) // already current
	insertBlob(5, nil, true)          // SSE-C
	insertBlob(6, ringOld1, false)
	insertBlob(7, ringOld2, false)

	// Seed 5 credentials: 2 old1, 1 old2, 1 current, 1 plain: (plus session tokens on several rows).
	type credExpect struct {
		accessKey string
		rawSecret string
		rawToken  string
	}
	var expectedCreds []credExpect
	insertCred := func(id int64, codec *s3auth.SecretCodec, rawToken string) {
		ak := fmt.Sprintf("SNOWYKEY%04d", id)
		rawSec := fmt.Sprintf("secret-material-%04d", id)
		stored, err := codec.EncodeSecret(ak, 1, rawSec)
		if err != nil {
			t.Fatalf("EncodeSecret %d: %v", id, err)
		}
		var storedTok *string
		if rawToken != "" {
			tok, tokErr := codec.EncodeSessionToken(ak, 1, rawToken)
			if tokErr != nil {
				t.Fatalf("EncodeSessionToken %d: %v", id, tokErr)
			}
			storedTok = &tok
		}
		if _, err := db.Exec(ctx, `
			INSERT INTO s3_credentials (id, user_id, name, access_key_id, secret_access_key, session_token, grants, created_at, updated_at)
			VALUES (?, 1, ?, ?, ?, ?, '[]', ?, ?)
		`, id, fmt.Sprintf("cred-%d", id), ak, stored, storedTok, now, now); err != nil {
			t.Fatalf("insert cred %d: %v", id, err)
		}
		expectedCreds = append(expectedCreds, credExpect{accessKey: ak, rawSecret: rawSec, rawToken: rawToken})
	}

	insertCred(1, credOld1, "old1-session-token")
	insertCred(2, credOld2, "")
	insertCred(3, credCurrent, "current-session-token")
	insertCred(4, credPlain, "legacy-plain-session-token")
	insertCred(5, credOld1, "")
	// Also seed a legacy pre-v1 bare (unprefixed) session_token on a current-secret row.
	bareSec, err := credCurrent.EncodeSecret("SNOWYKEY0006", 1, "secret-material-0006")
	if err != nil {
		t.Fatalf("EncodeSecret 6: %v", err)
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO s3_credentials (id, user_id, name, access_key_id, secret_access_key, session_token, grants, created_at, updated_at)
		VALUES (6, 1, 'cred-6', 'SNOWYKEY0006', ?, 'legacy-bare-session-token', '[]', ?, ?)
	`, bareSec, now, now); err != nil {
		t.Fatalf("insert cred 6: %v", err)
	}
	expectedCreds = append(expectedCreds, credExpect{accessKey: "SNOWYKEY0006", rawSecret: "secret-material-0006", rawToken: "legacy-bare-session-token"})

	// Rotate with small batchSize=2 to exercise multi-batch pagination & WriterGate release.
	// Cred 4 (legacy plain: secret + plain: session_token) and Cred 6 (legacy bare session_token)
	// MUST both be upgraded to encv1: alongside old1/old2!
	res, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRewrapper, 2)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys: %v", err)
	}
	if res.RewrappedBlobs != 4 || res.RewrappedCredentials != 5 || res.SkippedCurrent != 2 {
		t.Fatalf("RotateResult = %+v, want {RewrappedBlobs:4 RewrappedCredentials:5 SkippedCurrent:2}", res)
	}

	// Second pass is completely idempotent: 0 rewrapped, all 11 encrypted rows (5 blobs + 6 creds) skipped.
	res2, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRewrapper, 2)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys pass 2: %v", err)
	}
	if res2.RewrappedBlobs != 0 || res2.RewrappedCredentials != 0 || res2.SkippedCurrent != 11 {
		t.Fatalf("RotateResult pass 2 = %+v, want {RewrappedBlobs:0 RewrappedCredentials:0 SkippedCurrent:11}", res2)
	}

	// Verify EVERY blob DEK decrypts using ringCurrent ALONE (previous keys removed!).
	for _, exp := range expectedBlobs {
		row, err := db.SelectOne[struct {
			WrappedDEK string `db:"wrapped_dek"`
		}](ctx, `SELECT wrapped_dek FROM blobs WHERE id = ?`, exp.id)
		if err != nil {
			t.Fatalf("select blob %d: %v", exp.id, err)
		}
		gotDEK, usedPrev, err := ringCurrent.UnwrapDEK(row.WrappedDEK, exp.prefix)
		if err != nil || usedPrev || !bytes.Equal(gotDEK, exp.dek) {
			t.Fatalf("blob %d unwrap under current-only key failed: usedPrev=%v err=%v", exp.id, usedPrev, err)
		}
		clear(gotDEK)
		clear(exp.dek)
	}

	// Verify EVERY credential (and session_token) is encv1: and decrypts using credCurrent ALONE!
	for _, exp := range expectedCreds {
		row, err := db.SelectOne[struct {
			Secret       string  `db:"secret_access_key"`
			SessionToken *string `db:"session_token"`
		}](ctx, `SELECT secret_access_key, session_token FROM s3_credentials WHERE access_key_id = ?`, exp.accessKey)
		if err != nil {
			t.Fatalf("select cred %s: %v", exp.accessKey, err)
		}
		if !bytes.HasPrefix([]byte(row.Secret), []byte("encv1:")) {
			t.Fatalf("cred %s secret_access_key = %q, want encv1: prefix", exp.accessKey, row.Secret)
		}
		gotSec, err := credCurrent.DecodeSecret(exp.accessKey, 1, row.Secret)
		if err != nil || string(gotSec) != exp.rawSecret {
			t.Fatalf("cred %s decode under current-only key failed: got=%q err=%v", exp.accessKey, string(gotSec), err)
		}
		clear(gotSec)

		if exp.rawToken != "" {
			if row.SessionToken == nil || !bytes.HasPrefix([]byte(*row.SessionToken), []byte("encv1:")) {
				t.Fatalf("cred %s session_token = %v, want encv1: prefix", exp.accessKey, row.SessionToken)
			}
			gotTok, err := credCurrent.DecodeSessionToken(exp.accessKey, 1, *row.SessionToken)
			if err != nil || string(gotTok) != exp.rawToken {
				t.Fatalf("cred %s session_token decode failed: got=%q err=%v", exp.accessKey, string(gotTok), err)
			}
			clear(gotTok)
		}
	}
}

func TestRotateDatabaseKeysContinuesPastUndecryptableRowsAndPreservesBlobUpdatedAt(t *testing.T) {
	t.Parallel()
	client := tests.New(t)
	ctx := client.Context()
	ensureBlobEncryptionColumns(t, ctx)
	gate := sqlitex.NewWriterGate()

	kOld := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	kNew := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	kLost := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))

	ringOld, _ := sse.NewKeyRing(true, kOld)
	ringLost, _ := sse.NewKeyRing(true, kLost)
	ringRotate, _ := sse.NewKeyRing(true, kNew, kOld)
	ringNewOnly, _ := sse.NewKeyRing(true, kNew)

	credOld, _ := s3auth.NewSecretCodec(true, kOld)
	credLost, _ := s3auth.NewSecretCodec(true, kLost)
	credRotate, _ := s3auth.NewSecretCodec(true, kNew, kOld)
	credNewOnly, _ := s3auth.NewSecretCodec(true, kNew)

	initialUpdatedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, err := db.Exec(ctx, `
		INSERT INTO users (id, username, kind, role, created_at, updated_at)
		VALUES (1, 'partial-admin', 'human', 'admin', ?, ?)
	`, initialUpdatedAt, initialUpdatedAt); err != nil {
		t.Fatalf("insert user: %v", err)
	}

	insertBlob := func(id int64, ring *sse.KeyRing, malformedWrapped string, missingPrefix bool) ([]byte, []byte) {
		dek, _ := sse.GenerateDEK()
		prefix, _ := sse.GenerateNoncePrefix()
		prefixB64, _ := sse.EncodeNoncePrefix(prefix)
		wrapped := malformedWrapped
		if wrapped == "" {
			wrapped, _ = ring.WrapDEK(dek, prefix)
		}
		var prefixArg any = prefixB64
		if missingPrefix {
			prefixArg = nil
		}
		sha := fmt.Sprintf("%064x", id+200)
		if _, err := db.Exec(ctx, `
			INSERT INTO blobs (id, sha256, size, stored_size, encoding, storage_key, wrapped_dek, chunk_size, nonce_prefix, created_at, updated_at)
			VALUES (?, ?, 128, 144, 'aes256gcm-v1', ?, ?, 65536, ?, ?, ?)
		`, id, sha, sha[:2]+"/"+sha, wrapped, prefixArg, initialUpdatedAt, initialUpdatedAt); err != nil {
			t.Fatalf("insert blob %d: %v", id, err)
		}
		return dek, prefix
	}

	// Blob 1: bad (missing nonce_prefix); Blob 2: good (old key); Blob 3: bad (lost key); Blob 4: good (old key); Blob 5: already current.
	insertBlob(1, ringOld, "", true)
	dek2, p2 := insertBlob(2, ringOld, "", false)
	defer clear(dek2)
	insertBlob(3, ringLost, "", false)
	dek4, p4 := insertBlob(4, ringOld, "", false)
	defer clear(dek4)
	insertBlob(5, ringNewOnly, "", false)

	// Cred 1: bad (lost key); Cred 2: good (old key).
	badSecret, _ := credLost.EncodeSecret("SNOWYLOST0001", 1, "secret-lost")
	goodSecret, _ := credOld.EncodeSecret("SNOWYGOOD0002", 1, "secret-good")
	for _, row := range []struct {
		id     int64
		ak     string
		stored string
	}{
		{1, "SNOWYLOST0001", badSecret},
		{2, "SNOWYGOOD0002", goodSecret},
	} {
		if _, err := db.Exec(ctx, `
			INSERT INTO s3_credentials (id, user_id, name, access_key_id, secret_access_key, grants, created_at, updated_at)
			VALUES (?, 1, ?, ?, ?, '[]', ?, ?)
		`, row.id, row.ak, row.ak, row.stored, initialUpdatedAt, initialUpdatedAt); err != nil {
			t.Fatalf("insert cred %d: %v", row.id, err)
		}
	}

	// Dry-run reports exact counts & failed IDs without mutating SQLite.
	dryRes, dryErr := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{
		BatchSize: 2,
		DryRun:    true,
	})
	if !errors.Is(dryErr, sse.ErrPartialRotation) {
		t.Fatalf("dry-run err = %v, want ErrPartialRotation", dryErr)
	}
	if dryRes.RewrappedBlobs != 2 || dryRes.RewrappedCredentials != 1 || dryRes.SkippedCurrent != 1 ||
		dryRes.FailedBlobs != 2 || dryRes.FailedCredentials != 1 ||
		len(dryRes.FailedBlobIDs) != 2 || dryRes.FailedBlobIDs[0] != 1 || dryRes.FailedBlobIDs[1] != 3 ||
		len(dryRes.FailedCredentialIDs) != 1 || dryRes.FailedCredentialIDs[0] != 1 {
		t.Fatalf("dry-run result = %+v, unexpected counts/IDs", dryRes)
	}

	// Live rotation commits all valid rows across batches despite failures and returns ErrPartialRotation + progress.
	res, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRotate, 2)
	if !errors.Is(err, sse.ErrPartialRotation) {
		t.Fatalf("live rotate err = %v, want ErrPartialRotation", err)
	}
	if res.RewrappedBlobs != 2 || res.RewrappedCredentials != 1 || res.SkippedCurrent != 1 ||
		res.FailedBlobs != 2 || res.FailedCredentials != 1 ||
		len(res.FailedBlobIDs) != 2 || res.FailedBlobIDs[0] != 1 || res.FailedBlobIDs[1] != 3 ||
		len(res.FailedCredentialIDs) != 1 || res.FailedCredentialIDs[0] != 1 {
		t.Fatalf("live rotate result = %+v, unexpected counts/IDs", res)
	}

	// Valid blobs 2 and 4 must decrypt under kNew ALONE AND keep their original blobs.updated_at (Finding #12)!
	for _, tc := range []struct {
		id     int64
		dek    []byte
		prefix []byte
	}{{2, dek2, p2}, {4, dek4, p4}} {
		row, err := db.SelectOne[struct {
			WrappedDEK string    `db:"wrapped_dek"`
			UpdatedAt  time.Time `db:"updated_at"`
		}](ctx, `SELECT wrapped_dek, updated_at FROM blobs WHERE id = ?`, tc.id)
		if err != nil {
			t.Fatalf("select blob %d: %v", tc.id, err)
		}
		gotDEK, usedPrev, err := ringNewOnly.UnwrapDEK(row.WrappedDEK, tc.prefix)
		if err != nil || usedPrev || !bytes.Equal(gotDEK, tc.dek) {
			t.Fatalf("blob %d unwrap under kNew-only failed: usedPrev=%v err=%v", tc.id, usedPrev, err)
		}
		clear(gotDEK)
		if !row.UpdatedAt.UTC().Equal(initialUpdatedAt) {
			t.Fatalf("blob %d updated_at changed from %v to %v (must remain untouched for concurrent scrubber)", tc.id, initialUpdatedAt, row.UpdatedAt.UTC())
		}
	}

	// Valid credential 2 must decrypt under kNew ALONE.
	credRow, err := db.SelectOne[struct {
		Secret string `db:"secret_access_key"`
	}](ctx, `SELECT secret_access_key FROM s3_credentials WHERE id = 2`)
	if err != nil {
		t.Fatalf("select cred 2: %v", err)
	}
	gotSec, err := credNewOnly.DecodeSecret("SNOWYGOOD0002", 1, credRow.Secret)
	if err != nil || string(gotSec) != "secret-good" {
		t.Fatalf("cred 2 decode under kNew-only failed: got=%q err=%v", string(gotSec), err)
	}
	clear(gotSec)
}

func TestRotateDatabaseKeysWorksOnPre0007SchemaWithoutWrappedDEK(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "v040.sqlite")
	database, err := db.Open(db.Config{URL: "sqlite://" + filepath.ToSlash(dbPath), MaxConnections: 2}, sqlite.Driver)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := database.Context(context.Background())

	// Minimal pre-0007 tables: blobs has NO wrapped_dek column; s3_credentials has encv1: secret.
	for _, stmt := range []string{
		`CREATE TABLE blobs (id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL, encoding TEXT NOT NULL DEFAULT 'raw', storage_key TEXT NOT NULL, created_at DATETIME, updated_at DATETIME)`,
		`CREATE TABLE s3_credentials (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, access_key_id TEXT NOT NULL, secret_access_key TEXT NOT NULL, updated_at DATETIME)`,
	} {
		if _, err := db.Exec(ctx, stmt); err != nil {
			t.Fatalf("create pre-0007 table: %v", err)
		}
	}

	kOld := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	kNew := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	credOld, _ := s3auth.NewSecretCodec(true, kOld)
	credRotate, _ := s3auth.NewSecretCodec(true, kNew, kOld)
	credNewOnly, _ := s3auth.NewSecretCodec(true, kNew)
	ringRotate, _ := sse.NewKeyRing(true, kNew, kOld)

	stored, _ := credOld.EncodeSecret("SNOWYV040KEY1", 7, "v040-secret")
	if _, err := db.Exec(ctx, `INSERT INTO s3_credentials (id, user_id, access_key_id, secret_access_key, updated_at) VALUES (1, 7, 'SNOWYV040KEY1', ?, CURRENT_TIMESTAMP)`, stored); err != nil {
		t.Fatalf("insert v040 cred: %v", err)
	}

	res, err := sse.RotateDatabaseKeys(ctx, sqlitex.NewWriterGate(), ringRotate, credRotate, 10)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys on pre-0007 schema: %v", err)
	}
	if res.RewrappedBlobs != 0 || res.RewrappedCredentials != 1 {
		t.Fatalf("pre-0007 RotateResult = %+v, want {RewrappedBlobs:0 RewrappedCredentials:1}", res)
	}
	updated, err := db.SelectOne[struct {
		Secret string `db:"secret_access_key"`
	}](ctx, `SELECT secret_access_key FROM s3_credentials WHERE id = 1`)
	if err != nil {
		t.Fatalf("select cred: %v", err)
	}
	dec, err := credNewOnly.DecodeSecret("SNOWYV040KEY1", 7, updated.Secret)
	if err != nil || string(dec) != "v040-secret" {
		t.Fatalf("decode rotated pre-0007 cred failed: %q err=%v", string(dec), err)
	}
	clear(dec)
}

func TestRotateDatabaseKeysWebhooksDryRunIdempotentAndPartial(t *testing.T) {
	t.Parallel()
	client := tests.New(t)
	ctx := client.Context()
	gate := sqlitex.NewWriterGate()

	kOld := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	kNew := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	kRogue := "base64:" + base64.StdEncoding.EncodeToString(randomBytes(t, 32))

	ringRotate, _ := sse.NewKeyRing(true, kNew, kOld)
	credRotate, _ := s3auth.NewSecretCodec(true, kNew, kOld)

	whOld, _ := webhook.NewSecretCodec(true, kOld)
	whNew, _ := webhook.NewSecretCodec(true, kNew)
	whRogue, _ := webhook.NewSecretCodec(true, kRogue)
	whRotate, _ := webhook.NewSecretCodec(true, kNew, kOld)

	now := time.Now().UTC().Truncate(time.Second)

	// 1. Old key target (both secret and auth_token)
	oldSec, _ := whOld.EncodeSecret("alpha", webhook.SecretFieldSigning, []byte("whsec_YWxwaGE="))
	oldTok, _ := whOld.EncodeSecret("alpha", webhook.SecretFieldAuthToken, []byte("tok-alpha"))
	// 2. Already-current key target
	curSec, _ := whNew.EncodeSecret("bravo", webhook.SecretFieldSigning, []byte("whsec_YnJhdm8="))
	// 3. No secrets target (should be ignored)
	// 4. Undecryptable rogue target (should be counted in FailedWebhooks without blocking alpha)
	rogueSec, _ := whRogue.EncodeSecret("charlie", webhook.SecretFieldSigning, []byte("whsec_cm9ndWU="))

	for _, row := range []struct {
		name, url, sec, tok string
	}{
		{"alpha", "https://hooks.example.com/a", oldSec, oldTok},
		{"bravo", "https://hooks.example.com/b", curSec, ""},
		{"empty", "https://hooks.example.com/e", "", ""},
		{"charlie", "https://hooks.example.com/c", rogueSec, ""},
	} {
		if _, err := db.Exec(ctx, `
			INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled, created_at, updated_at)
			VALUES (?, ?, ?, ?, 1, ?, ?)
		`, row.name, row.url, row.sec, row.tok, now, now); err != nil {
			t.Fatalf("insert webhook %s: %v", row.name, err)
		}
	}

	// Dry-run counts without modifying rows.
	dryRes, dryErr := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{
		BatchSize:    2,
		DryRun:       true,
		WebhookCodec: whRotate,
	})
	if !errors.Is(dryErr, sse.ErrPartialRotation) {
		t.Fatalf("dry-run err = %v, want ErrPartialRotation", dryErr)
	}
	if dryRes.RewrappedWebhooks != 1 || dryRes.SkippedCurrent != 1 || dryRes.FailedWebhooks != 1 || len(dryRes.FailedWebhookNames) != 1 || dryRes.FailedWebhookNames[0] != "charlie" {
		t.Fatalf("dry-run res = %+v", dryRes)
	}

	// Real pass commits alpha and reports charlie failure.
	res, err := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{
		BatchSize:    2,
		WebhookCodec: whRotate,
	})
	if !errors.Is(err, sse.ErrPartialRotation) {
		t.Fatalf("real pass err = %v, want ErrPartialRotation", err)
	}
	if res.RewrappedWebhooks != 1 || res.SkippedCurrent != 1 || res.FailedWebhooks != 1 || len(res.FailedWebhookNames) != 1 || res.FailedWebhookNames[0] != "charlie" {
		t.Fatalf("real pass res = %+v", res)
	}

	// Verify alpha now decrypts with kNew ONLY.
	alphaRow, err := db.SelectOne[struct {
		Sec string `db:"encrypted_secret"`
		Tok string `db:"encrypted_auth_token"`
	}](ctx, `SELECT encrypted_secret, encrypted_auth_token FROM webhooks WHERE name = 'alpha'`)
	if err != nil {
		t.Fatalf("select alpha: %v", err)
	}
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
	if _, err := db.Exec(ctx, `DELETE FROM webhooks WHERE name = 'charlie'`); err != nil {
		t.Fatalf("delete charlie: %v", err)
	}
	res2, err := sse.RotateDatabaseKeysWithOptions(ctx, gate, ringRotate, credRotate, sse.RotateOptions{
		BatchSize:    2,
		WebhookCodec: whRotate,
	})
	if err != nil {
		t.Fatalf("second pass err = %v", err)
	}
	if res2.RewrappedWebhooks != 0 || res2.SkippedCurrent != 2 || res2.FailedWebhooks != 0 {
		t.Fatalf("second pass res = %+v, want RewrappedWebhooks=0 SkippedCurrent=2", res2)
	}
}
