package sse_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/s3auth"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/tests"
)

// testCredRewrapper adapts s3auth.SecretCodec to sse.CredentialRewrapper for testing
// until integrator-7 adds ReencodeSecret directly to s3auth.SecretCodec.
type testCredRewrapper struct {
	current *s3auth.SecretCodec
	all     *s3auth.SecretCodec
}

func (r *testCredRewrapper) HasPersistentKey() bool {
	return r.all != nil && r.all.HasPersistentKey()
}

func (r *testCredRewrapper) ReencodeSecret(accessKeyID string, userID int64, stored string) (string, bool, error) {
	if r.current != nil {
		if plain, err := r.current.DecodeSecret(accessKeyID, userID, stored); err == nil {
			clear(plain)
			return stored, false, nil
		}
	}
	plain, err := r.all.DecodeSecret(accessKeyID, userID, stored)
	if err != nil {
		return "", false, err
	}
	defer clear(plain)

	newStored, err := r.all.EncodeSecret(accessKeyID, userID, string(plain))
	if err != nil {
		return "", false, err
	}
	return newStored, true, nil
}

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
	goodRewrapper := &testCredRewrapper{current: persistCodec, all: persistCodec}
	nonPersistRewrapper := &testCredRewrapper{current: plainCodec, all: plainCodec}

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
	credRewrapper := &testCredRewrapper{current: credCurrent, all: credRotateAll}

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

	// Seed 5 credentials: 2 old1, 1 old2, 1 current, 1 plain:.
	type credExpect struct {
		accessKey string
		rawSecret string
	}
	var expectedCreds []credExpect
	insertCred := func(id int64, codec *s3auth.SecretCodec) {
		ak := fmt.Sprintf("SNOWYKEY%04d", id)
		rawSec := fmt.Sprintf("secret-material-%04d", id)
		stored, err := codec.EncodeSecret(ak, 1, rawSec)
		if err != nil {
			t.Fatalf("EncodeSecret %d: %v", id, err)
		}
		if _, err := db.Exec(ctx, `
			INSERT INTO s3_credentials (id, user_id, name, access_key_id, secret_access_key, grants, created_at, updated_at)
			VALUES (?, 1, ?, ?, ?, '[]', ?, ?)
		`, id, fmt.Sprintf("cred-%d", id), ak, stored, now, now); err != nil {
			t.Fatalf("insert cred %d: %v", id, err)
		}
		expectedCreds = append(expectedCreds, credExpect{accessKey: ak, rawSecret: rawSec})
	}

	insertCred(1, credOld1)
	insertCred(2, credOld2)
	insertCred(3, credCurrent)
	insertCred(4, credPlain)
	insertCred(5, credOld1)

	// Rotate with small batchSize=2 to exercise multi-batch pagination & WriterGate release.
	res, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRewrapper, 2)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys: %v", err)
	}
	if res.RewrappedBlobs != 4 || res.RewrappedCredentials != 3 || res.SkippedCurrent != 2 {
		t.Fatalf("RotateResult = %+v, want {RewrappedBlobs:4 RewrappedCredentials:3 SkippedCurrent:2}", res)
	}

	// Second pass is completely idempotent: 0 rewrapped, all 9 encv1 rows skipped.
	res2, err := sse.RotateDatabaseKeys(ctx, gate, ringRotate, credRewrapper, 2)
	if err != nil {
		t.Fatalf("RotateDatabaseKeys pass 2: %v", err)
	}
	if res2.RewrappedBlobs != 0 || res2.RewrappedCredentials != 0 || res2.SkippedCurrent != 9 {
		t.Fatalf("RotateResult pass 2 = %+v, want {RewrappedBlobs:0 RewrappedCredentials:0 SkippedCurrent:9}", res2)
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

	// Verify EVERY credential decrypts using credCurrent ALONE (previous keys removed!).
	for _, exp := range expectedCreds {
		row, err := db.SelectOne[struct {
			Secret string `db:"secret_access_key"`
		}](ctx, `SELECT secret_access_key FROM s3_credentials WHERE access_key_id = ?`, exp.accessKey)
		if err != nil {
			t.Fatalf("select cred %s: %v", exp.accessKey, err)
		}
		gotSec, err := credCurrent.DecodeSecret(exp.accessKey, 1, row.Secret)
		if err != nil || string(gotSec) != exp.rawSecret {
			t.Fatalf("cred %s decode under current-only key failed: got=%q err=%v", exp.accessKey, string(gotSec), err)
		}
		clear(gotSec)
	}
}
