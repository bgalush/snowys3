package feature_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func newBucketsTestClient(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()
	return tests.New(t, with...)
}

func TestBucketsUnauthenticatedAndRBACCRUD(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ops-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "sec-auditor" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "bob" })

	// Unauthenticated requests return 401.
	client.GetJSON("/snowy/api/v1/buckets").AssertUnauthorized()
	client.PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "alpha"}).AssertUnauthorized()
	client.GetJSON("/snowy/api/v1/buckets/alpha").AssertUnauthorized()
	client.PatchJSON("/snowy/api/v1/buckets/alpha", map[string]any{}).AssertUnauthorized()
	client.DeleteJSON("/snowy/api/v1/buckets/alpha").AssertUnauthorized()

	// Empty list emits {"items":[]} (not null).
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets").AssertOK().AssertJSONCount("items", 0)

	// Auditor is strictly read-only on mutations.
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "auditor-nope",
	}).AssertForbidden()

	// Reserved name "snowy" and invalid bucket names fail validation (422), while "metrics" and dotted names succeed.
	for _, bad := range []string{"snowy", "Bad_Bucket", "192.168.1.1", "ab", "xn--reserved"} {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name": bad,
		}).AssertUnprocessable().AssertInvalid("name")
	}

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "metrics",
	}).
		AssertCreated().
		AssertJSONPath("name", "metrics").
		AssertJSONPath("storage_type", "cas").
		AssertJSONPath("owner_id", admin.ID).
		AssertJSONPath("owner", admin.Username).
		AssertJSONPath("anonymous_access", "private").
		AssertJSONPath("cors_rules", []any{})

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "my.dotted.bucket",
		"storage_type": "filetree",
		"owner":        bob.Username,
	}).
		AssertCreated().
		AssertJSONPath("name", "my.dotted.bucket").
		AssertJSONPath("storage_type", "filetree").
		AssertJSONPath("owner_id", bob.ID).
		AssertJSONPath("owner", bob.Username)

	// Duplicate bucket name returns 409 Conflict.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "metrics",
	}).AssertConflict()

	// Member Alice creates her own bucket; cannot assign another owner (403).
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":  "alice-for-bob",
		"owner": bob.Username,
	}).AssertForbidden()

	corsRules := []map[string]any{
		{"AllowedOrigins": []string{"https://app.example"}, "AllowedMethods": []string{"GET", "PUT"}},
	}
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":             "alice-data",
		"storage_type":     "cas",
		"anonymous_access": "download",
		"cors_rules":       corsRules,
	}).
		AssertCreated().
		AssertJSONPath("name", "alice-data").
		AssertJSONPath("owner_id", alice.ID).
		AssertJSONPath("owner", alice.Username).
		AssertJSONPath("anonymous_access", "download").
		AssertJSONCount("cors_rules", 1).
		AssertJSONPath("cors_rules.0.AllowedOrigins.0", "https://app.example").
		AssertJSONPath("cors_rules.0.AllowedMethods.1", "PUT")

	// Validation rejects malformed CORS rules, invalid storage_type, and invalid anonymous_access.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":       "bad-cors-bucket",
		"cors_rules": []map[string]any{{"AllowedOrigins": []string{"*"}, "AllowedMethods": []string{"INVALID"}}},
	}).AssertUnprocessable().AssertInvalid("cors_rules")
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "bad-kind-bucket",
		"storage_type": "glacier",
	}).AssertUnprocessable().AssertInvalid("storage_type")
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":             "bad-anon-bucket",
		"anonymous_access": "world",
	}).AssertUnprocessable().AssertInvalid("anonymous_access")

	// Grant Alice read+list on Bob's bucket AND a redundant grant on her own bucket;
	// GET /buckets must list each visible bucket exactly once.
	client.ActingAs(&bob).PutJSON("/snowy/api/v1/buckets/my.dotted.bucket/grants/"+alice.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK()
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/alice-data/grants/"+alice.Username, map[string]any{
		"permissions": []string{"read"},
	}).AssertOK()

	// Real Bearer token auth works end-to-end on /snowy/api/v1/buckets.
	aliceTok := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{
		"name": "bucket-cli",
	}).AssertCreated().JSON[actions.CreateTokenResult]()
	client.WithToken(aliceTok.Token).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.name", "alice-data").
		AssertJSONPath("items.1.name", "my.dotted.bucket")

	// GET /buckets: admin and auditor see all 3 sorted by name ASC; Alice sees owned + granted (2); Bob sees own (1).
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 3).
		AssertJSONPath("items.0.name", "alice-data").
		AssertJSONPath("items.1.name", "metrics").
		AssertJSONPath("items.2.name", "my.dotted.bucket")

	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 3)

	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.name", "alice-data").
		AssertJSONPath("items.1.name", "my.dotted.bucket")

	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 1).
		AssertJSONPath("items.0.name", "my.dotted.bucket")

	// GET /buckets/{bucket}: admin, auditor, owner, and granted member succeed; unrelated member -> 403; missing -> 404.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/my.dotted.bucket").AssertOK()
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/metrics").AssertForbidden()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket").AssertNotFound()

	// PATCH /buckets/{bucket}: storage_type conversion is strictly rejected (422) for both owner and admin.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"storage_type": "filetree",
	}).AssertUnprocessable().AssertInvalid("storage_type")
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"storage_type": "memory",
	}).AssertUnprocessable().AssertInvalid("storage_type")
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/alice-data").
		AssertOK().
		AssertJSONPath("storage_type", "cas")

	// PATCH /buckets/{bucket}: auditor and non-owner (even granted collaborator!) get 403.
	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"anonymous_access": "public",
	}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"anonymous_access": "public",
	}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/my.dotted.bucket", map[string]any{
		"anonymous_access": "public",
	}).AssertForbidden()

	// Owner updates anonymous_access and clears cors_rules to null; cannot transfer owner (403).
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"owner": bob.Username,
	}).AssertForbidden()

	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"anonymous_access": "public",
		"cors_rules":       nil,
	}).
		AssertOK().
		AssertJSONPath("anonymous_access", "public").
		AssertJSONPath("cors_rules", []any{})

	// Empty PATCH is a safe no-op.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{}).
		AssertOK().
		AssertJSONPath("anonymous_access", "public")

	// Admin transfers ownership to Bob, then clears owner to null.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"owner": bob.Username,
	}).
		AssertOK().
		AssertJSONPath("owner_id", bob.ID).
		AssertJSONPath("owner", bob.Username)

	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"owner": nil,
	}).
		AssertOK().
		AssertJSONPath("owner_id", nil).
		AssertJSONPath("owner", nil)

	// Unowned bucket denies member mutations and ungranted views, while admin and auditor retain access.
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"anonymous_access": "private"}).AssertForbidden()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK()
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"owner": "no-such-user"}).AssertNotFound()

	// Restore Alice as owner for delete tests.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{
		"owner": alice.Username,
	}).AssertOK()

	// DELETE /buckets/{bucket}: auditor and non-owner get 403.
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()

	// Non-empty CAS bucket (committed object) returns 409 Conflict.
	store := services.From(client.Context()).Store
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "alice-data",
		Key:           "hello.txt",
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("hello")),
	}); err != nil {
		t.Fatalf("PutObject(cas): %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertConflict()

	// Delete object, start an active multipart upload -> still 409 Conflict.
	if _, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{
		Bucket: "alice-data",
		Key:    "hello.txt",
	}); err != nil {
		t.Fatalf("DeleteObject(cas): %v", err)
	}
	up, err := store.CreateMultipartUpload(client.Context(), storage.CreateMultipartUploadInput{
		Bucket: "alice-data",
		Key:    "parted.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(cas): %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertConflict()

	// Abort multipart upload -> empty bucket deletes cleanly (204).
	if err := store.AbortMultipartUpload(client.Context(), storage.AbortMultipartUploadInput{
		Bucket:   "alice-data",
		Key:      "parted.bin",
		UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload(cas): %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "alice-data"})

	// Non-empty filetree bucket returns 409; empty filetree bucket deletes and cascades grants.
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "my.dotted.bucket",
		Key:           "notes.txt",
		ContentLength: 4,
		Body:          bytes.NewReader([]byte("note")),
	}); err != nil {
		t.Fatalf("PutObject(filetree): %v", err)
	}
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/my.dotted.bucket").AssertConflict()
	if _, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{
		Bucket: "my.dotted.bucket",
		Key:    "notes.txt",
	}); err != nil {
		t.Fatalf("DeleteObject(filetree): %v", err)
	}
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/my.dotted.bucket").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "my.dotted.bucket"})
	client.AssertDatabaseCount("bucket_grants", 0)
}

func TestBucketsMemberCreationFlagAndQuotaCeilings(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ops-admin" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })

	svc := services.From(client.Context())
	svc.Security.AllowMemberBucketCreate = false
	svc.Storage.DefaultBucketType = storage.StorageFiletree
	svc.Storage.DefaultBucketMaxBytes = 1000
	svc.Storage.DefaultBucketMaxObjects = 10

	// When allow_member_bucket_create == false, member receives 403 while admin succeeds.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "blocked-member-bucket",
	}).AssertForbidden()

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "admin-defaulted",
	}).
		AssertCreated().
		AssertJSONPath("storage_type", "filetree").
		AssertJSONPath("max_bytes", 1000).
		AssertJSONPath("max_objects", 10)

	// Re-enable member creation and test default inheritance + quota ceiling enforcement.
	svc.Security.AllowMemberBucketCreate = true

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "alice-defaults",
	}).
		AssertCreated().
		AssertJSONPath("storage_type", "filetree").
		AssertJSONPath("max_bytes", 1000).
		AssertJSONPath("max_objects", 10)

	// Member cannot create with negative quota (422), higher quota (403), or 0 unlimited (403).
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":      "alice-neg-quota",
		"max_bytes": -5,
	}).AssertUnprocessable().AssertInvalid("max_bytes")
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":      "alice-too-big",
		"max_bytes": 2000,
	}).AssertForbidden()
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":      "alice-unlimited",
		"max_bytes": 0,
	}).AssertForbidden()
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":        "alice-unlimited-obj",
		"max_objects": 0,
	}).AssertForbidden()

	// Member MAY create with strictly lower quotas.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":        "alice-tight",
		"max_bytes":   500,
		"max_objects": 5,
	}).
		AssertCreated().
		AssertJSONPath("max_bytes", 500).
		AssertJSONPath("max_objects", 5)

	// Member lowering quota on PATCH succeeds; raising or setting 0 returns 403.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes":   250,
		"max_objects": 2,
	}).
		AssertOK().
		AssertJSONPath("max_bytes", 250).
		AssertJSONPath("max_objects", 2)

	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": 251,
	}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": 0,
	}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_objects": 3,
	}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_objects": 0,
	}).AssertForbidden()

	// Invalid negative or null numeric quota returns 422.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": -1,
	}).AssertUnprocessable().AssertInvalid("max_bytes")
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": nil,
	}).AssertUnprocessable().AssertInvalid("max_bytes")

	// Admin CAN raise quotas and remove limits (set 0 unlimited).
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes":   0,
		"max_objects": 0,
	}).
		AssertOK().
		AssertJSONPath("max_bytes", 0).
		AssertJSONPath("max_objects", 0)

	// On an unlimited (0) bucket, member still gets 403 when trying to send 0,
	// and MAY tighten down to a finite limit.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": 0,
	}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": 400,
	}).
		AssertOK().
		AssertJSONPath("max_bytes", 400)

	// Demoting Alice to auditor strips mutation rights even on buckets she owns.
	if _, err := db.Table("users").Where("id", "=", alice.ID).Update(client.Context(), db.Values{
		"role": string(models.RoleAuditor),
	}); err != nil {
		t.Fatalf("demote alice to auditor: %v", err)
	}
	alice.Role = models.RoleAuditor
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{
		"max_bytes": 100,
	}).AssertForbidden()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-tight").AssertForbidden()
}

func TestBucketsMemoryRAMSyncAndNonEmptyDelete(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "ram-cache",
		"storage_type": "memory",
	}).
		AssertCreated().
		AssertJSONPath("storage_type", "memory").
		AssertJSONPath("logical_bytes", 0).
		AssertJSONPath("object_count", 0)

	store := services.From(client.Context()).Store

	// Upload a 60-byte object purely in RAM.
	payload60 := bytes.Repeat([]byte("a"), 60)
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "ram-cache",
		Key:           "obj-1",
		ContentLength: int64(len(payload60)),
		Body:          bytes.NewReader(payload60),
	}); err != nil {
		t.Fatalf("PutObject(obj-1): %v", err)
	}

	// Control-Plane GET reflects live RAM counters.
	got := client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/ram-cache").
		AssertOK().
		JSON[actions.Bucket]()
	if got.LogicalBytes != 60 || got.ObjectCount != 1 {
		t.Fatalf("live RAM counters = (%d bytes, %d objs), want (60, 1)", got.LogicalBytes, got.ObjectCount)
	}

	// PATCH updates max_bytes=100, max_objects=2, anonymous_access=download and syncs memory.Backend RAM!
	corsRules := []map[string]any{{"AllowedOrigins": []string{"*"}, "AllowedMethods": []string{"GET"}}}
	updated := client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/ram-cache", map[string]any{
		"max_bytes":        100,
		"max_objects":      2,
		"anonymous_access": "download",
		"cors_rules":       corsRules,
	}).
		AssertOK().
		AssertJSONPath("max_bytes", 100).
		AssertJSONPath("max_objects", 2).
		AssertJSONPath("anonymous_access", "download").
		AssertJSONCount("cors_rules", 1).
		AssertJSONPath("cors_rules.0.AllowedOrigins.0", "*").
		JSON[actions.Bucket]()
	if updated.LogicalBytes != 60 || updated.ObjectCount != 1 {
		t.Fatalf("PATCH dropped RAM counters: got (%d, %d), want (60, 1)", updated.LogicalBytes, updated.ObjectCount)
	}

	// RAM quota enforcement immediately reflects the synced max_bytes=100 ceiling.
	payload50 := bytes.Repeat([]byte("b"), 50)
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "ram-cache",
		Key:           "obj-over-bytes",
		ContentLength: int64(len(payload50)),
		Body:          bytes.NewReader(payload50),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("PutObject(50 bytes over 100 max_bytes) err = %v, want ErrQuotaExceeded", err)
	}

	// A 30-byte object fits (60+30=90 <= 100, count=2 <= 2); a 3rd object hits max_objects=2.
	payload30 := bytes.Repeat([]byte("c"), 30)
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "ram-cache",
		Key:           "obj-2",
		ContentLength: int64(len(payload30)),
		Body:          bytes.NewReader(payload30),
	}); err != nil {
		t.Fatalf("PutObject(obj-2): %v", err)
	}
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket:        "ram-cache",
		Key:           "obj-3",
		ContentLength: 1,
		Body:          bytes.NewReader([]byte("x")),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("PutObject(3rd obj over max_objects=2) err = %v, want ErrQuotaExceeded", err)
	}

	// Deleting a non-empty memory bucket returns 409 Conflict.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/ram-cache").AssertConflict()

	// Remove RAM objects, then DELETE succeeds (204) and evicts RAM + SQLite.
	for _, key := range []string{"obj-1", "obj-2"} {
		if _, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{
			Bucket: "ram-cache",
			Key:    key,
		}); err != nil {
			t.Fatalf("DeleteObject(%s): %v", key, err)
		}
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/ram-cache").AssertNoContent()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/ram-cache").AssertNotFound()
}

func TestBucketsForceDeleteAcrossBackendsAndRBAC(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "force-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "force-auditor" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "force-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "force-bob" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "force-collab" })

	store := services.From(client.Context()).Store

	seedBucket := func(name, storageType string) {
		t.Helper()
		client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         name,
			"storage_type": storageType,
		}).AssertCreated()

		for _, item := range []struct {
			key  string
			body string
		}{
			{"alpha.txt", "alpha-payload"},
			{"nested/beta.txt", "beta-payload-data"},
		} {
			if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
				Bucket:        name,
				Key:           item.key,
				ContentLength: int64(len(item.body)),
				Body:          bytes.NewReader([]byte(item.body)),
			}); err != nil {
				t.Fatalf("PutObject(%s/%s): %v", name, item.key, err)
			}
		}

		up, err := store.CreateMultipartUpload(client.Context(), storage.CreateMultipartUploadInput{
			Bucket: name,
			Key:    "inflight.bin",
		})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", name, err)
		}
		if _, err := store.UploadPart(client.Context(), storage.UploadPartInput{
			Bucket:        name,
			Key:           "inflight.bin",
			UploadID:      up.UploadID,
			PartNumber:    1,
			ContentLength: 6,
			Body:          bytes.NewReader([]byte("part01")),
		}); err != nil {
			t.Fatalf("UploadPart(%s): %v", name, err)
		}
	}

	seedBucket("force-cas", "cas")
	seedBucket("force-ft", "filetree")
	seedBucket("force-mem", "memory")

	// Grant collaborator manage permission on force-cas; collaborator must STILL be forbidden from deleting.
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/force-cas/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	// Without force (or with force=false), non-empty bucket still returns 409 Conflict.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas").AssertConflict()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas?force=false").AssertConflict()

	// Invalid or non-strict force query parameters return 422 Unprocessable Entity.
	for _, query := range []string{
		"?force=notabool",
		"?force=",
		"?force",
		"?force=1",
		"?force=0",
		"?force=t",
		"?force=TRUE",
		"?force=true&force=false",
	} {
		client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas" + query).
			AssertUnprocessable().
			AssertInvalid("force")
	}

	// RBAC: auditor, non-owner member, and manage-grant collaborator receive 403 and do NOT delete objects.
	for _, actor := range []*models.User{&auditor, &bob, &collab} {
		client.ActingAs(actor).DeleteJSON("/snowy/api/v1/buckets/force-cas?force=true").AssertForbidden()
	}
	if _, err := store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "force-cas", Key: "alpha.txt"}); err != nil {
		t.Fatalf("unauthorized force delete must not delete objects: %v", err)
	}

	// Owner force-deletes non-empty CAS bucket -> 204, objects + multiparts + grants + blobs cleaned.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "force-cas"})
	client.AssertDatabaseCount("bucket_grants", 0)

	// Admin force-deletes non-empty filetree bucket -> 204, nested files + staging + bucket removed.
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/force-ft?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "force-ft"})

	// Owner force-deletes non-empty memory bucket -> 204, RAM objects + multiparts + bucket evicted.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-mem?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "force-mem"})
	client.AssertDatabaseCount("objects", 0)
	client.AssertDatabaseCount("multipart_uploads", 0)
}

func TestBucketsForceDeleteWithExpiredMultipartUpload(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)

	alice := client.Create(factories.User, func(u *models.User) { u.Username = "expired-mp-alice" })
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":         "expired-mp-cas",
		"storage_type": "cas",
	}).AssertCreated()

	store := services.From(client.Context()).Store
	up, err := store.CreateMultipartUpload(client.Context(), storage.CreateMultipartUploadInput{
		Bucket: "expired-mp-cas",
		Key:    "stale-upload.bin",
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload: %v", err)
	}
	if _, err := store.UploadPart(client.Context(), storage.UploadPartInput{
		Bucket:        "expired-mp-cas",
		Key:           "stale-upload.bin",
		UploadID:      up.UploadID,
		PartNumber:    1,
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("stale")),
	}); err != nil {
		t.Fatalf("UploadPart: %v", err)
	}

	// Travel past default 168h MultipartTTL so ListMultipartUploads hides the upload
	// while the unreaped row still exists in multipart_uploads.
	client.Travel(8 * 24 * time.Hour)

	listed, err := store.ListMultipartUploads(client.Context(), storage.ListMultipartUploadsInput{
		Bucket: "expired-mp-cas",
	})
	if err != nil {
		t.Fatalf("ListMultipartUploads: %v", err)
	}
	if len(listed.Uploads) != 0 {
		t.Fatalf("expected 0 active uploads after traveling past TTL, got %d", len(listed.Uploads))
	}

	// Non-force DELETE still returns 409 Conflict until reaped/forced.
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/expired-mp-cas").AssertConflict()

	// Force DELETE reaps expired uploads and deletes the bucket cleanly (204).
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/expired-mp-cas?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "expired-mp-cas"})
	client.AssertDatabaseCount("multipart_uploads", 0)
}

func TestBucketsObjectLockCreateFieldsAndForceDeleteGuardrails(t *testing.T) {
	t.Parallel()

	client := newBucketsTestClient(t)
	ctx := client.Context()
	svc := services.From(ctx)
	if svc == nil || svc.Store == nil {
		t.Fatal("services not initialized")
	}

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ol-cp-admin" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "ol-cp-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "ol-cp-collab" })

	// 1. filetree rejects object_lock_enabled=true with 422 Unprocessable Entity.
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":                "ol-ft-nope",
		"storage_type":        "filetree",
		"object_lock_enabled": true,
	}).AssertUnprocessable().AssertInvalid("object_lock_enabled")

	// Also rejected when storage_type is omitted and server default is filetree.
	origDefault := svc.Storage.DefaultBucketType
	svc.Storage.DefaultBucketType = storage.StorageFiletree
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":                "ol-ft-default-nope",
		"object_lock_enabled": true,
	}).AssertUnprocessable().AssertInvalid("object_lock_enabled")
	svc.Storage.DefaultBucketType = origDefault

	// 2. cas & memory create with object_lock_enabled=true -> auto-enables versioning_status="enabled".
	for _, kind := range []string{"cas", "memory"} {
		name := "ol-cp-" + kind
		client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":                name,
			"storage_type":        kind,
			"object_lock_enabled": true,
		}).
			AssertCreated().
			AssertJSONPath("name", name).
			AssertJSONPath("object_lock_enabled", true).
			AssertJSONPath("versioning_status", "enabled")

		client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/"+name).
			AssertOK().
			AssertJSONPath("object_lock_enabled", true).
			AssertJSONPath("versioning_status", "enabled")
	}

	// GET /buckets list includes object_lock_enabled and versioning_status.
	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets").
		AssertOK().
		AssertJSONCount("items", 2).
		AssertJSONPath("items.0.object_lock_enabled", true).
		AssertJSONPath("items.0.versioning_status", "enabled").
		AssertJSONPath("items.1.object_lock_enabled", true).
		AssertJSONPath("items.1.versioning_status", "enabled")

	// Grant collab full permissions including manage -> still 403 on DELETE.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/ol-cp-cas/grants/ol-cp-collab", map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	// 3. Strict bypass_governance query parameter validation (422).
	for _, query := range []string{
		"?bypass_governance=true",
		"?force=false&bypass_governance=true",
		"?force=true&bypass_governance=yes",
		"?force=true&bypass_governance=1",
		"?force=true&bypass_governance=true&bypass_governance=false",
	} {
		client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas" + query).
			AssertUnprocessable().AssertInvalid("bypass_governance")
	}

	// 4. Seed GOVERNANCE object + unlocked sibling in ol-cp-cas.
	govUntil := time.Now().UTC().Add(24 * time.Hour)
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ol-cp-cas",
		Key:           "sibling.txt",
		ContentLength: 7,
		Body:          bytes.NewReader([]byte("sibling")),
	}); err != nil {
		t.Fatalf("PutObject sibling: %v", err)
	}
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ol-cp-cas",
		Key:           "gov.txt",
		ContentLength: 3,
		Body:          bytes.NewReader([]byte("gov")),
		Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: govUntil},
	}); err != nil {
		t.Fatalf("PutObject gov: %v", err)
	}

	// Collaborator denied 403 even with manage grant.
	client.ActingAs(&collab).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas?force=true&bypass_governance=true").AssertForbidden()

	// Plain ?force=true refuses active GOVERNANCE with 409 Conflict and preserves sibling.txt (no partial delete!).
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas?force=true").AssertConflict()
	if _, err := svc.Store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ol-cp-cas", Key: "sibling.txt"}); err != nil {
		t.Fatalf("sibling.txt should remain intact after 409 pre-check refusal: %v", err)
	}

	// ?force=true&bypass_governance=true succeeds for owner and purges GOVERNANCE bucket.
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas?force=true&bypass_governance=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "ol-cp-cas"})

	// 5. Seed COMPLIANCE + LegalHold ON + unlocked sibling in ol-cp-memory.
	compUntil := time.Now().UTC().Add(48 * time.Hour)
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ol-cp-memory",
		Key:           "mem-sibling.txt",
		ContentLength: 7,
		Body:          bytes.NewReader([]byte("sibling")),
	}); err != nil {
		t.Fatalf("PutObject mem-sibling: %v", err)
	}
	compObj, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ol-cp-memory",
		Key:           "comp.txt",
		ContentLength: 4,
		Body:          bytes.NewReader([]byte("comp")),
		Retention:     &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: compUntil},
	})
	if err != nil {
		t.Fatalf("PutObject comp: %v", err)
	}
	lhObj, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "ol-cp-memory",
		Key:           "hold.txt",
		ContentLength: 4,
		Body:          bytes.NewReader([]byte("hold")),
		LegalHold:     storage.LegalHoldOn,
	})
	if err != nil {
		t.Fatalf("PutObject hold: %v", err)
	}

	// Even admin with ?force=true&bypass_governance=true gets 409 Conflict while COMPLIANCE or LegalHold ON is active!
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/ol-cp-memory?force=true&bypass_governance=true").AssertConflict()
	if _, err := svc.Store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ol-cp-memory", Key: "mem-sibling.txt"}); err != nil {
		t.Fatalf("mem-sibling.txt should remain intact after 409 refusal: %v", err)
	}

	// Travel past COMPLIANCE expiration -> LegalHold ON STILL blocks ?force=true&bypass_governance=true!
	client.Travel(72 * time.Hour)
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/ol-cp-memory?force=true&bypass_governance=true").AssertConflict()

	// Lift LegalHold OFF (COMPLIANCE has already elapsed) -> plain ?force=true now succeeds (204)!
	if err := svc.Store.PutObjectLegalHold(client.Context(), storage.PutObjectLegalHoldInput{
		Bucket:    "ol-cp-memory",
		Key:       "hold.txt",
		VersionID: lhObj.VersionID,
		Status:    storage.LegalHoldOff,
	}); err != nil {
		t.Fatalf("PutObjectLegalHold OFF: %v", err)
	}
	_ = compObj
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/ol-cp-memory?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "ol-cp-memory"})
}
