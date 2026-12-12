package feature_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
	"github.com/bgalush/snowys3/tests"
)

func TestBucketsUnauthenticatedAndRBACCRUD(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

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

	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets").AssertOK().AssertJSONCount("items", 0)
	client.ActingAs(&auditor).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "auditor-nope"}).AssertForbidden()

	// Validation rejects reserved/invalid bucket names, malformed/null/oversized CORS rules, invalid storage_type, and invalid anonymous_access.
	for _, tc := range []struct {
		body      map[string]any
		wantField string
	}{
		{map[string]any{"name": "snowy"}, "name"},
		{map[string]any{"name": "Bad_Bucket"}, "name"},
		{map[string]any{"name": "192.168.1.1"}, "name"},
		{map[string]any{"name": "ab"}, "name"},
		{map[string]any{"name": "xn--reserved"}, "name"},
		{map[string]any{"name": "bad-cors-method", "cors_rules": []map[string]any{{"AllowedOrigins": []string{"*"}, "AllowedMethods": []string{"INVALID"}}}}, "cors_rules"},
		{map[string]any{"name": "bad-cors-null", "cors_rules": []any{nil}}, "cors_rules"},
		{map[string]any{"name": "bad-cors-mixed-null", "cors_rules": []any{map[string]any{"AllowedOrigins": []string{"*"}, "AllowedMethods": []string{"GET"}}, nil}}, "cors_rules"},
		{map[string]any{"name": "bad-cors-oversized", "cors_rules": []map[string]any{{"ID": strings.Repeat("x", 65*1024), "AllowedOrigins": []string{"*"}, "AllowedMethods": []string{"GET"}}}}, "cors_rules"},
		{map[string]any{"name": "bad-kind-bucket", "storage_type": "glacier"}, "storage_type"},
		{map[string]any{"name": "bad-anon-bucket", "anonymous_access": "world"}, "anonymous_access"},
	} {
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", tc.body).AssertUnprocessable().AssertInvalid(tc.wantField)
	}

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "metrics"}).
		AssertCreated().
		AssertJSONPath("name", "metrics").
		AssertJSONPath("storage_type", "cas").
		AssertJSONPath("owner_id", admin.ID).
		AssertJSONPath("owner", admin.Username).
		AssertJSONPath("anonymous_access", "private").
		AssertJSONPath("cors_rules", []any{})

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "my.dotted.bucket", "storage_type": "filetree", "owner": bob.Username,
	}).AssertCreated().
		AssertJSONPath("name", "my.dotted.bucket").
		AssertJSONPath("storage_type", "filetree").
		AssertJSONPath("owner_id", bob.ID).
		AssertJSONPath("owner", bob.Username)

	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "metrics"}).AssertConflict()
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "alice-for-bob", "owner": bob.Username}).AssertForbidden()

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name":             "alice-data",
		"storage_type":     "cas",
		"anonymous_access": "download",
		"cors_rules":       []map[string]any{{"AllowedOrigins": []string{"https://app.example"}, "AllowedMethods": []string{"GET", "PUT"}}},
	}).AssertCreated().
		AssertJSONPath("name", "alice-data").
		AssertJSONPath("owner_id", alice.ID).
		AssertJSONPath("owner", alice.Username).
		AssertJSONPath("anonymous_access", "download").
		AssertJSONCount("cors_rules", 1).
		AssertJSONPath("cors_rules.0.AllowedOrigins.0", "https://app.example").
		AssertJSONPath("cors_rules.0.AllowedMethods.1", "PUT")

	// Grant Alice read+list on Bob's bucket AND a redundant grant on her own bucket;
	// GET /buckets must list each visible bucket exactly once.
	client.ActingAs(&bob).PutJSON("/snowy/api/v1/buckets/my.dotted.bucket/grants/"+alice.Username, map[string]any{"permissions": []string{"read", "list"}}).AssertOK()
	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/alice-data/grants/"+alice.Username, map[string]any{"permissions": []string{"read"}}).AssertOK()

	aliceTok := client.ActingAs(&alice).PostJSON("/snowy/api/v1/auth/tokens", map[string]any{"name": "bucket-cli"}).AssertCreated().JSON[actions.CreateTokenResult]()
	client.WithToken(aliceTok.Token).GetJSON("/snowy/api/v1/buckets").
		AssertOK().AssertJSONCount("items", 2).
		AssertJSONPath("items.0.name", "alice-data").AssertJSONPath("items.1.name", "my.dotted.bucket")

	// Visibility & RBAC checks across admin, auditor, owner, and member.
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets").
		AssertOK().AssertJSONCount("items", 3).
		AssertJSONPath("items.0.name", "alice-data").AssertJSONPath("items.1.name", "metrics").AssertJSONPath("items.2.name", "my.dotted.bucket")
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets").AssertOK().AssertJSONCount("items", 3)
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets").AssertOK().AssertJSONCount("items", 2)
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets").AssertOK().AssertJSONCount("items", 1).AssertJSONPath("items.0.name", "my.dotted.bucket")

	for _, actor := range []*models.User{&admin, &auditor, &alice} {
		client.ActingAs(actor).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK()
	}
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/my.dotted.bucket").AssertOK()
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/metrics").AssertForbidden()
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/no-such-bucket").AssertNotFound()

	// PATCH: storage_type conversion rejected (422); non-owner/auditor denied (403).
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"storage_type": "filetree"}).AssertUnprocessable().AssertInvalid("storage_type")
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"storage_type": "memory"}).AssertUnprocessable().AssertInvalid("storage_type")
	client.ActingAs(&admin).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK().AssertJSONPath("storage_type", "cas")

	client.ActingAs(&auditor).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"anonymous_access": "public"}).AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"anonymous_access": "public"}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/my.dotted.bucket", map[string]any{"anonymous_access": "public"}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"owner": bob.Username}).AssertForbidden()

	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"anonymous_access": "public", "cors_rules": nil}).
		AssertOK().AssertJSONPath("anonymous_access", "public").AssertJSONPath("cors_rules", []any{})
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{}).AssertOK().AssertJSONPath("anonymous_access", "public")

	// Admin transfers ownership to Bob, clears owner to null, then restores Alice.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"owner": bob.Username}).
		AssertOK().AssertJSONPath("owner_id", bob.ID).AssertJSONPath("owner", bob.Username)
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"owner": nil}).
		AssertOK().AssertJSONPath("owner_id", nil).AssertJSONPath("owner", nil)
	client.ActingAs(&bob).GetJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()
	client.ActingAs(&bob).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"anonymous_access": "private"}).AssertForbidden()
	client.ActingAs(&auditor).GetJSON("/snowy/api/v1/buckets/alice-data").AssertOK()
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"owner": "no-such-user"}).AssertNotFound()
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-data", map[string]any{"owner": alice.Username}).AssertOK()

	// DELETE RBAC and non-empty bucket guards across CAS and filetree.
	client.ActingAs(&auditor).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertForbidden()

	store := services.From(client.Context()).Store
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "alice-data", Key: "hello.txt", ContentLength: 5, Body: bytes.NewReader([]byte("hello")),
	}); err != nil {
		t.Fatalf("PutObject(cas): %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertConflict()

	if _, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{Bucket: "alice-data", Key: "hello.txt"}); err != nil {
		t.Fatalf("DeleteObject(cas): %v", err)
	}
	up, err := store.CreateMultipartUpload(client.Context(), storage.CreateMultipartUploadInput{Bucket: "alice-data", Key: "parted.bin"})
	if err != nil {
		t.Fatalf("CreateMultipartUpload(cas): %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertConflict()
	if err := store.AbortMultipartUpload(client.Context(), storage.AbortMultipartUploadInput{
		Bucket: "alice-data", Key: "parted.bin", UploadID: up.UploadID,
	}); err != nil {
		t.Fatalf("AbortMultipartUpload(cas): %v", err)
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-data").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "alice-data"})

	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "my.dotted.bucket", Key: "notes.txt", ContentLength: 4, Body: bytes.NewReader([]byte("note")),
	}); err != nil {
		t.Fatalf("PutObject(filetree): %v", err)
	}
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/my.dotted.bucket").AssertConflict()
	if _, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{Bucket: "my.dotted.bucket", Key: "notes.txt"}); err != nil {
		t.Fatalf("DeleteObject(filetree): %v", err)
	}
	client.ActingAs(&bob).DeleteJSON("/snowy/api/v1/buckets/my.dotted.bucket").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "my.dotted.bucket"})
	client.AssertDatabaseCount("bucket_grants", 0)
}

func TestBucketsMemberCreationFlagAndQuotaCeilings(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ops-admin" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })

	svc := services.From(client.Context())
	svc.Security.AllowMemberBucketCreate = false
	svc.Storage.DefaultBucketType = storage.StorageFiletree
	svc.Storage.DefaultBucketMaxBytes = 1000
	svc.Storage.DefaultBucketMaxObjects = 10

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "blocked-member-bucket"}).AssertForbidden()
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "admin-defaulted"}).
		AssertCreated().AssertJSONPath("storage_type", "filetree").AssertJSONPath("max_bytes", 1000).AssertJSONPath("max_objects", 10)

	svc.Security.AllowMemberBucketCreate = true
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "alice-defaults"}).
		AssertCreated().AssertJSONPath("storage_type", "filetree").AssertJSONPath("max_bytes", 1000).AssertJSONPath("max_objects", 10)

	// Member cannot create with negative (422), higher (403), or 0 unlimited (403) quotas.
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "alice-neg-quota", "max_bytes": -5}).
		AssertUnprocessable().AssertInvalid("max_bytes")
	for _, body := range []map[string]any{
		{"name": "alice-too-big", "max_bytes": 2000},
		{"name": "alice-unlimited", "max_bytes": 0},
		{"name": "alice-unlimited-obj", "max_objects": 0},
	} {
		client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", body).AssertForbidden()
	}

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "alice-tight", "max_bytes": 500, "max_objects": 5}).
		AssertCreated().AssertJSONPath("max_bytes", 500).AssertJSONPath("max_objects", 5)

	// Member lowering quota on PATCH succeeds; raising or setting 0 returns 403; negative/null returns 422.
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{"max_bytes": 250, "max_objects": 2}).
		AssertOK().AssertJSONPath("max_bytes", 250).AssertJSONPath("max_objects", 2)
	for _, body := range []map[string]any{{"max_bytes": 251}, {"max_bytes": 0}, {"max_objects": 3}, {"max_objects": 0}} {
		client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", body).AssertForbidden()
	}
	for _, body := range []map[string]any{{"max_bytes": -1}, {"max_bytes": nil}} {
		client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", body).AssertUnprocessable().AssertInvalid("max_bytes")
	}

	// Admin CAN raise quotas and remove limits (0 unlimited); member can only tighten down to finite limit.
	client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{"max_bytes": 0, "max_objects": 0}).
		AssertOK().AssertJSONPath("max_bytes", 0).AssertJSONPath("max_objects", 0)
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{"max_bytes": 0}).AssertForbidden()
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{"max_bytes": 400}).AssertOK().AssertJSONPath("max_bytes", 400)

	// Demoting Alice to auditor strips mutation rights even on buckets she owns.
	if _, err := db.Table("users").Where("id", "=", alice.ID).Update(client.Context(), db.Values{"role": string(models.RoleAuditor)}); err != nil {
		t.Fatalf("demote alice to auditor: %v", err)
	}
	alice.Role = models.RoleAuditor
	client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/alice-tight", map[string]any{"max_bytes": 100}).AssertForbidden()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/alice-tight").AssertForbidden()
}

func TestBucketsMemoryRAMSyncAndNonEmptyDelete(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "alice" })

	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "ram-cache", "storage_type": "memory"}).
		AssertCreated().AssertJSONPath("storage_type", "memory").AssertJSONPath("logical_bytes", 0).AssertJSONPath("object_count", 0)

	store := services.From(client.Context()).Store
	payload60 := bytes.Repeat([]byte("a"), 60)
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "ram-cache", Key: "obj-1", ContentLength: int64(len(payload60)), Body: bytes.NewReader(payload60),
	}); err != nil {
		t.Fatalf("PutObject(obj-1): %v", err)
	}

	got := client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/ram-cache").AssertOK().JSON[actions.Bucket]()
	if got.LogicalBytes != 60 || got.ObjectCount != 1 {
		t.Fatalf("live RAM counters = (%d bytes, %d objs), want (60, 1)", got.LogicalBytes, got.ObjectCount)
	}

	updated := client.ActingAs(&alice).PatchJSON("/snowy/api/v1/buckets/ram-cache", map[string]any{
		"max_bytes": 100, "max_objects": 2, "anonymous_access": "download",
		"cors_rules": []map[string]any{{"AllowedOrigins": []string{"*"}, "AllowedMethods": []string{"GET"}}},
	}).AssertOK().
		AssertJSONPath("max_bytes", 100).AssertJSONPath("max_objects", 2).
		AssertJSONPath("anonymous_access", "download").AssertJSONCount("cors_rules", 1).
		AssertJSONPath("cors_rules.0.AllowedOrigins.0", "*").JSON[actions.Bucket]()
	if updated.LogicalBytes != 60 || updated.ObjectCount != 1 {
		t.Fatalf("PATCH dropped RAM counters: got (%d, %d), want (60, 1)", updated.LogicalBytes, updated.ObjectCount)
	}

	payload50 := bytes.Repeat([]byte("b"), 50)
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "ram-cache", Key: "obj-over-bytes", ContentLength: int64(len(payload50)), Body: bytes.NewReader(payload50),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("PutObject(50B over 100 max_bytes) err = %v, want ErrQuotaExceeded", err)
	}

	payload30 := bytes.Repeat([]byte("c"), 30)
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "ram-cache", Key: "obj-2", ContentLength: int64(len(payload30)), Body: bytes.NewReader(payload30),
	}); err != nil {
		t.Fatalf("PutObject(obj-2): %v", err)
	}
	if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
		Bucket: "ram-cache", Key: "obj-3", ContentLength: 1, Body: bytes.NewReader([]byte("x")),
	}); !errors.Is(err, storage.ErrQuotaExceeded) {
		t.Fatalf("PutObject(3rd obj over max_objects=2) err = %v, want ErrQuotaExceeded", err)
	}

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/ram-cache").AssertConflict()
	for _, key := range []string{"obj-1", "obj-2"} {
		if _, err := store.DeleteObject(client.Context(), storage.DeleteObjectInput{Bucket: "ram-cache", Key: key}); err != nil {
			t.Fatalf("DeleteObject(%s): %v", key, err)
		}
	}
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/ram-cache").AssertNoContent()
	client.ActingAs(&alice).GetJSON("/snowy/api/v1/buckets/ram-cache").AssertNotFound()
}

func TestBucketsForceDeleteAcrossBackendsAndRBAC(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "force-admin" })
	auditor := client.Create(factories.Auditor, func(u *models.User) { u.Username = "force-auditor" })
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "force-alice" })
	bob := client.Create(factories.User, func(u *models.User) { u.Username = "force-bob" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "force-collab" })
	store := services.From(client.Context()).Store

	seedBucket := func(name, storageType string) {
		t.Helper()
		client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": name, "storage_type": storageType}).AssertCreated()
		for _, item := range []struct{ key, body string }{{"alpha.txt", "alpha-payload"}, {"nested/beta.txt", "beta-payload-data"}} {
			if _, err := store.PutObject(client.Context(), storage.PutObjectInput{
				Bucket: name, Key: item.key, ContentLength: int64(len(item.body)), Body: bytes.NewReader([]byte(item.body)),
			}); err != nil {
				t.Fatalf("PutObject(%s/%s): %v", name, item.key, err)
			}
		}
		up, err := store.CreateMultipartUpload(client.Context(), storage.CreateMultipartUploadInput{Bucket: name, Key: "inflight.bin"})
		if err != nil {
			t.Fatalf("CreateMultipartUpload(%s): %v", name, err)
		}
		if _, err := store.UploadPart(client.Context(), storage.UploadPartInput{
			Bucket: name, Key: "inflight.bin", UploadID: up.UploadID, PartNumber: 1, ContentLength: 6, Body: bytes.NewReader([]byte("part01")),
		}); err != nil {
			t.Fatalf("UploadPart(%s): %v", name, err)
		}
	}

	seedBucket("force-cas", "cas")
	seedBucket("force-ft", "filetree")
	seedBucket("force-mem", "memory")

	client.ActingAs(&alice).PutJSON("/snowy/api/v1/buckets/force-cas/grants/"+collab.Username, map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas").AssertConflict()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas?force=false").AssertConflict()

	for _, query := range []string{"?force=notabool", "?force=", "?force", "?force=1", "?force=0", "?force=t", "?force=TRUE", "?force=true&force=false"} {
		client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas" + query).AssertUnprocessable().AssertInvalid("force")
	}

	for _, actor := range []*models.User{&auditor, &bob, &collab} {
		client.ActingAs(actor).DeleteJSON("/snowy/api/v1/buckets/force-cas?force=true").AssertForbidden()
	}
	if _, err := store.HeadObject(client.Context(), storage.HeadObjectInput{Bucket: "force-cas", Key: "alpha.txt"}); err != nil {
		t.Fatalf("unauthorized force delete must not delete objects: %v", err)
	}

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-cas?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "force-cas"})
	client.AssertDatabaseCount("bucket_grants", 0)

	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/force-ft?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "force-ft"})

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/force-mem?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "force-mem"})
	client.AssertDatabaseCount("objects", 0)
	client.AssertDatabaseCount("multipart_uploads", 0)
}

func TestBucketsForceDeleteWithExpiredMultipartUpload(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	alice := client.Create(factories.User, func(u *models.User) { u.Username = "expired-mp-alice" })
	client.ActingAs(&alice).PostJSON("/snowy/api/v1/buckets", map[string]any{"name": "expired-mp-cas", "storage_type": "cas"}).AssertCreated()

	svc := services.From(client.Context())
	seedMultipartWithPart(t, client.Context(), svc, "expired-mp-cas", "stale-upload.bin", []byte("stale"))

	client.Travel(8 * 24 * time.Hour)
	if listed, err := svc.Store.ListMultipartUploads(client.Context(), storage.ListMultipartUploadsInput{Bucket: "expired-mp-cas"}); err != nil || len(listed.Uploads) != 0 {
		t.Fatalf("expected 0 active uploads after traveling past TTL, got (%d, %v)", len(listed.Uploads), err)
	}

	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/expired-mp-cas").AssertConflict()
	client.ActingAs(&alice).DeleteJSON("/snowy/api/v1/buckets/expired-mp-cas?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "expired-mp-cas"})
	client.AssertDatabaseCount("multipart_uploads", 0)
}

func TestBucketsObjectLockCreateFieldsAndForceDeleteGuardrails(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	ctx := client.Context()
	svc := services.From(ctx)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ol-cp-admin" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "ol-cp-owner" })
	collab := client.Create(factories.User, func(u *models.User) { u.Username = "ol-cp-collab" })

	// 1. filetree rejects object_lock_enabled=true (explicit or server default).
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "ol-ft-nope", "storage_type": "filetree", "object_lock_enabled": true,
	}).AssertUnprocessable().AssertInvalid("object_lock_enabled")
	origDefault := svc.Storage.DefaultBucketType
	svc.Storage.DefaultBucketType = storage.StorageFiletree
	client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "ol-ft-default-nope", "object_lock_enabled": true,
	}).AssertUnprocessable().AssertInvalid("object_lock_enabled")
	svc.Storage.DefaultBucketType = origDefault

	// 2. cas & memory create with object_lock_enabled=true -> auto-enables versioning_status="enabled".
	for _, kind := range []string{"cas", "memory"} {
		name := "ol-cp-" + kind
		client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name": name, "storage_type": kind, "object_lock_enabled": true,
		}).AssertCreated().AssertJSONPath("name", name).AssertJSONPath("object_lock_enabled", true).AssertJSONPath("versioning_status", "enabled")
		client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/"+name).
			AssertOK().AssertJSONPath("object_lock_enabled", true).AssertJSONPath("versioning_status", "enabled")
	}

	client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets").
		AssertOK().AssertJSONCount("items", 2).
		AssertJSONPath("items.0.object_lock_enabled", true).AssertJSONPath("items.0.versioning_status", "enabled").
		AssertJSONPath("items.1.object_lock_enabled", true).AssertJSONPath("items.1.versioning_status", "enabled")

	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/ol-cp-cas/grants/ol-cp-collab", map[string]any{
		"permissions": []string{"read", "write", "delete", "list", "manage"},
	}).AssertOK()

	for _, query := range []string{
		"?bypass_governance=true", "?force=false&bypass_governance=true", "?force=true&bypass_governance=yes",
		"?force=true&bypass_governance=1", "?force=true&bypass_governance=true&bypass_governance=false",
	} {
		client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas" + query).AssertUnprocessable().AssertInvalid("bypass_governance")
	}

	// 3. GOVERNANCE lock blocks plain ?force=true without deleting sibling, succeeds with bypass_governance=true.
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{Bucket: "ol-cp-cas", Key: "sibling.txt", ContentLength: 7, Body: strings.NewReader("sibling")}); err != nil {
		t.Fatalf("PutObject sibling: %v", err)
	}
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "ol-cp-cas", Key: "gov.txt", ContentLength: 3, Body: strings.NewReader("gov"),
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeGovernance, RetainUntilDate: time.Now().UTC().Add(24 * time.Hour)},
	}); err != nil {
		t.Fatalf("PutObject gov: %v", err)
	}

	client.ActingAs(&collab).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas?force=true&bypass_governance=true").AssertForbidden()
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas?force=true").AssertConflict()
	if _, err := svc.Store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ol-cp-cas", Key: "sibling.txt"}); err != nil {
		t.Fatalf("sibling.txt should remain intact after 409 pre-check refusal: %v", err)
	}
	client.ActingAs(&owner).DeleteJSON("/snowy/api/v1/buckets/ol-cp-cas?force=true&bypass_governance=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "ol-cp-cas"})

	// 4. COMPLIANCE + LegalHold ON block even admin bypass_governance until retention expires AND LegalHold is lifted.
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{Bucket: "ol-cp-memory", Key: "mem-sibling.txt", ContentLength: 7, Body: strings.NewReader("sibling")}); err != nil {
		t.Fatalf("PutObject mem-sibling: %v", err)
	}
	if _, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "ol-cp-memory", Key: "comp.txt", ContentLength: 4, Body: strings.NewReader("comp"),
		Retention: &storage.ObjectRetention{Mode: storage.RetentionModeCompliance, RetainUntilDate: time.Now().UTC().Add(48 * time.Hour)},
	}); err != nil {
		t.Fatalf("PutObject comp: %v", err)
	}
	lhObj, err := svc.Store.PutObject(ctx, storage.PutObjectInput{
		Bucket: "ol-cp-memory", Key: "hold.txt", ContentLength: 4, Body: strings.NewReader("hold"), LegalHold: storage.LegalHoldOn,
	})
	if err != nil {
		t.Fatalf("PutObject hold: %v", err)
	}

	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/ol-cp-memory?force=true&bypass_governance=true").AssertConflict()
	if _, err := svc.Store.HeadObject(ctx, storage.HeadObjectInput{Bucket: "ol-cp-memory", Key: "mem-sibling.txt"}); err != nil {
		t.Fatalf("mem-sibling.txt should remain intact after 409 refusal: %v", err)
	}

	client.Travel(72 * time.Hour)
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/ol-cp-memory?force=true&bypass_governance=true").AssertConflict()

	if err := svc.Store.PutObjectLegalHold(client.Context(), storage.PutObjectLegalHoldInput{
		Bucket: "ol-cp-memory", Key: "hold.txt", VersionID: lhObj.VersionID, Status: storage.LegalHoldOff,
	}); err != nil {
		t.Fatalf("PutObjectLegalHold OFF: %v", err)
	}
	client.ActingAs(&admin).DeleteJSON("/snowy/api/v1/buckets/ol-cp-memory?force=true").AssertNoContent()
	client.AssertDatabaseMissing("buckets", db.Values{"name": "ol-cp-memory"})
}

func assertCallerAccessEqual(t *testing.T, label string, got, want actions.BucketCallerAccess) {
	t.Helper()
	if got.Role != want.Role ||
		!slices.Equal(got.Permissions, want.Permissions) ||
		got.ViewConfig != want.ViewConfig ||
		got.ManageConfig != want.ManageConfig ||
		got.ManageGrants != want.ManageGrants ||
		got.ManageVectors != want.ManageVectors ||
		got.RaiseQuota != want.RaiseQuota ||
		got.TransferOwner != want.TransferOwner ||
		got.Scan != want.Scan ||
		got.Delete != want.Delete {
		t.Fatalf("%s: caller_access = %+v, want %+v", label, got, want)
	}
}

func TestBucketsCallerAccessMatrixAcrossEndpointsAndOwnershipTransfer(t *testing.T) {
	t.Parallel()

	client := tests.New(t)

	admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "ca-admin" })
	owner := client.Create(factories.User, func(u *models.User) { u.Username = "ca-owner" })
	collabRO := client.Create(factories.User, func(u *models.User) { u.Username = "ca-collab-ro" })
	collabMgr := client.Create(factories.User, func(u *models.User) { u.Username = "ca-collab-mgr" })
	auditorEmpty := client.Create(factories.Auditor, func(u *models.User) { u.Username = "ca-auditor-empty" })
	auditorGranted := client.Create(factories.Auditor, func(u *models.User) { u.Username = "ca-auditor-granted" })
	auditorMgr := client.Create(factories.Auditor, func(u *models.User) { u.Username = "ca-auditor-mgr" })

	wantAdmin := actions.BucketCallerAccess{
		Role:          "admin",
		Permissions:   models.AllGrantPermissions(),
		ViewConfig:    true,
		ManageConfig:  true,
		ManageGrants:  true,
		ManageVectors: true,
		RaiseQuota:    true,
		TransferOwner: true,
		Scan:          true,
		Delete:        true,
	}
	wantOwner := actions.BucketCallerAccess{
		Role:          "owner",
		Permissions:   models.AllGrantPermissions(),
		ViewConfig:    true,
		ManageConfig:  true,
		ManageGrants:  true,
		ManageVectors: true,
		RaiseQuota:    false,
		TransferOwner: false,
		Scan:          true,
		Delete:        true,
	}
	wantCollabRO := actions.BucketCallerAccess{
		Role:        "collaborator",
		Permissions: []models.GrantPermission{models.PermRead, models.PermList},
	}
	wantCollabMgr := actions.BucketCallerAccess{
		Role:          "collaborator",
		Permissions:   []models.GrantPermission{models.PermRead, models.PermList, models.PermManage},
		ManageVectors: true,
	}
	wantAuditorEmpty := actions.BucketCallerAccess{
		Role:        "auditor",
		Permissions: []models.GrantPermission{},
		ViewConfig:  true,
	}
	wantAuditorGranted := actions.BucketCallerAccess{
		Role:        "auditor",
		Permissions: []models.GrantPermission{models.PermRead, models.PermList},
		ViewConfig:  true,
	}
	wantAuditorMgr := actions.BucketCallerAccess{
		Role:          "auditor",
		Permissions:   []models.GrantPermission{models.PermRead, models.PermList, models.PermManage},
		ViewConfig:    true,
		ManageVectors: true,
	}

	// POST /buckets returns caller_access for both admin and owning member.
	adminCreated := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "ca-admin-bkt", "owner": owner.Username,
	}).AssertCreated().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "POST /buckets (admin)", adminCreated.CallerAccess, wantAdmin)

	ownerCreated := client.ActingAs(&owner).PostJSON("/snowy/api/v1/buckets", map[string]any{
		"name": "ca-shared",
	}).AssertCreated().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "POST /buckets (owner)", ownerCreated.CallerAccess, wantOwner)

	// Grant permissions in non-canonical input order to verify canonical output ordering (read,write,delete,list,manage).
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/ca-shared/grants/"+collabRO.Username, map[string]any{
		"permissions": []string{"list", "read"},
	}).AssertOK()
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/ca-shared/grants/"+collabMgr.Username, map[string]any{
		"permissions": []string{"manage", "list", "read"},
	}).AssertOK()
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/ca-shared/grants/"+auditorGranted.Username, map[string]any{
		"permissions": []string{"list", "read"},
	}).AssertOK()
	client.ActingAs(&admin).PutJSON("/snowy/api/v1/buckets/ca-shared/grants/"+auditorMgr.Username, map[string]any{
		"permissions": []string{"manage", "list", "read"},
	}).AssertOK()

	findBucketInPage := func(t *testing.T, items []actions.Bucket, name string) actions.Bucket {
		t.Helper()
		for _, item := range items {
			if item.Name == name {
				return item
			}
		}
		t.Fatalf("bucket %q not found in list %+v", name, items)
		return actions.Bucket{}
	}

	for _, tc := range []struct {
		name  string
		actor *models.User
		want  actions.BucketCallerAccess
	}{
		{"admin", &admin, wantAdmin},
		{"owner", &owner, wantOwner},
		{"collab read,list", &collabRO, wantCollabRO},
		{"collab read,list,manage", &collabMgr, wantCollabMgr},
		{"auditor ungranted", &auditorEmpty, wantAuditorEmpty},
		{"auditor granted", &auditorGranted, wantAuditorGranted},
		{"auditor manage", &auditorMgr, wantAuditorMgr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// GET /buckets/{bucket}
			detailRes := client.ActingAs(tc.actor).GetJSON("/snowy/api/v1/buckets/ca-shared").AssertOK()
			if len(tc.want.Permissions) == 0 && !strings.Contains(detailRes.Body, `"permissions":[]`) {
				t.Fatalf("expected non-null empty permissions array in detail JSON, got %s", detailRes.Body)
			}
			assertCallerAccessEqual(t, "GET /buckets/{bucket}", detailRes.JSON[actions.Bucket]().CallerAccess, tc.want)

			// GET /buckets (paginated list)
			listRes := client.ActingAs(tc.actor).GetJSON("/snowy/api/v1/buckets").AssertOK()
			if len(tc.want.Permissions) == 0 && !strings.Contains(listRes.Body, `"permissions":[]`) {
				t.Fatalf("expected non-null empty permissions array in list JSON, got %s", listRes.Body)
			}
			page := listRes.JSON[actions.Page[actions.Bucket]]()
			assertCallerAccessEqual(t, "GET /buckets", findBucketInPage(t, page.Items, "ca-shared").CallerAccess, tc.want)

			// Direct actions.ListBuckets parity
			direct, err := actions.ListBuckets(auth.WithUser(client.Context(), tc.actor))
			if err != nil {
				t.Fatalf("actions.ListBuckets: %v", err)
			}
			assertCallerAccessEqual(t, "actions.ListBuckets", findBucketInPage(t, direct, "ca-shared").CallerAccess, tc.want)
		})
	}

	// Non-owner collaborators still receive 403 on GET /buckets/{bucket}/grants,
	// while manage collaborator can manage vector indexes.
	client.ActingAs(&collabRO).GetJSON("/snowy/api/v1/buckets/ca-shared/grants").AssertForbidden()
	client.ActingAs(&collabMgr).GetJSON("/snowy/api/v1/buckets/ca-shared/grants").AssertForbidden()
	client.ActingAs(&collabMgr).PostJSON("/snowy/api/v1/buckets/ca-shared/vectors/indexes", map[string]any{
		"name": "collab-idx", "dimension": 3, "distance_metric": "cosine",
	}).AssertCreated()
	client.ActingAs(&auditorMgr).PostJSON("/snowy/api/v1/buckets/ca-shared/vectors/indexes", map[string]any{
		"name": "auditor-idx", "dimension": 3, "distance_metric": "cosine",
	}).AssertCreated()
	client.ActingAs(&auditorMgr).PatchJSON("/snowy/api/v1/buckets/ca-shared", map[string]any{
		"anonymous_access": "download",
	}).AssertForbidden()

	// PATCH /buckets/{bucket} no-op and metadata update return populated caller_access.
	noopPatched := client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/ca-shared", map[string]any{}).
		AssertOK().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "PATCH {} (owner)", noopPatched.CallerAccess, wantOwner)

	metaPatched := client.ActingAs(&owner).PatchJSON("/snowy/api/v1/buckets/ca-shared", map[string]any{
		"anonymous_access": "download",
	}).AssertOK().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "PATCH metadata (owner)", metaPatched.CallerAccess, wantOwner)

	// Ownership transfer: grant former owner read+list first so post-transfer role becomes collaborator,
	// while new owner (collabRO) upgrades from collaborator to owner.
	client.ActingAs(&owner).PutJSON("/snowy/api/v1/buckets/ca-shared/grants/"+owner.Username, map[string]any{
		"permissions": []string{"read", "list"},
	}).AssertOK()

	transferred := client.ActingAs(&admin).PatchJSON("/snowy/api/v1/buckets/ca-shared", map[string]any{
		"owner": collabRO.Username,
	}).AssertOK().JSON[actions.Bucket]()
	if transferred.Owner == nil || *transferred.Owner != collabRO.Username {
		t.Fatalf("transferred owner = %v, want %q", transferred.Owner, collabRO.Username)
	}
	assertCallerAccessEqual(t, "PATCH transfer (admin)", transferred.CallerAccess, wantAdmin)

	newOwnerDetail := client.ActingAs(&collabRO).GetJSON("/snowy/api/v1/buckets/ca-shared").AssertOK().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "GET after transfer (new owner)", newOwnerDetail.CallerAccess, wantOwner)

	oldOwnerDetail := client.ActingAs(&owner).GetJSON("/snowy/api/v1/buckets/ca-shared").AssertOK().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "GET after transfer (former owner w/ grant)", oldOwnerDetail.CallerAccess, wantCollabRO)

	// Demoting the owning user to auditor strips owner mutation rights even while listed as owner_id.
	if _, err := db.Table("users").Where("id", "=", collabRO.ID).Update(client.Context(), db.Values{"role": string(models.RoleAuditor)}); err != nil {
		t.Fatalf("demote collabRO to auditor: %v", err)
	}
	collabRO.Role = models.RoleAuditor
	demotedDetail := client.ActingAs(&collabRO).GetJSON("/snowy/api/v1/buckets/ca-shared").AssertOK().JSON[actions.Bucket]()
	assertCallerAccessEqual(t, "GET demoted owner -> auditor", demotedDetail.CallerAccess, wantAuditorGranted)
}
