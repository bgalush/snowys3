package actions

import (
	"context"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/services"
)

type fakeMetricsPruner struct {
	pruned []string
}

func (f *fakeMetricsPruner) PruneBucketMetrics(name string) {
	f.pruned = append(f.pruned, name)
}

func TestBucketPoliciesDirect(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	admin := &models.User{ID: 1, Username: "admin", Kind: models.KindHuman, Role: models.RoleAdmin}
	owner := &models.User{ID: 2, Username: "alice", Kind: models.KindHuman, Role: models.RoleMember}
	other := &models.User{ID: 3, Username: "bob", Kind: models.KindHuman, Role: models.RoleMember}
	auditor := &models.User{ID: 4, Username: "auditor", Kind: models.KindHuman, Role: models.RoleAuditor}
	demotedOwner := &models.User{ID: 2, Username: "alice", Kind: models.KindHuman, Role: models.RoleAuditor}

	bkt := &storage.Bucket{ID: 10, Name: "alice-bucket", OwnerID: new(owner.ID)}

	if err := models.ViewAnyBucket()(ctx, admin); err != nil {
		t.Fatalf("ViewAnyBucket(admin) = %v, want nil", err)
	}
	if err := models.ViewAnyBucket()(ctx, auditor); err != nil {
		t.Fatalf("ViewAnyBucket(auditor) = %v, want nil", err)
	}
	if err := models.ViewAnyBucket()(ctx, owner); err != nil {
		t.Fatalf("ViewAnyBucket(member) = %v, want nil", err)
	}

	if err := models.CreateBucket(false)(ctx, admin); err != nil {
		t.Fatalf("CreateBucket(false)(admin) = %v, want nil", err)
	}
	if err := models.CreateBucket(false)(ctx, owner); err == nil {
		t.Fatal("CreateBucket(false)(member) = nil, want denial")
	}
	if err := models.CreateBucket(true)(ctx, owner); err != nil {
		t.Fatalf("CreateBucket(true)(member) = %v, want nil", err)
	}
	if err := models.CreateBucket(true)(ctx, auditor); err == nil {
		t.Fatal("CreateBucket(true)(auditor) = nil, want denial")
	}

	if err := models.UpdateBucket(bkt)(ctx, admin); err != nil {
		t.Fatalf("UpdateBucket(admin) = %v, want nil", err)
	}
	if err := models.UpdateBucket(bkt)(ctx, owner); err != nil {
		t.Fatalf("UpdateBucket(owner) = %v, want nil", err)
	}
	if err := models.UpdateBucket(bkt)(ctx, other); err == nil {
		t.Fatal("UpdateBucket(non-owner) = nil, want denial")
	}
	if err := models.UpdateBucket(bkt)(ctx, demotedOwner); err == nil {
		t.Fatal("UpdateBucket(demoted auditor owner) = nil, want denial")
	}

	if err := models.DeleteBucket(bkt)(ctx, owner); err != nil {
		t.Fatalf("DeleteBucket(owner) = %v, want nil", err)
	}
	if err := models.DeleteBucket(bkt)(ctx, other); err == nil {
		t.Fatal("DeleteBucket(non-owner) = nil, want denial")
	}
	if err := models.DeleteBucket(bkt)(ctx, demotedOwner); err == nil {
		t.Fatal("DeleteBucket(demoted auditor owner) = nil, want denial")
	}

	// Quota bounds: admin can raise or set 0; member can lower/tighten only.
	if err := models.ModifyBucketQuota(100, 0)(ctx, admin); err != nil {
		t.Fatalf("ModifyBucketQuota(100->0)(admin) = %v, want nil", err)
	}
	if err := models.ModifyBucketQuota(100, 200)(ctx, admin); err != nil {
		t.Fatalf("ModifyBucketQuota(100->200)(admin) = %v, want nil", err)
	}
	if err := models.ModifyBucketQuota(100, 50)(ctx, owner); err != nil {
		t.Fatalf("ModifyBucketQuota(100->50)(member) = %v, want nil", err)
	}
	if err := models.ModifyBucketQuota(0, 50)(ctx, owner); err != nil {
		t.Fatalf("ModifyBucketQuota(0->50)(member) = %v, want nil", err)
	}
	if err := models.ModifyBucketQuota(100, 101)(ctx, owner); err == nil {
		t.Fatal("ModifyBucketQuota(100->101)(member) = nil, want denial")
	}
	if err := models.ModifyBucketQuota(100, 0)(ctx, owner); err == nil {
		t.Fatal("ModifyBucketQuota(100->0)(member) = nil, want denial")
	}
	if err := models.ModifyBucketQuota(0, 0)(ctx, owner); err == nil {
		t.Fatal("ModifyBucketQuota(0->0)(member) = nil, want denial")
	}
	if err := models.ModifyBucketQuota(100, 50)(ctx, auditor); err == nil {
		t.Fatal("ModifyBucketQuota(auditor) = nil, want denial")
	}

	// Owner assignment and transfer policies.
	if err := models.AssignBucketOwner("bob")(ctx, admin); err != nil {
		t.Fatalf("AssignBucketOwner(admin) = %v, want nil", err)
	}
	if err := models.AssignBucketOwner("alice")(ctx, owner); err != nil {
		t.Fatalf("AssignBucketOwner(self) = %v, want nil", err)
	}
	if err := models.AssignBucketOwner("bob")(ctx, owner); err == nil {
		t.Fatal("AssignBucketOwner(other)(member) = nil, want denial")
	}
	if err := models.TransferBucketOwner()(ctx, admin); err != nil {
		t.Fatalf("TransferBucketOwner(admin) = %v, want nil", err)
	}
	if err := models.TransferBucketOwner()(ctx, owner); err == nil {
		t.Fatal("TransferBucketOwner(member) = nil, want denial")
	}

	// Grant policies: delegation strictly restricted to admin and owner_id.
	if err := models.ViewBucketGrants(bkt)(ctx, auditor); err != nil {
		t.Fatalf("ViewBucketGrants(auditor) = %v, want nil", err)
	}
	if err := models.ViewBucketGrants(bkt)(ctx, other); err == nil {
		t.Fatal("ViewBucketGrants(non-owner) = nil, want denial")
	}
	if err := models.ManageBucketGrants(bkt)(ctx, admin); err != nil {
		t.Fatalf("ManageBucketGrants(admin) = %v, want nil", err)
	}
	if err := models.ManageBucketGrants(bkt)(ctx, owner); err != nil {
		t.Fatalf("ManageBucketGrants(owner) = %v, want nil", err)
	}
	if err := models.ManageBucketGrants(bkt)(ctx, other); err == nil {
		t.Fatal("ManageBucketGrants(non-owner) = nil, want denial")
	}
	if err := models.ManageBucketGrants(bkt)(ctx, demotedOwner); err == nil {
		t.Fatal("ManageBucketGrants(demoted auditor owner) = nil, want denial")
	}
}

func TestValidateCORSRulesJSON(t *testing.T) {
	t.Parallel()
	if err := ValidateCORSRulesJSON(`[{"AllowedOrigins":["*"],"AllowedMethods":["GET"]}]`); err != nil {
		t.Fatalf("valid CORS rules rejected: %v", err)
	}
	if err := ValidateCORSRulesJSON(`[]`); err != nil {
		t.Fatalf("empty CORS array rejected: %v", err)
	}
	if err := ValidateCORSRulesJSON(`not-json`); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if err := ValidateCORSRulesJSON(`{"AllowedOrigins":["*"]}`); err == nil {
		t.Fatal("expected error for JSON object instead of array")
	}
	for _, bad := range []string{`null`, `[null]`, `[{"AllowedOrigins":["*"]}, null]`} {
		if err := ValidateCORSRulesJSON(bad); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	oversized := `[{"a":"` + strings.Repeat("x", maxCORSRulesBytes) + `"}]`
	if err := ValidateCORSRulesJSON(oversized); err == nil {
		t.Fatal("expected error for oversized CORS rules")
	}
}

func TestNormalizeGrantPermissions(t *testing.T) {
	t.Parallel()
	got, err := normalizeGrantPermissions([]models.GrantPermission{
		models.PermRead, models.PermList, models.PermRead,
	})
	if err != nil {
		t.Fatalf("normalizeGrantPermissions: %v", err)
	}
	if len(got) != 2 || got[0] != models.PermRead || got[1] != models.PermList {
		t.Fatalf("got = %v, want [read list]", got)
	}

	if _, err := normalizeGrantPermissions(nil); err == nil {
		t.Fatal("expected error for empty permissions")
	}
	if _, err := normalizeGrantPermissions([]models.GrantPermission{"bogus"}); err == nil {
		t.Fatal("expected error for invalid permission")
	}
}

func TestNotifyBucketDeletedHook(t *testing.T) {
	t.Parallel()
	pruner := &fakeMetricsPruner{}
	notifyBucketDeleted(pruner, "deleted-bucket")
	if len(pruner.pruned) != 1 || pruner.pruned[0] != "deleted-bucket" {
		t.Fatalf("pruned = %v, want [deleted-bucket]", pruner.pruned)
	}

	// Services with nil Metrics registry and non-implementing values are clean no-ops.
	notifyBucketDeleted(&services.Services{}, "ignored-bucket")
	notifyBucketDeleted(struct{}{}, "ignored-bucket")
}
