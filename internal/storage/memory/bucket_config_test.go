package memory

import (
	"context"
	"maps"
	"testing"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestStandaloneRAMBucketConfigCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	kr, err := sse.NewEphemeralKeyRing()
	if err != nil {
		t.Fatalf("NewEphemeralKeyRing: %v", err)
	}
	b := NewWithOptions(nil, nil, 0, kr)
	if !b.SupportsVersioning() || !b.CanEncrypt() || b.WriterGate() != nil {
		t.Fatalf("unexpected capabilities: versioning=%v encrypt=%v gate=%v", b.SupportsVersioning(), b.CanEncrypt(), b.WriterGate())
	}
	bkt := storagetest.NewActions(t, ctx, b).MustCreateBucket("ram-cfg", storage.StorageMemory)
	if bkt.VersioningStatus != storage.VersioningUnversioned {
		t.Fatalf("VersioningStatus = %q, want unversioned", bkt.VersioningStatus)
	}

	t.Run("versioning_and_lock", func(t *testing.T) { verifyStandaloneVersioningAndLock(t, ctx, b) })
	t.Run("tagging_and_lifecycle", func(t *testing.T) { verifyStandaloneTaggingAndLifecycle(t, ctx, b) })
	t.Run("encryption_and_pab", func(t *testing.T) { verifyStandaloneEncryptionAndPAB(t, ctx, b) })
	t.Run("website_and_notifications", func(t *testing.T) { verifyStandaloneWebsiteAndNotifications(t, ctx, b) })
}

func verifyStandaloneVersioningAndLock(t *testing.T, ctx context.Context, b *Backend) {
	t.Helper()
	if err := b.PutObjectLockConfiguration(ctx, "ram-cfg", storage.ObjectLockConfig{Enabled: true}); err == nil {
		t.Fatal("expected PutObjectLockConfiguration to fail before versioning is enabled")
	}
	if err := b.SetBucketVersioning(ctx, "ram-cfg", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}
	lockCfg := storage.ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 7},
	}
	if err := b.PutObjectLockConfiguration(ctx, "ram-cfg", lockCfg); err != nil {
		t.Fatalf("PutObjectLockConfiguration: %v", err)
	}
	got, err := b.GetObjectLockConfiguration(ctx, "ram-cfg")
	if err != nil || !got.Enabled || got.DefaultRetention == nil || got.DefaultRetention.Days != 7 {
		t.Fatalf("GetObjectLockConfiguration = (%+v, %v)", got, err)
	}
	storagetest.AssertErrIs(t, b.SetBucketVersioning(ctx, "ram-cfg", storage.VersioningSuspended), storage.ErrInvalidBucketState, "suspend with lock")
}

func verifyStandaloneTaggingAndLifecycle(t *testing.T, ctx context.Context, b *Backend) {
	t.Helper()
	_, err := b.GetBucketTagging(ctx, "ram-cfg")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchTagSet, "empty tagging")
	wantTags := map[string]string{"env": "test", "tier": "ram"}
	if err := b.PutBucketTagging(ctx, "ram-cfg", wantTags); err != nil {
		t.Fatalf("PutBucketTagging: %v", err)
	}
	if got, err := b.GetBucketTagging(ctx, "ram-cfg"); err != nil || !maps.Equal(got, wantTags) {
		t.Fatalf("GetBucketTagging = (%v, %v)", got, err)
	}
	if err := b.DeleteBucketTagging(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketTagging: %v", err)
	}
	_, err = b.GetBucketTagging(ctx, "ram-cfg")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchTagSet, "deleted tagging")

	const lcJSON = `{"rules":[{"id":"r1","status":"Enabled","prefix":"tmp/","expiration_days":1}]}`
	_, err = b.GetBucketLifecycle(ctx, "ram-cfg")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchLifecycleConfiguration, "empty lifecycle")
	if err := b.PutBucketLifecycle(ctx, "ram-cfg", lcJSON); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}
	if got, err := b.GetBucketLifecycle(ctx, "ram-cfg"); err != nil || got != lcJSON {
		t.Fatalf("GetBucketLifecycle = (%q, %v)", got, err)
	}
	if err := b.DeleteBucketLifecycle(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketLifecycle: %v", err)
	}
}

func verifyStandaloneEncryptionAndPAB(t *testing.T, ctx context.Context, b *Backend) {
	t.Helper()
	_, err := b.GetBucketEncryption(ctx, "ram-cfg")
	storagetest.AssertErrIs(t, err, storage.ErrServerSideEncryptionConfigurationNotFound, "empty encryption")
	if err := b.PutBucketEncryption(ctx, "ram-cfg", storage.SSEAlgorithmAES256); err != nil {
		t.Fatalf("PutBucketEncryption: %v", err)
	}
	if got, err := b.GetBucketEncryption(ctx, "ram-cfg"); err != nil || got != storage.SSEAlgorithmAES256 {
		t.Fatalf("GetBucketEncryption = (%q, %v)", got, err)
	}
	if err := b.DeleteBucketEncryption(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketEncryption: %v", err)
	}

	_, err = b.GetPublicAccessBlock(ctx, "ram-cfg")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchPublicAccessBlockConfiguration, "empty PAB")
	pab := storage.PublicAccessBlock{BlockPublicPolicy: true, RestrictPublicBuckets: true}
	if err := b.PutPublicAccessBlock(ctx, "ram-cfg", pab); err != nil {
		t.Fatalf("PutPublicAccessBlock: %v", err)
	}
	if got, err := b.GetPublicAccessBlock(ctx, "ram-cfg"); err != nil || got != pab {
		t.Fatalf("GetPublicAccessBlock = (%+v, %v)", got, err)
	}
	if err := b.DeletePublicAccessBlock(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeletePublicAccessBlock: %v", err)
	}
}

func verifyStandaloneWebsiteAndNotifications(t *testing.T, ctx context.Context, b *Backend) {
	t.Helper()
	_, err := b.GetBucketWebsite(ctx, "ram-cfg")
	storagetest.AssertErrIs(t, err, storage.ErrNoSuchWebsiteConfiguration, "empty website")
	web := storage.WebsiteConfig{
		IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
		ErrorDocument: &storage.WebsiteErrorDocument{Key: "404.html"},
	}
	if err := b.PutBucketWebsite(ctx, "ram-cfg", web); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}
	if got, err := b.GetBucketWebsite(ctx, "ram-cfg"); err != nil || got.IndexDocument == nil || got.IndexDocument.Suffix != "index.html" {
		t.Fatalf("GetBucketWebsite = (%+v, %v)", got, err)
	}
	if err := b.DeleteBucketWebsite(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketWebsite: %v", err)
	}

	notif := storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID: "n1", TargetName: "wh-1", Events: []string{storage.EventObjectCreatedAll}, Prefix: "logs/", Suffix: ".json",
		}},
	}
	if err := b.PutBucketNotification(ctx, "ram-cfg", notif); err != nil {
		t.Fatalf("PutBucketNotification: %v", err)
	}
	if got, err := b.GetBucketNotification(ctx, "ram-cfg"); err != nil || len(got.Rules) != 1 || got.Rules[0].ID != "n1" {
		t.Fatalf("GetBucketNotification = (%+v, %v)", got, err)
	}
	if err := b.DeleteBucketNotification(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketNotification: %v", err)
	}
	if got, err := b.GetBucketNotification(ctx, "ram-cfg"); err != nil || len(got.Rules) != 0 {
		t.Fatalf("GetBucketNotification(after delete) = (%+v, %v)", got, err)
	}
}

func TestSQLiteAttachedBucketConfigObserverSync(t *testing.T) {
	t.Parallel()
	b, env, act := setupSQLiteMemoryBackend(t)
	store := storage.NewStore(nil, nil, b)

	storagetest.NewActions(t, env.Ctx, store).MustCreateBucket("sync-bkt", storage.StorageMemory)
	if err := store.SetBucketVersioning(env.Ctx, "sync-bkt", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}
	if err := store.PutBucketEncryption(env.Ctx, "sync-bkt", storage.SSEAlgorithmAES256); err != nil {
		t.Fatalf("PutBucketEncryption: %v", err)
	}
	wantTags := map[string]string{"owner": "platform"}
	if err := store.PutBucketTagging(env.Ctx, "sync-bkt", wantTags); err != nil {
		t.Fatalf("PutBucketTagging: %v", err)
	}

	// PutObject must immediately observe VersioningEnabled + DefaultSSEAlgorithm in RAM.
	obj := act.MustPut("sync-bkt", "hello.txt", []byte("hello"))
	if obj.VersionID == "" || obj.VersionID == storage.NullVersionID || obj.SSEAlgorithm != storage.SSEAlgorithmAES256 {
		t.Fatalf("PutObject = (ver=%q sse=%q), want non-null + AES256", obj.VersionID, obj.SSEAlgorithm)
	}

	// Restart hydration restores lifecycle, versioning, and tags from SQLite.
	const lcJSON = `{"rules":[{"id":"expire","status":"Enabled","expiration_days":3}]}`
	if err := b.PutBucketLifecycle(env.Ctx, "sync-bkt", lcJSON); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}
	restarted := New(env.Gate, nil)
	if gotBkt, err := restarted.GetBucket(env.Ctx, "sync-bkt"); err != nil || gotBkt.VersioningStatus != storage.VersioningEnabled || gotBkt.LifecycleJSON != lcJSON {
		t.Fatalf("restarted.GetBucket = (%+v, %v)", gotBkt, err)
	}
	if gotTags, err := restarted.GetBucketTagging(env.Ctx, "sync-bkt"); err != nil || !maps.Equal(gotTags, wantTags) {
		t.Fatalf("restarted.GetBucketTagging = (%v, %v), want %v", gotTags, err, wantTags)
	}
}
