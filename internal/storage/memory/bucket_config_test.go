package memory

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/bgalush/snowys3/internal/sse"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/quota"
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

	if _, err := b.CreateBucket(ctx, storage.CreateBucketInput{Name: "ram-cfg"}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Versioning + Object Lock configuration.
	if err := b.PutObjectLockConfiguration(ctx, "ram-cfg", storage.ObjectLockConfig{Enabled: true}); err == nil {
		t.Fatal("expected PutObjectLockConfiguration to fail before versioning is enabled")
	}
	if err := b.SetBucketVersioning(ctx, "ram-cfg", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning(enabled): %v", err)
	}
	lockCfg := storage.ObjectLockConfig{
		Enabled:          true,
		DefaultRetention: &storage.ObjectLockDefaultRetention{Mode: storage.RetentionModeGovernance, Days: 7},
	}
	if err := b.PutObjectLockConfiguration(ctx, "ram-cfg", lockCfg); err != nil {
		t.Fatalf("PutObjectLockConfiguration: %v", err)
	}
	gotLock, err := b.GetObjectLockConfiguration(ctx, "ram-cfg")
	if err != nil || !gotLock.Enabled || gotLock.DefaultRetention == nil || gotLock.DefaultRetention.Days != 7 {
		t.Fatalf("GetObjectLockConfiguration = (%+v, %v)", gotLock, err)
	}
	if err := b.SetBucketVersioning(ctx, "ram-cfg", storage.VersioningSuspended); !errors.Is(err, storage.ErrInvalidBucketState) {
		t.Fatalf("SetBucketVersioning(suspended) with ObjectLock err = %v, want ErrInvalidBucketState", err)
	}

	// Bucket tagging.
	if _, err := b.GetBucketTagging(ctx, "ram-cfg"); !errors.Is(err, storage.ErrNoSuchTagSet) {
		t.Fatalf("GetBucketTagging(empty) err = %v, want ErrNoSuchTagSet", err)
	}
	wantTags := map[string]string{"env": "test", "tier": "ram"}
	if err := b.PutBucketTagging(ctx, "ram-cfg", wantTags); err != nil {
		t.Fatalf("PutBucketTagging: %v", err)
	}
	gotTags, err := b.GetBucketTagging(ctx, "ram-cfg")
	if err != nil || !maps.Equal(gotTags, wantTags) {
		t.Fatalf("GetBucketTagging = (%v, %v), want %v", gotTags, err, wantTags)
	}
	if err := b.DeleteBucketTagging(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketTagging: %v", err)
	}
	if _, err := b.GetBucketTagging(ctx, "ram-cfg"); !errors.Is(err, storage.ErrNoSuchTagSet) {
		t.Fatalf("GetBucketTagging(after delete) err = %v, want ErrNoSuchTagSet", err)
	}

	// Lifecycle.
	const lcJSON = `{"rules":[{"id":"r1","status":"Enabled","prefix":"tmp/","expiration_days":1}]}`
	if _, err := b.GetBucketLifecycle(ctx, "ram-cfg"); !errors.Is(err, storage.ErrNoSuchLifecycleConfiguration) {
		t.Fatalf("GetBucketLifecycle(empty) err = %v, want ErrNoSuchLifecycleConfiguration", err)
	}
	if err := b.PutBucketLifecycle(ctx, "ram-cfg", lcJSON); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}
	gotLC, err := b.GetBucketLifecycle(ctx, "ram-cfg")
	if err != nil || gotLC != lcJSON {
		t.Fatalf("GetBucketLifecycle = (%q, %v), want %q", gotLC, err, lcJSON)
	}
	if err := b.DeleteBucketLifecycle(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketLifecycle: %v", err)
	}

	// Encryption.
	if _, err := b.GetBucketEncryption(ctx, "ram-cfg"); !errors.Is(err, storage.ErrServerSideEncryptionConfigurationNotFound) {
		t.Fatalf("GetBucketEncryption(empty) err = %v", err)
	}
	if err := b.PutBucketEncryption(ctx, "ram-cfg", storage.SSEAlgorithmAES256); err != nil {
		t.Fatalf("PutBucketEncryption: %v", err)
	}
	gotAlg, err := b.GetBucketEncryption(ctx, "ram-cfg")
	if err != nil || gotAlg != storage.SSEAlgorithmAES256 {
		t.Fatalf("GetBucketEncryption = (%q, %v), want AES256", gotAlg, err)
	}
	if err := b.DeleteBucketEncryption(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketEncryption: %v", err)
	}

	// Public Access Block.
	if _, err := b.GetPublicAccessBlock(ctx, "ram-cfg"); !errors.Is(err, storage.ErrNoSuchPublicAccessBlockConfiguration) {
		t.Fatalf("GetPublicAccessBlock(empty) err = %v", err)
	}
	pab := storage.PublicAccessBlock{BlockPublicPolicy: true, RestrictPublicBuckets: true}
	if err := b.PutPublicAccessBlock(ctx, "ram-cfg", pab); err != nil {
		t.Fatalf("PutPublicAccessBlock: %v", err)
	}
	gotPAB, err := b.GetPublicAccessBlock(ctx, "ram-cfg")
	if err != nil || gotPAB != pab {
		t.Fatalf("GetPublicAccessBlock = (%+v, %v), want %+v", gotPAB, err, pab)
	}
	if err := b.DeletePublicAccessBlock(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeletePublicAccessBlock: %v", err)
	}

	// Website.
	if _, err := b.GetBucketWebsite(ctx, "ram-cfg"); !errors.Is(err, storage.ErrNoSuchWebsiteConfiguration) {
		t.Fatalf("GetBucketWebsite(empty) err = %v", err)
	}
	web := storage.WebsiteConfig{
		IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
		ErrorDocument: &storage.WebsiteErrorDocument{Key: "404.html"},
	}
	if err := b.PutBucketWebsite(ctx, "ram-cfg", web); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}
	gotWeb, err := b.GetBucketWebsite(ctx, "ram-cfg")
	if err != nil || gotWeb.IndexDocument == nil || gotWeb.IndexDocument.Suffix != "index.html" || gotWeb.ErrorDocument == nil || gotWeb.ErrorDocument.Key != "404.html" {
		t.Fatalf("GetBucketWebsite = (%+v, %v)", gotWeb, err)
	}
	if err := b.DeleteBucketWebsite(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketWebsite: %v", err)
	}

	// Notification.
	notif := storage.NotificationConfig{
		Rules: []storage.NotificationRule{{
			ID:         "n1",
			TargetName: "wh-1",
			Events:     []string{storage.EventObjectCreatedAll},
			Prefix:     "logs/",
			Suffix:     ".json",
		}},
	}
	if err := b.PutBucketNotification(ctx, "ram-cfg", notif); err != nil {
		t.Fatalf("PutBucketNotification: %v", err)
	}
	gotNotif, err := b.GetBucketNotification(ctx, "ram-cfg")
	if err != nil || len(gotNotif.Rules) != 1 || gotNotif.Rules[0].ID != "n1" {
		t.Fatalf("GetBucketNotification = (%+v, %v)", gotNotif, err)
	}
	if err := b.DeleteBucketNotification(ctx, "ram-cfg"); err != nil {
		t.Fatalf("DeleteBucketNotification: %v", err)
	}
	gotNotifAfter, err := b.GetBucketNotification(ctx, "ram-cfg")
	if err != nil || len(gotNotifAfter.Rules) != 0 {
		t.Fatalf("GetBucketNotification(after delete) = (%+v, %v)", gotNotifAfter, err)
	}
}

func TestSQLiteAttachedBucketConfigObserverSync(t *testing.T) {
	t.Parallel()
	b, ctx, gate, _ := setupSQLiteMemoryBackend(t, quota.Config{})
	store := storage.NewStore(nil, nil, b)

	if _, err := store.CreateBucket(ctx, storage.CreateBucketInput{
		Name:        "sync-bkt",
		StorageType: storage.StorageMemory,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}

	// Mutate versioning, default SSE, and tags through centralized storage.Store;
	// OnBucketConfigChanged must immediately refresh RAM state.
	if err := store.SetBucketVersioning(ctx, "sync-bkt", storage.VersioningEnabled); err != nil {
		t.Fatalf("SetBucketVersioning: %v", err)
	}
	if err := store.PutBucketEncryption(ctx, "sync-bkt", storage.SSEAlgorithmAES256); err != nil {
		t.Fatalf("PutBucketEncryption: %v", err)
	}
	wantTags := map[string]string{"owner": "platform"}
	if err := store.PutBucketTagging(ctx, "sync-bkt", wantTags); err != nil {
		t.Fatalf("PutBucketTagging: %v", err)
	}

	// PutObject must observe both VersioningEnabled (non-null VersionID) and DefaultSSEAlgorithm=AES256 in RAM.
	obj, err := b.PutObject(ctx, storage.PutObjectInput{
		Bucket:        "sync-bkt",
		Key:           "hello.txt",
		ContentLength: 5,
		Body:          bytes.NewReader([]byte("hello")),
	})
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if obj.VersionID == "" || obj.VersionID == storage.NullVersionID {
		t.Fatalf("PutObject VersionID = %q, want non-null version ID from OnBucketConfigChanged", obj.VersionID)
	}
	if obj.SSEAlgorithm != storage.SSEAlgorithmAES256 {
		t.Fatalf("PutObject SSEAlgorithm = %q, want AES256 from OnBucketConfigChanged", obj.SSEAlgorithm)
	}

	// Direct calls on SQLite-attached *Backend must persist to SQLite across fresh restart hydration.
	const lcJSON = `{"rules":[{"id":"expire","status":"Enabled","expiration_days":3}]}`
	if err := b.PutBucketLifecycle(ctx, "sync-bkt", lcJSON); err != nil {
		t.Fatalf("PutBucketLifecycle: %v", err)
	}
	restarted := New(gate, nil)
	gotLC, err := restarted.GetBucketLifecycle(ctx, "sync-bkt")
	if err != nil || gotLC != lcJSON {
		t.Fatalf("restarted.GetBucketLifecycle = (%q, %v), want %q", gotLC, err, lcJSON)
	}
	gotTags, err := restarted.GetBucketTagging(ctx, "sync-bkt")
	if err != nil || !maps.Equal(gotTags, wantTags) {
		t.Fatalf("restarted.GetBucketTagging = (%v, %v), want %v", gotTags, err, wantTags)
	}
}
