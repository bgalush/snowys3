package integration_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/webhook"
)

type capturedEvent struct {
	headers http.Header
	body    []byte
	payload notifications.Payload
}

type eventCollector struct {
	mu     sync.Mutex
	events []capturedEvent
}

func (c *eventCollector) record(headers http.Header, body []byte) {
	var p notifications.Payload
	_ = json.Unmarshal(body, &p)
	c.mu.Lock()
	c.events = append(c.events, capturedEvent{
		headers: headers.Clone(),
		body:    append([]byte(nil), body...),
		payload: p,
	})
	c.mu.Unlock()
}

func (c *eventCollector) snapshot() []capturedEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]capturedEvent, len(c.events))
	copy(out, c.events)
	return out
}

func (c *eventCollector) reset() {
	c.mu.Lock()
	c.events = nil
	c.mu.Unlock()
}

func newEventReceiver(t *testing.T) (*httptest.Server, *eventCollector) {
	t.Helper()
	col := &eventCollector{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		col.record(r.Header, body)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, col
}

func waitForEvent(t *testing.T, col *eventCollector, timeout time.Duration, pred func(capturedEvent) bool) capturedEvent {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, ev := range col.snapshot() {
			if pred(ev) {
				return ev
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	var seen []string
	for _, ev := range col.snapshot() {
		if len(ev.payload.Records) > 0 {
			r := ev.payload.Records[0]
			seen = append(seen, fmt.Sprintf("%s:%s/%s", r.EventName, r.S3.Bucket.Name, r.S3.Object.Key))
		}
	}
	t.Fatalf("expected event not received within %s (seen: %v)", timeout, seen)
	return capturedEvent{}
}

func waitForObjectEvent(t *testing.T, col *eventCollector, eventName, bucket, key string) capturedEvent {
	t.Helper()
	return waitForEvent(t, col, 15*time.Second, func(e capturedEvent) bool {
		if len(e.payload.Records) != 1 {
			return false
		}
		rec := e.payload.Records[0]
		if rec.EventName != eventName || rec.S3.Object.Key != key {
			return false
		}
		return bucket == "" || rec.S3.Bucket.Name == bucket
	})
}

func TestS3BucketNotificationsAllBackendsAndEvents(t *testing.T) {
	t.Parallel()

	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("integ-notifications-hmac-32byte!"))
	authToken := "integ-bearer-secret-42"
	receiver, collector := newEventReceiver(t)

	env := startTestServer(t,
		withPersistentSecretKey(),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Telemetry.WebhookBackoffs = []time.Duration{0, 10 * time.Millisecond, 20 * time.Millisecond}
		}),
	)
	adminH := env.s3(env.s3Client(env.adminKey))

	// Register enabled and disabled webhook targets via Control Plane.
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env.adminToken, map[string]any{
		"name":       "events-hook",
		"url":        receiver.URL + "/s3-events",
		"secret":     signingSecret,
		"auth_token": authToken,
		"enabled":    true,
	}, http.StatusCreated, nil)
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env.adminToken, map[string]any{
		"name":    "disabled-hook",
		"url":     receiver.URL + "/disabled",
		"enabled": false,
	}, http.StatusCreated, nil)

	forEachBackend(t, allStorageTypes, func(t *testing.T, kind storage.StorageType) {
		collector.reset()
		h := adminH.withT(t)
		bucket := fmt.Sprintf("notif-%s", kind)
		env.createBucketCP(env.adminToken, bucket, kind)

		verifyNotificationConfigCRUD(t, env, h.client, bucket)
		verifyNotificationFiltersAndSigning(t, h, collector, bucket, signingSecret, authToken)
		verifyNotificationEventTypes(t, env, h, collector, bucket)
		verifyNotificationRenameDeleteAndClear(t, h, collector, bucket)
	})

	t.Run("zero-sqlite-writes-on-memory-dispatch", func(t *testing.T) {
		verifyNotificationZeroSQLiteWrites(t, env, adminH.withT(t), collector)
	})

	// Verify in-memory recent deliveries ring via Control Plane GET /webhooks/events-hook/deliveries.
	var deliveriesPage struct {
		Items []notifications.DeliveryRecord `json:"items"`
	}
	env.doControlJSON(http.MethodGet, "/snowy/api/v1/webhooks/events-hook/deliveries", env.adminToken, nil, http.StatusOK, &deliveriesPage)
	if len(deliveriesPage.Items) == 0 {
		t.Fatal("expected non-empty recent deliveries ring")
	}
	if deliveriesPage.Items[0].Status != notifications.StatusSucceeded || deliveriesPage.Items[0].LastHTTPStatus != 200 {
		t.Fatalf("unexpected latest delivery record: %+v", deliveriesPage.Items[0])
	}

	// Verify Prometheus /snowy/metrics exposes bounded notification & webhook metrics.
	mBody := env.scrapeMetrics(env.adminToken)
	for _, want := range []string{
		`snowy_s3_operations_total{operation="GetBucketNotificationConfiguration",status="ok"}`,
		`snowy_s3_operations_total{operation="PutBucketNotificationConfiguration",status="ok"}`,
		`snowy_webhook_deliveries_total{status="succeeded"}`,
		`snowy_webhook_dropped_total`,
		`snowy_webhook_queue_depth`,
	} {
		if !strings.Contains(mBody, want) {
			t.Fatalf("missing %q in /snowy/metrics", want)
		}
	}
}

func verifyNotificationConfigCRUD(t *testing.T, env *testEnv, client *s3.Client, bucket string) {
	t.Helper()
	ctx := t.Context()

	// 1. Initial GetBucketNotificationConfiguration returns empty 200.
	initCfg, err := client.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("initial GetBucketNotificationConfiguration: %v", err)
	}
	if len(initCfg.TopicConfigurations) != 0 {
		t.Fatalf("initial TopicConfigurations = %+v, want empty", initCfg.TopicConfigurations)
	}

	// 2. Reject unsupported QueueConfiguration and disabled webhook target.
	invalidCfgs := []*types.NotificationConfiguration{
		{QueueConfigurations: []types.QueueConfiguration{{
			QueueArn: aws.String("arn:aws:sqs:us-east-1:123:q"),
			Events:   []types.Event{types.Event(storage.EventObjectCreatedAll)},
		}}},
		{TopicConfigurations: []types.TopicConfiguration{{
			TopicArn: aws.String(webhook.TargetARN("disabled-hook")),
			Events:   []types.Event{types.Event(storage.EventObjectCreatedAll)},
		}}},
	}
	for _, cfg := range invalidCfgs {
		_, err = client.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
			Bucket:                    aws.String(bucket),
			NotificationConfiguration: cfg,
		})
		assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")
	}

	// 3. Configure TopicConfiguration via S3 ?notification XML with prefix/suffix filter.
	if _, err := client.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
		Bucket: aws.String(bucket),
		NotificationConfiguration: &types.NotificationConfiguration{
			TopicConfigurations: []types.TopicConfiguration{{
				Id:       aws.String("all-events"),
				TopicArn: aws.String(webhook.TargetARN("events-hook")),
				Events: []types.Event{
					types.Event(storage.EventObjectCreatedAll),
					types.Event(storage.EventObjectRemovedAll),
					types.Event(storage.EventObjectTaggingAll),
					types.Event(storage.EventLifecycleExpirationAll),
				},
				Filter: &types.NotificationConfigurationFilter{
					Key: &types.S3KeyFilter{
						FilterRules: []types.FilterRule{
							{Name: types.FilterRuleNamePrefix, Value: aws.String("in/")},
							{Name: types.FilterRuleNameSuffix, Value: aws.String(".txt")},
						},
					},
				},
			}},
		},
	}); err != nil {
		t.Fatalf("PutBucketNotificationConfiguration: %v", err)
	}

	// 4. Verify GetBucketNotificationConfiguration round-trip.
	gotCfg, err := client.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{Bucket: aws.String(bucket)})
	if err != nil {
		t.Fatalf("GetBucketNotificationConfiguration: %v", err)
	}
	if len(gotCfg.TopicConfigurations) != 1 || aws.ToString(gotCfg.TopicConfigurations[0].Id) != "all-events" ||
		aws.ToString(gotCfg.TopicConfigurations[0].TopicArn) != webhook.TargetARN("events-hook") {
		t.Fatalf("unexpected TopicConfigurations: %+v", gotCfg.TopicConfigurations)
	}

	// 5. Verify DELETE /<bucket>?notification returns 405 MethodNotAllowed.
	delResp, _ := env.doSignedRawS3(env.adminKey, http.MethodDelete, "/"+bucket+"?notification", nil, nil)
	if delResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE ?notification status = %d, want 405", delResp.StatusCode)
	}
}

func verifyNotificationFiltersAndSigning(t *testing.T, h *s3Helper, collector *eventCollector, bucket, signingSecret, authToken string) {
	t.Helper()

	// Non-matching key produces NO event; matching PutObject produces ObjectCreated:Put.
	h.mustPut(bucket, "other/skip.txt", []byte("skip"))
	h.mustPut(bucket, "in/hello world.txt", []byte("hello-put"))

	putEv := waitForObjectEvent(t, collector, "ObjectCreated:Put", bucket, "in/hello world.txt")

	// Verify Standard Webhooks HMAC, Bearer token, and CloudEvents v1.0 headers.
	if err := webhook.VerifySignature(putEv.headers, []byte(signingSecret), putEv.body, time.Now().UTC(), 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if got := putEv.headers.Get("Authorization"); got != "Bearer "+authToken {
		t.Fatalf("Authorization = %q, want Bearer %s", got, authToken)
	}
	if got := putEv.headers.Get("ce-specversion"); got != "1.0" {
		t.Fatalf("ce-specversion = %q", got)
	}
	if got := putEv.headers.Get("ce-type"); got != "s3.ObjectCreated:Put" {
		t.Fatalf("ce-type = %q", got)
	}
	if got := putEv.headers.Get("ce-subject"); got != "in/hello%20world.txt" {
		t.Fatalf("ce-subject = %q", got)
	}
	if putEv.payload.Records[0].S3.Object.Size == nil || *putEv.payload.Records[0].S3.Object.Size != 9 {
		t.Fatalf("PutObject event size = %v, want 9", putEv.payload.Records[0].S3.Object.Size)
	}
}

func verifyNotificationEventTypes(t *testing.T, env *testEnv, h *s3Helper, collector *eventCollector, bucket string) {
	t.Helper()
	ctx := t.Context()

	// CopyObject -> ObjectCreated:Copy.
	h.mustCopy(bucket, "in/copied.txt", bucket+"/in/hello%20world.txt")
	waitForObjectEvent(t, collector, "ObjectCreated:Copy", "", "in/copied.txt")

	// CompleteMultipartUpload -> ObjectCreated:CompleteMultipartUpload.
	h.mustPutMultipart(bucket, "in/mp.txt", [][]byte{[]byte("multipart-data")})
	waitForObjectEvent(t, collector, "ObjectCreated:CompleteMultipartUpload", "", "in/mp.txt")

	// Browser POST upload -> ObjectCreated:Post.
	postResp, postBody := env.doBrowserPost(env.adminKey, bucket, "in/posted.txt", []byte("post-body"), browserPostOptions{
		Filename: "posted.txt",
		Fields:   map[string]string{"success_action_status": "201"},
	})
	if postResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST status = %d, want 201 (body=%s)", postResp.StatusCode, string(postBody))
	}
	waitForObjectEvent(t, collector, "ObjectCreated:Post", "", "in/posted.txt")

	// PutObjectTagging & DeleteObjectTagging -> ObjectTagging:Put & ObjectTagging:Delete.
	if _, err := h.client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String("in/copied.txt"),
		Tagging: &types.Tagging{TagSet: []types.Tag{{Key: aws.String("env"), Value: aws.String("test")}}},
	}); err != nil {
		t.Fatalf("PutObjectTagging: %v", err)
	}
	waitForObjectEvent(t, collector, "ObjectTagging:Put", "", "in/copied.txt")

	if _, err := h.client.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("in/copied.txt"),
	}); err != nil {
		t.Fatalf("DeleteObjectTagging: %v", err)
	}
	waitForObjectEvent(t, collector, "ObjectTagging:Delete", "", "in/copied.txt")
}

func verifyNotificationRenameDeleteAndClear(t *testing.T, h *s3Helper, collector *eventCollector, bucket string) {
	t.Helper()
	ctx := t.Context()

	// RenameObject -> emits BOTH ObjectCreated:Put (dest) AND ObjectRemoved:Delete (src).
	if _, err := h.client.RenameObject(ctx, &s3.RenameObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String("in/renamed.txt"),
		RenameSource: aws.String("in/posted.txt"),
	}); err != nil {
		t.Fatalf("RenameObject: %v", err)
	}
	waitForObjectEvent(t, collector, "ObjectCreated:Put", "", "in/renamed.txt")
	waitForObjectEvent(t, collector, "ObjectRemoved:Delete", "", "in/posted.txt")

	// No-op self-rename MUST NOT emit spurious ObjectCreated/ObjectRemoved events.
	beforeSelfRename := len(collector.snapshot())
	if _, err := h.client.RenameObject(ctx, &s3.RenameObjectInput{
		Bucket:       aws.String(bucket),
		Key:          aws.String("in/renamed.txt"),
		RenameSource: aws.String("in/renamed.txt"),
	}); err != nil {
		t.Fatalf("self RenameObject: %v", err)
	}
	h.mustPut(bucket, "in/sentinel.txt", []byte("ok"))
	waitForObjectEvent(t, collector, "ObjectCreated:Put", "", "in/sentinel.txt")
	for _, ev := range collector.snapshot()[beforeSelfRename:] {
		if len(ev.payload.Records) > 0 && ev.payload.Records[0].S3.Object.Key == "in/renamed.txt" {
			t.Fatalf("self-rename emitted unexpected event: %+v", ev.payload)
		}
	}

	// DeleteObject & DeleteObjects -> ObjectRemoved:Delete.
	h.mustDelete(bucket, "in/copied.txt")
	waitForObjectEvent(t, collector, "ObjectRemoved:Delete", "", "in/copied.txt")

	if _, err := h.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("in/mp.txt")}}},
	}); err != nil {
		t.Fatalf("DeleteObjects: %v", err)
	}
	waitForObjectEvent(t, collector, "ObjectRemoved:Delete", "", "in/mp.txt")

	// Verify no events were emitted for non-matching key "other/skip.txt".
	for _, ev := range collector.snapshot() {
		if len(ev.payload.Records) > 0 && ev.payload.Records[0].S3.Object.Key == "other/skip.txt" {
			t.Fatalf("received unexpected event for filtered-out key: %+v", ev.payload)
		}
	}

	// Clear via empty PutBucketNotificationConfiguration.
	if _, err := h.client.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
		Bucket:                    aws.String(bucket),
		NotificationConfiguration: &types.NotificationConfiguration{},
	}); err != nil {
		t.Fatalf("clear PutBucketNotificationConfiguration: %v", err)
	}
	afterClear, err := h.client.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{Bucket: aws.String(bucket)})
	if err != nil || len(afterClear.TopicConfigurations) != 0 {
		t.Fatalf("after clear TopicConfigurations = %+v (err=%v)", afterClear.TopicConfigurations, err)
	}
}

func verifyNotificationZeroSQLiteWrites(t *testing.T, env *testEnv, h *s3Helper, collector *eventCollector) {
	t.Helper()
	ctx := t.Context()
	collector.reset()

	const bucket = "notif-mem-zero-writes"
	env.createBucketCP(env.adminToken, bucket, storage.StorageMemory)
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+bucket+"/notifications", env.adminToken, map[string]any{
		"rules": []map[string]any{{
			"id":          "mem-put",
			"target_name": "events-hook",
			"events":      []string{storage.EventObjectCreatedPut},
		}},
	}, http.StatusOK, nil)

	// Observe SQLite PRAGMA data_version via an independent read-only connection:
	// memory-bucket PutObject + webhook dispatch & in-memory delivery recording must perform ZERO SQLite writes.
	readDataVersion := env.openDataVersionObserver(t)
	versionBefore := readDataVersion(ctx)

	const count = 5
	for i := range count {
		key := fmt.Sprintf("zero-write-%d.txt", i)
		h.mustPut(bucket, key, []byte("payload"))
		waitForObjectEvent(t, collector, "ObjectCreated:Put", bucket, key)
	}

	if versionAfter := readDataVersion(ctx); versionAfter != versionBefore {
		t.Fatalf("SQLite PRAGMA data_version changed during memory-bucket notification dispatch: before=%d after=%d", versionBefore, versionAfter)
	}
}

func TestS3VersionedDeleteMarkerAndLifecycleExpirationNotifications(t *testing.T) {
	t.Parallel()

	receiver, collector := newEventReceiver(t)
	env := startTestServer(t,
		withPersistentSecretKey(),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Telemetry.WebhookBackoffs = []time.Duration{0, 10 * time.Millisecond}
		}),
	)
	ctx := t.Context()
	h := env.s3(env.s3Client(env.adminKey))

	env.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env.adminToken, map[string]any{
		"name": "lc-hook",
		"url":  receiver.URL + "/lc",
	}, http.StatusCreated, nil)

	past := time.Now().UTC().Add(-10 * 24 * time.Hour)
	backdateObject := func(key string) {
		t.Helper()
		if _, err := db.Exec(env.srv.App.Context(ctx), "UPDATE objects SET created_at = ?, updated_at = ? WHERE key = ?", past, past, key); err != nil {
			t.Fatalf("backdate %s: %v", key, err)
		}
	}

	// Unversioned CAS bucket for LifecycleExpiration:Delete.
	const unvBucket = "lc-unv-notif"
	env.createBucketCP(env.adminToken, unvBucket, storage.StorageCAS)
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+unvBucket+"/notifications", env.adminToken, map[string]any{
		"rules": []map[string]any{{"id": "lc-del", "target_name": "lc-hook", "events": []string{"s3:LifecycleExpiration:*"}}},
	}, http.StatusOK, nil)

	h.mustPut(unvBucket, "expire-me.txt", []byte("old-content"))
	backdateObject("expire-me.txt")
	h.mustPutLifecycle(unvBucket, types.LifecycleRule{
		ID:         aws.String("exp-1d"),
		Status:     types.ExpirationStatusEnabled,
		Filter:     &types.LifecycleRuleFilter{},
		Expiration: &types.LifecycleExpiration{Days: aws.Int32(1)},
	})
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+unvBucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, nil)
	waitForObjectEvent(t, collector, "LifecycleExpiration:Delete", unvBucket, "expire-me.txt")

	// Versioned CAS bucket for DeleteMarkerCreated (both ObjectRemoved and LifecycleExpiration).
	const verBucket = "lc-ver-notif"
	env.createBucketCP(env.adminToken, verBucket, storage.StorageCAS)
	h.mustEnableVersioning(verBucket)
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+verBucket+"/notifications", env.adminToken, map[string]any{
		"rules": []map[string]any{{
			"id":          "ver-events",
			"target_name": "lc-hook",
			"events":      []string{"s3:ObjectRemoved:*", "s3:LifecycleExpiration:*"},
		}},
	}, http.StatusOK, nil)

	putOut := h.mustPut(verBucket, "ver-key.txt", []byte("v1"))

	// Unversioned DeleteObject on versioned bucket creates a delete marker -> ObjectRemoved:DeleteMarkerCreated.
	delOut := h.mustDelete(verBucket, "ver-key.txt")
	dmEv := waitForObjectEvent(t, collector, "ObjectRemoved:DeleteMarkerCreated", "", "ver-key.txt")
	if dmEv.payload.Records[0].S3.Object.VersionID != aws.ToString(delOut.VersionId) {
		t.Fatalf("delete marker versionId = %q, want %q", dmEv.payload.Records[0].S3.Object.VersionID, aws.ToString(delOut.VersionId))
	}

	// Deleting specific version ID emits ObjectRemoved:Delete (NOT DeleteMarkerCreated).
	h.mustDelete(verBucket, "ver-key.txt", func(in *s3.DeleteObjectInput) { in.VersionId = putOut.VersionId })
	waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
		return len(e.payload.Records) == 1 &&
			e.payload.Records[0].EventName == "ObjectRemoved:Delete" &&
			e.payload.Records[0].S3.Object.VersionID == aws.ToString(putOut.VersionId)
	})

	// Put a fresh object, backdate it, and let lifecycle expire it -> LifecycleExpiration:DeleteMarkerCreated.
	h.mustPut(verBucket, "lc-dm.txt", []byte("to-expire-dm"))
	backdateObject("lc-dm.txt")
	h.mustPutLifecycle(verBucket, types.LifecycleRule{
		ID:         aws.String("exp-ver-1d"),
		Status:     types.ExpirationStatusEnabled,
		Filter:     &types.LifecycleRuleFilter{},
		Expiration: &types.LifecycleExpiration{Days: aws.Int32(1)},
	})
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+verBucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, nil)
	waitForObjectEvent(t, collector, "LifecycleExpiration:DeleteMarkerCreated", verBucket, "lc-dm.txt")
}

func TestS3NotificationsFaultInjectionAndGracefulDrain(t *testing.T) {
	t.Parallel()

	var flakyHits, badHits, redirHits, drainHits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/flaky500":
			if flakyHits.Add(1) < 3 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/bad400":
			badHits.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		case "/redir302":
			redirHits.Add(1)
			http.Redirect(w, r, "/should-not-follow", http.StatusFound)
		case "/drain":
			drainHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer receiver.Close()

	env := startTestServer(t,
		withPersistentSecretKey(),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withConfig(func(c *server.Config) {
			c.Telemetry.WebhookBackoffs = []time.Duration{0, 15 * time.Millisecond, 15 * time.Millisecond, 15 * time.Millisecond}
			c.Telemetry.WebhookQueueSize = 128
			c.Telemetry.WebhookConcurrency = 4
		}),
	)
	h := env.s3(env.s3Client(env.adminKey))

	for _, target := range []struct{ name, path string }{
		{"flaky", "/flaky500"},
		{"bad", "/bad400"},
		{"redir", "/redir302"},
		{"drain", "/drain"},
	} {
		env.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env.adminToken, map[string]any{
			"name": target.name,
			"url":  receiver.URL + target.path,
		}, http.StatusCreated, nil)
	}

	const bucket = "fault-notif-bkt"
	env.createBucketCP(env.adminToken, bucket, storage.StorageCAS)
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+bucket+"/notifications", env.adminToken, map[string]any{
		"rules": []map[string]any{
			{"id": "r-flaky", "target_name": "flaky", "events": []string{"s3:ObjectCreated:Put"}, "prefix": "flaky/"},
			{"id": "r-bad", "target_name": "bad", "events": []string{"s3:ObjectCreated:Put"}, "prefix": "bad/"},
			{"id": "r-redir", "target_name": "redir", "events": []string{"s3:ObjectCreated:Put"}, "prefix": "redir/"},
			{"id": "r-drain", "target_name": "drain", "events": []string{"s3:ObjectCreated:Put"}, "prefix": "drain/"},
		},
	}, http.StatusOK, nil)

	// 409 Conflict guard when deleting a referenced webhook target.
	env.doControlJSON(http.MethodDelete, "/snowy/api/v1/webhooks/flaky", env.adminToken, nil, http.StatusConflict, nil)

	// Trigger 500 retry -> success, 400 fast-fail, 302 redirect block.
	for _, key := range []string{"flaky/1.txt", "bad/1.txt", "redir/1.txt"} {
		h.mustPut(bucket, key, []byte("x"))
	}

	flakyRec := waitForDeliveryStatus(t, env, "flaky", notifications.StatusSucceeded)
	if flakyRec.Attempts != 3 || flakyHits.Load() != 3 {
		t.Fatalf("flaky expected 3 attempts, got rec=%+v hits=%d", flakyRec, flakyHits.Load())
	}
	badRec := waitForDeliveryStatus(t, env, "bad", notifications.StatusFailed)
	if badRec.Attempts != 1 || badRec.LastHTTPStatus != 400 || badHits.Load() != 1 {
		t.Fatalf("bad400 expected 1 attempt fast-fail, got rec=%+v hits=%d", badRec, badHits.Load())
	}
	redirRec := waitForDeliveryStatus(t, env, "redir", notifications.StatusFailed)
	if redirRec.Attempts != 1 || redirRec.LastHTTPStatus != 302 || redirHits.Load() != 1 {
		t.Fatalf("redir302 expected 1 attempt fast-fail, got rec=%+v hits=%d", redirRec, redirHits.Load())
	}

	// Enqueue burst for graceful shutdown drain and immediately stop server.
	const drainCount = 5
	for i := range drainCount {
		h.mustPut(bucket, fmt.Sprintf("drain/%d.txt", i), []byte("drain-me"))
	}
	env.shutdown()

	if got := drainHits.Load(); got != drainCount {
		t.Fatalf("graceful shutdown drained %d/%d events", got, drainCount)
	}
}

func waitForDeliveryStatus(t *testing.T, env *testEnv, target string, wantStatus notifications.DeliveryStatus) notifications.DeliveryRecord {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var page struct {
			Items []notifications.DeliveryRecord `json:"items"`
		}
		env.doControlJSON(http.MethodGet, "/snowy/api/v1/webhooks/"+target+"/deliveries", env.adminToken, nil, http.StatusOK, &page)
		if len(page.Items) > 0 && page.Items[0].Status == wantStatus {
			return page.Items[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for target %q delivery status %q", target, wantStatus)
	return notifications.DeliveryRecord{}
}
