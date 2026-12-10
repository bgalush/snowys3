package integration_test

import (
	"bytes"
	"context"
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
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/notifications"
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

func TestS3BucketNotificationsAllBackendsAndEvents(t *testing.T) {
	t.Parallel()

	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("integ-notifications-hmac-32byte!"))
	authToken := "integ-bearer-secret-42"

	collector := &eventCollector{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		collector.record(r.Header, body)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	env := startTestServer(t,
		withPersistentSecretKey(),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withWebhookBackoffs(0, 10*time.Millisecond, 20*time.Millisecond),
	)
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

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

	for _, kind := range allStorageTypes {
		t.Run(string(kind), func(t *testing.T) {
			collector.reset()
			bucket := fmt.Sprintf("notif-%s", kind)
			env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
				"name":         bucket,
				"storage_type": string(kind),
			}, http.StatusCreated, nil)

			// 1. Initial GetBucketNotificationConfiguration returns empty 200.
			initCfg, err := adminS3.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("initial GetBucketNotificationConfiguration: %v", err)
			}
			if len(initCfg.TopicConfigurations) != 0 {
				t.Fatalf("initial TopicConfigurations = %+v, want empty", initCfg.TopicConfigurations)
			}

			// 2. Reject invalid/missing/disabled targets & unsupported QueueConfiguration.
			_, err = adminS3.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
				Bucket: aws.String(bucket),
				NotificationConfiguration: &types.NotificationConfiguration{
					QueueConfigurations: []types.QueueConfiguration{
						{
							QueueArn: aws.String("arn:aws:sqs:us-east-1:123:q"),
							Events:   []types.Event{types.Event(storage.EventObjectCreatedAll)},
						},
					},
				},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

			_, err = adminS3.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
				Bucket: aws.String(bucket),
				NotificationConfiguration: &types.NotificationConfiguration{
					TopicConfigurations: []types.TopicConfiguration{
						{
							TopicArn: aws.String(webhook.TargetARN("disabled-hook")),
							Events:   []types.Event{types.Event(storage.EventObjectCreatedAll)},
						},
					},
				},
			})
			assertS3Error(t, err, http.StatusBadRequest, "InvalidArgument")

			// 3. Configure TopicConfiguration via S3 ?notification XML with prefix/suffix filter.
			_, err = adminS3.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
				Bucket: aws.String(bucket),
				NotificationConfiguration: &types.NotificationConfiguration{
					TopicConfigurations: []types.TopicConfiguration{
						{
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
						},
					},
				},
			})
			if err != nil {
				t.Fatalf("PutBucketNotificationConfiguration: %v", err)
			}

			// 4. Verify GetBucketNotificationConfiguration round-trip.
			gotCfg, err := adminS3.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{
				Bucket: aws.String(bucket),
			})
			if err != nil {
				t.Fatalf("GetBucketNotificationConfiguration: %v", err)
			}
			if len(gotCfg.TopicConfigurations) != 1 || aws.ToString(gotCfg.TopicConfigurations[0].Id) != "all-events" ||
				aws.ToString(gotCfg.TopicConfigurations[0].TopicArn) != webhook.TargetARN("events-hook") {
				t.Fatalf("unexpected TopicConfigurations: %+v", gotCfg.TopicConfigurations)
			}

			// 5. Verify DELETE /<bucket>?notification returns 405 MethodNotAllowed.
			delNotifReq, _ := http.NewRequestWithContext(ctx, http.MethodDelete, env.baseURL+"/"+bucket+"?notification", nil)
			const emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
			delNotifReq.Header.Set("X-Amz-Content-Sha256", emptyPayloadSHA256)
			if signErr := v4.NewSigner().SignHTTP(ctx, aws.Credentials{
				AccessKeyID:     env.adminKey.AccessKeyID,
				SecretAccessKey: env.adminKey.SecretAccessKey,
			}, delNotifReq, emptyPayloadSHA256, "s3", testRegion, time.Now().UTC()); signErr != nil {
				t.Fatalf("SignHTTP DELETE ?notification: %v", signErr)
			}
			delNotifResp, err := env.httpClient.Do(delNotifReq)
			if err != nil {
				t.Fatalf("DELETE ?notification: %v", err)
			}
			_ = delNotifResp.Body.Close()
			if delNotifResp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("DELETE ?notification status = %d, want 405", delNotifResp.StatusCode)
			}

			// 6. Non-matching key produces NO event; matching PutObject produces ObjectCreated:Put.
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("other/skip.txt"),
				Body:   strings.NewReader("skip"),
			}); err != nil {
				t.Fatalf("PutObject(skip): %v", err)
			}
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("in/hello world.txt"),
				Body:   strings.NewReader("hello-put"),
			}); err != nil {
				t.Fatalf("PutObject(match): %v", err)
			}

			putEv := waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectCreated:Put" &&
					e.payload.Records[0].S3.Bucket.Name == bucket &&
					e.payload.Records[0].S3.Object.Key == "in/hello world.txt"
			})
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

			// 7. CopyObject -> ObjectCreated:Copy
			if _, err := adminS3.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("in/copied.txt"),
				CopySource: aws.String(bucket + "/in/hello%20world.txt"),
			}); err != nil {
				t.Fatalf("CopyObject: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectCreated:Copy" &&
					e.payload.Records[0].S3.Object.Key == "in/copied.txt"
			})

			// 8. CompleteMultipartUpload -> ObjectCreated:CompleteMultipartUpload
			createMP, err := adminS3.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("in/mp.txt"),
			})
			if err != nil {
				t.Fatalf("CreateMultipartUpload: %v", err)
			}
			upPart, err := adminS3.UploadPart(ctx, &s3.UploadPartInput{
				Bucket:     aws.String(bucket),
				Key:        aws.String("in/mp.txt"),
				UploadId:   createMP.UploadId,
				PartNumber: aws.Int32(1),
				Body:       strings.NewReader("multipart-data"),
			})
			if err != nil {
				t.Fatalf("UploadPart: %v", err)
			}
			if _, err := adminS3.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
				Bucket:   aws.String(bucket),
				Key:      aws.String("in/mp.txt"),
				UploadId: createMP.UploadId,
				MultipartUpload: &types.CompletedMultipartUpload{
					Parts: []types.CompletedPart{{ETag: upPart.ETag, PartNumber: aws.Int32(1)}},
				},
			}); err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectCreated:CompleteMultipartUpload" &&
					e.payload.Records[0].S3.Object.Key == "in/mp.txt"
			})

			// 9. Browser POST upload -> ObjectCreated:Post
			now := time.Now().UTC()
			dateScope := now.Format("20060102")
			amzDate := now.Format("20060102T150405Z")
			credScope := fmt.Sprintf("%s/%s/%s/s3/aws4_request", env.adminKey.AccessKeyID, dateScope, testRegion)
			policyDoc := map[string]any{
				"expiration": now.Add(10 * time.Minute).Format(time.RFC3339),
				"conditions": []any{
					map[string]string{"bucket": bucket},
					[]any{"starts-with", "$key", "in/"},
					map[string]string{"success_action_status": "201"},
					map[string]string{"x-amz-algorithm": "AWS4-HMAC-SHA256"},
					map[string]string{"x-amz-credential": credScope},
					map[string]string{"x-amz-date": amzDate},
				},
			}
			policyB64, sigHex := signPostPolicy(t, policyDoc, testRegion, dateScope, env.adminKey.SecretAccessKey)
			formBuf, formCT := buildMultipartForm(t, []multipartField{
				{name: "key", body: []byte("in/posted.txt")},
				{name: "success_action_status", body: []byte("201")},
				{name: "X-Amz-Algorithm", body: []byte("AWS4-HMAC-SHA256")},
				{name: "X-Amz-Credential", body: []byte(credScope)},
				{name: "X-Amz-Date", body: []byte(amzDate)},
				{name: "policy", body: []byte(policyB64)},
				{name: "X-Amz-Signature", body: []byte(sigHex)},
				{name: "file", filename: "posted.txt", body: []byte("post-body")},
			})
			postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, env.baseURL+"/"+bucket, formBuf)
			postReq.Header.Set("Content-Type", formCT)
			postResp, err := env.httpClient.Do(postReq)
			if err != nil {
				t.Fatalf("POST upload: %v", err)
			}
			_ = postResp.Body.Close()
			if postResp.StatusCode != http.StatusCreated {
				t.Fatalf("POST status = %d, want 201", postResp.StatusCode)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectCreated:Post" &&
					e.payload.Records[0].S3.Object.Key == "in/posted.txt"
			})

			// 10. PutObjectTagging & DeleteObjectTagging -> ObjectTagging:Put & ObjectTagging:Delete
			if _, err := adminS3.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("in/copied.txt"),
				Tagging: &types.Tagging{
					TagSet: []types.Tag{{Key: aws.String("env"), Value: aws.String("test")}},
				},
			}); err != nil {
				t.Fatalf("PutObjectTagging: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectTagging:Put" &&
					e.payload.Records[0].S3.Object.Key == "in/copied.txt"
			})
			if _, err := adminS3.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("in/copied.txt"),
			}); err != nil {
				t.Fatalf("DeleteObjectTagging: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectTagging:Delete" &&
					e.payload.Records[0].S3.Object.Key == "in/copied.txt"
			})

			// 11. RenameObject -> emits BOTH ObjectCreated:Put (dest) AND ObjectRemoved:Delete (src)
			if _, err := adminS3.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("in/renamed.txt"),
				RenameSource: aws.String("in/posted.txt"),
			}); err != nil {
				t.Fatalf("RenameObject: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectCreated:Put" &&
					e.payload.Records[0].S3.Object.Key == "in/renamed.txt"
			})
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectRemoved:Delete" &&
					e.payload.Records[0].S3.Object.Key == "in/posted.txt"
			})

			// 11b. No-op self-rename MUST NOT emit spurious ObjectCreated/ObjectRemoved events.
			beforeSelfRename := len(collector.snapshot())
			if _, err := adminS3.RenameObject(ctx, &s3.RenameObjectInput{
				Bucket:       aws.String(bucket),
				Key:          aws.String("in/renamed.txt"),
				RenameSource: aws.String("in/renamed.txt"),
			}); err != nil {
				t.Fatalf("self RenameObject: %v", err)
			}
			// Put a sentinel object to ensure any queued events before it would have drained too.
			if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("in/sentinel.txt"),
				Body:   strings.NewReader("ok"),
			}); err != nil {
				t.Fatalf("PutObject(sentinel): %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectCreated:Put" &&
					e.payload.Records[0].S3.Object.Key == "in/sentinel.txt"
			})
			for _, ev := range collector.snapshot()[beforeSelfRename:] {
				if len(ev.payload.Records) > 0 && ev.payload.Records[0].S3.Object.Key == "in/renamed.txt" {
					t.Fatalf("self-rename emitted unexpected event: %+v", ev.payload)
				}
			}

			// 12. DeleteObject & DeleteObjects -> ObjectRemoved:Delete
			if _, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String("in/copied.txt"),
			}); err != nil {
				t.Fatalf("DeleteObject: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectRemoved:Delete" &&
					e.payload.Records[0].S3.Object.Key == "in/copied.txt"
			})

			if _, err := adminS3.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: aws.String(bucket),
				Delete: &types.Delete{
					Objects: []types.ObjectIdentifier{{Key: aws.String("in/mp.txt")}},
				},
			}); err != nil {
				t.Fatalf("DeleteObjects: %v", err)
			}
			waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
				return len(e.payload.Records) == 1 &&
					e.payload.Records[0].EventName == "ObjectRemoved:Delete" &&
					e.payload.Records[0].S3.Object.Key == "in/mp.txt"
			})

			// 13. Verify no events were emitted for non-matching key "other/skip.txt".
			for _, ev := range collector.snapshot() {
				if len(ev.payload.Records) > 0 && ev.payload.Records[0].S3.Object.Key == "other/skip.txt" {
					t.Fatalf("received unexpected event for filtered-out key: %+v", ev.payload)
				}
			}

			// 14. Clear via empty PutBucketNotificationConfiguration.
			if _, err := adminS3.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
				Bucket:                    aws.String(bucket),
				NotificationConfiguration: &types.NotificationConfiguration{},
			}); err != nil {
				t.Fatalf("clear PutBucketNotificationConfiguration: %v", err)
			}
			afterClear, err := adminS3.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{
				Bucket: aws.String(bucket),
			})
			if err != nil || len(afterClear.TopicConfigurations) != 0 {
				t.Fatalf("after clear TopicConfigurations = %+v (err=%v)", afterClear.TopicConfigurations, err)
			}
		})
	}

	// Verify in-memory recent deliveries ring via Control Plane GET /webhooks/events-hook/deliveries.
	var deliveriesPage struct {
		Items []notifications.DeliveryRecord `json:"items"`
	}
	env.doControlJSON(http.MethodGet, "/snowy/api/v1/webhooks/events-hook/deliveries", env.adminToken, nil, http.StatusOK, &deliveriesPage)
	deliveries := deliveriesPage.Items
	if len(deliveries) == 0 {
		t.Fatal("expected non-empty recent deliveries ring")
	}
	if deliveries[0].Status != notifications.StatusSucceeded || deliveries[0].LastHTTPStatus != 200 {
		t.Fatalf("unexpected latest delivery record: %+v", deliveries[0])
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

func TestS3VersionedDeleteMarkerAndLifecycleExpirationNotifications(t *testing.T) {
	t.Parallel()

	collector := &eventCollector{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		collector.record(r.Header, body)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	env := startTestServer(t,
		withPersistentSecretKey(),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
		withWebhookBackoffs(0, 10*time.Millisecond),
	)
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

	env.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env.adminToken, map[string]any{
		"name": "lc-hook",
		"url":  receiver.URL + "/lc",
	}, http.StatusCreated, nil)

	// Unversioned CAS bucket for LifecycleExpiration:Delete.
	const unvBucket = "lc-unv-notif"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":         unvBucket,
		"storage_type": "cas",
	}, http.StatusCreated, nil)
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+unvBucket+"/notifications", env.adminToken, map[string]any{
		"rules": []map[string]any{{"id": "lc-del", "target_name": "lc-hook", "events": []string{"s3:LifecycleExpiration:*"}}},
	}, http.StatusOK, nil)

	if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(unvBucket),
		Key:    aws.String("expire-me.txt"),
		Body:   strings.NewReader("old-content"),
	}); err != nil {
		t.Fatalf("PutObject(unv): %v", err)
	}
	// Backdate object created_at by 10 days so a 1-day lifecycle rule expires it immediately.
	past := time.Now().UTC().Add(-10 * 24 * time.Hour)
	if _, err := db.Exec(env.srv.App.Context(ctx), "UPDATE objects SET created_at = ?, updated_at = ? WHERE key = ?", past, past, "expire-me.txt"); err != nil {
		t.Fatalf("backdate object: %v", err)
	}
	if _, err := adminS3.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(unvBucket),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{
			Rules: []types.LifecycleRule{
				{
					ID:         aws.String("exp-1d"),
					Status:     types.ExpirationStatusEnabled,
					Filter:     &types.LifecycleRuleFilter{},
					Expiration: &types.LifecycleExpiration{Days: aws.Int32(1)},
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutBucketLifecycleConfiguration(unv): %v", err)
	}

	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+unvBucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, nil)
	waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
		return len(e.payload.Records) == 1 &&
			e.payload.Records[0].EventName == "LifecycleExpiration:Delete" &&
			e.payload.Records[0].S3.Bucket.Name == unvBucket &&
			e.payload.Records[0].S3.Object.Key == "expire-me.txt"
	})

	// Versioned CAS bucket for DeleteMarkerCreated (both ObjectRemoved and LifecycleExpiration).
	const verBucket = "lc-ver-notif"
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":         verBucket,
		"storage_type": "cas",
	}, http.StatusCreated, nil)
	if _, err := adminS3.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket:                  aws.String(verBucket),
		VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	}); err != nil {
		t.Fatalf("PutBucketVersioning: %v", err)
	}
	env.doControlJSON(http.MethodPut, "/snowy/api/v1/buckets/"+verBucket+"/notifications", env.adminToken, map[string]any{
		"rules": []map[string]any{
			{
				"id":          "ver-events",
				"target_name": "lc-hook",
				"events":      []string{"s3:ObjectRemoved:*", "s3:LifecycleExpiration:*"},
			},
		},
	}, http.StatusOK, nil)

	putOut, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(verBucket),
		Key:    aws.String("ver-key.txt"),
		Body:   strings.NewReader("v1"),
	})
	if err != nil {
		t.Fatalf("PutObject(ver): %v", err)
	}

	// Unversioned DeleteObject on versioned bucket creates a delete marker -> ObjectRemoved:DeleteMarkerCreated.
	delOut, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(verBucket),
		Key:    aws.String("ver-key.txt"),
	})
	if err != nil {
		t.Fatalf("DeleteObject(ver): %v", err)
	}
	dmEv := waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
		return len(e.payload.Records) == 1 &&
			e.payload.Records[0].EventName == "ObjectRemoved:DeleteMarkerCreated" &&
			e.payload.Records[0].S3.Object.Key == "ver-key.txt"
	})
	if dmEv.payload.Records[0].S3.Object.VersionID != aws.ToString(delOut.VersionId) {
		t.Fatalf("delete marker versionId = %q, want %q", dmEv.payload.Records[0].S3.Object.VersionID, aws.ToString(delOut.VersionId))
	}

	// Deleting specific version ID emits ObjectRemoved:Delete (NOT DeleteMarkerCreated).
	if _, err := adminS3.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:    aws.String(verBucket),
		Key:       aws.String("ver-key.txt"),
		VersionId: putOut.VersionId,
	}); err != nil {
		t.Fatalf("DeleteObject(versionId): %v", err)
	}
	waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
		return len(e.payload.Records) == 1 &&
			e.payload.Records[0].EventName == "ObjectRemoved:Delete" &&
			e.payload.Records[0].S3.Object.VersionID == aws.ToString(putOut.VersionId)
	})

	// Put a fresh object, backdate it, and let lifecycle expire it -> LifecycleExpiration:DeleteMarkerCreated.
	if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(verBucket),
		Key:    aws.String("lc-dm.txt"),
		Body:   strings.NewReader("to-expire-dm"),
	}); err != nil {
		t.Fatalf("PutObject(lc-dm): %v", err)
	}
	if _, err := db.Exec(env.srv.App.Context(ctx), "UPDATE objects SET created_at = ?, updated_at = ? WHERE key = ?", past, past, "lc-dm.txt"); err != nil {
		t.Fatalf("backdate lc-dm: %v", err)
	}
	if _, err := adminS3.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: aws.String(verBucket),
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{
			Rules: []types.LifecycleRule{
				{
					ID:         aws.String("exp-ver-1d"),
					Status:     types.ExpirationStatusEnabled,
					Filter:     &types.LifecycleRuleFilter{},
					Expiration: &types.LifecycleExpiration{Days: aws.Int32(1)},
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutBucketLifecycleConfiguration(ver): %v", err)
	}
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets/"+verBucket+"/lifecycle/run", env.adminToken, nil, http.StatusOK, nil)
	waitForEvent(t, collector, 15*time.Second, func(e capturedEvent) bool {
		return len(e.payload.Records) == 1 &&
			e.payload.Records[0].EventName == "LifecycleExpiration:DeleteMarkerCreated" &&
			e.payload.Records[0].S3.Bucket.Name == verBucket &&
			e.payload.Records[0].S3.Object.Key == "lc-dm.txt"
	})
}

func TestS3NotificationsFaultInjectionAndGracefulDrain(t *testing.T) {
	t.Parallel()

	var (
		flakyHits atomic.Int32
		badHits   atomic.Int32
		redirHits atomic.Int32
		drainHits atomic.Int32
	)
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
		withWebhookBackoffs(0, 15*time.Millisecond, 15*time.Millisecond, 15*time.Millisecond),
		withWebhookQueueConfig(128, 4),
	)
	ctx := context.Background()
	adminS3 := env.s3Client(env.adminKey)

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
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", env.adminToken, map[string]any{
		"name":         bucket,
		"storage_type": "cas",
	}, http.StatusCreated, nil)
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
		if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
			Body:   bytes.NewReader([]byte("x")),
		}); err != nil {
			t.Fatalf("PutObject(%s): %v", key, err)
		}
	}

	waitDeliveries := func(target string, wantStatus notifications.DeliveryStatus) notifications.DeliveryRecord {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			var page struct {
				Items []notifications.DeliveryRecord `json:"items"`
			}
			env.doControlJSON(http.MethodGet, "/snowy/api/v1/webhooks/"+target+"/deliveries", env.adminToken, nil, http.StatusOK, &page)
			recs := page.Items
			if len(recs) > 0 && recs[0].Status == wantStatus {
				return recs[0]
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for target %q delivery status %q", target, wantStatus)
		return notifications.DeliveryRecord{}
	}

	flakyRec := waitDeliveries("flaky", notifications.StatusSucceeded)
	if flakyRec.Attempts != 3 || flakyHits.Load() != 3 {
		t.Fatalf("flaky expected 3 attempts, got rec=%+v hits=%d", flakyRec, flakyHits.Load())
	}
	badRec := waitDeliveries("bad", notifications.StatusFailed)
	if badRec.Attempts != 1 || badRec.LastHTTPStatus != 400 || badHits.Load() != 1 {
		t.Fatalf("bad400 expected 1 attempt fast-fail, got rec=%+v hits=%d", badRec, badHits.Load())
	}
	redirRec := waitDeliveries("redir", notifications.StatusFailed)
	if redirRec.Attempts != 1 || redirRec.LastHTTPStatus != 302 || redirHits.Load() != 1 {
		t.Fatalf("redir302 expected 1 attempt fast-fail, got rec=%+v hits=%d", redirRec, redirHits.Load())
	}

	// Enqueue burst for graceful shutdown drain and immediately stop server.
	const drainCount = 5
	for i := range drainCount {
		if _, err := adminS3.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(fmt.Sprintf("drain/%d.txt", i)),
			Body:   strings.NewReader("drain-me"),
		}); err != nil {
			t.Fatalf("PutObject(drain/%d): %v", i, err)
		}
	}
	env.shutdown()

	if got := drainHits.Load(); got != drainCount {
		t.Fatalf("graceful shutdown drained %d/%d events", got, drainCount)
	}
}
