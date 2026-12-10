package notifications_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/webhook"
)

func newTestWebhookClient(timeout time.Duration) *webhook.Client {
	return webhook.NewClient(webhook.ClientConfig{
		AllowHTTP:    true,
		AllowedCIDRs: webhook.DevLoopbackCIDRs(),
		Timeout:      timeout,
	})
}

func encodeBucketNotif(t *testing.T, rules ...storage.NotificationRule) string {
	t.Helper()
	raw, err := storage.EncodeNotificationConfigJSON(storage.NotificationConfig{Rules: rules})
	if err != nil {
		t.Fatalf("EncodeNotificationConfigJSON: %v", err)
	}
	return raw
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not satisfied within %s", timeout)
}

func TestDispatcherHappyPathHMACCloudEventsAndReadOnlySQLite(t *testing.T) {
	t.Parallel()
	// Set up an independent SQLite database, populate webhooks table, then reopen
	// strictly READ-ONLY (?mode=ro) to prove hot-path dispatch performs ZERO SQLite writes.
	dbPath := filepath.Join(t.TempDir(), "readonly_dispatch.sqlite")
	rwDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open rw: %v", err)
	}
	if _, err := rwDB.Exec(`
		CREATE TABLE webhooks (
			name TEXT PRIMARY KEY,
			url TEXT NOT NULL,
			encrypted_secret TEXT NOT NULL DEFAULT '',
			encrypted_auth_token TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1
		)
	`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	codec, err := webhook.NewEphemeralSecretCodec()
	if err != nil {
		t.Fatalf("NewEphemeralSecretCodec: %v", err)
	}
	rawSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("dispatcher-hmac-secret-32-bytes!"))
	rawToken := "dispatcher-bearer-token-99"
	encSecret, err := codec.EncodeSecret("ops-alerts", webhook.SecretFieldSigning, []byte(rawSecret))
	if err != nil {
		t.Fatalf("EncodeSecret: %v", err)
	}
	encToken, err := codec.EncodeSecret("ops-alerts", webhook.SecretFieldAuthToken, []byte(rawToken))
	if err != nil {
		t.Fatalf("EncodeSecret(token): %v", err)
	}

	type receivedReq struct {
		headers http.Header
		body    []byte
	}
	var (
		mu       sync.Mutex
		received []receivedReq
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, receivedReq{headers: r.Header.Clone(), body: body})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := rwDB.Exec(`
		INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled)
		VALUES (?, ?, ?, ?, 1)
	`, "ops-alerts", srv.URL+"/events", encSecret, encToken); err != nil {
		t.Fatalf("insert webhook: %v", err)
	}
	if err := rwDB.Close(); err != nil {
		t.Fatalf("close rwDB: %v", err)
	}

	// Open strictly READ-ONLY so any write attempt fails immediately with SQLITE_READONLY.
	roDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		t.Fatalf("sql.Open ro: %v", err)
	}
	defer func() { _ = roDB.Close() }()

	reg := metrics.NewRegistry()
	disp := notifications.NewDispatcher(notifications.Config{
		Client:      newTestWebhookClient(15 * time.Second),
		SecretCodec: codec,
		Resolver: notifications.TargetResolverFunc(func(ctx context.Context, name string) (notifications.ResolvedTarget, bool, error) {
			var out notifications.ResolvedTarget
			var enabledInt int
			qErr := roDB.QueryRowContext(ctx, `
				SELECT name, url, encrypted_secret, encrypted_auth_token, enabled
				FROM webhooks WHERE name = ?
			`, name).Scan(&out.Name, &out.URL, &out.EncryptedSecret, &out.EncryptedAuthToken, &enabledInt)
			if qErr == sql.ErrNoRows {
				return notifications.ResolvedTarget{}, false, nil
			}
			if qErr != nil {
				return notifications.ResolvedTarget{}, false, qErr
			}
			out.Enabled = enabledInt != 0
			return out, true, nil
		}),
		QueueSize:   64,
		Concurrency: 2,
		Backoffs:    []time.Duration{0, 10 * time.Millisecond},
		Metrics:     reg,
	})
	defer func() { _ = disp.Close(context.Background()) }()

	// Empty notification_config skips immediately with zero HTTP calls.
	disp.Emit(storage.Bucket{Name: "quiet-bkt", NotificationConfig: ""}, notifications.Event{
		EventName: storage.EmittedObjectCreatedPut,
		ObjectKey: "uploads/ignored.png",
	})

	ownerID := int64(42)
	bkt := storage.Bucket{
		Name:    "media",
		OwnerID: &ownerID,
		NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{
			ID:         "img-rule",
			TargetName: "ops-alerts",
			Events:     []string{storage.EventObjectCreatedAll},
			Prefix:     "uploads/",
			Suffix:     ".png",
		}),
	}

	// Non-matching key should not emit.
	size := int64(1234)
	disp.Emit(bkt, notifications.Event{
		EventName:  storage.EmittedObjectCreatedPut,
		ObjectKey:  "uploads/skip.jpg",
		ObjectSize: &size,
	})

	// Matching key with space and slash to verify RFC 3986 ce-subject encoding.
	disp.Emit(bkt, notifications.Event{
		EventName:       storage.EmittedObjectCreatedPut,
		Bucket:          "media",
		ObjectKey:       "uploads/hello world.png",
		ObjectSize:      &size,
		ObjectETag:      `"d41d8cd98f00b204e9800998ecf8427e"`,
		ObjectVersionID: "v-123",
		PrincipalID:     "snowy:user:7",
		SourceIPAddress: "127.0.0.1",
		RequestID:       "req-abc",
	})

	waitForCondition(t, 15*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(received) == 1
	})

	mu.Lock()
	req := received[0]
	mu.Unlock()

	// Verify Standard Webhooks HMAC-SHA256 & Bearer auth.
	if err := webhook.VerifySignature(req.headers, []byte(rawSecret), req.body, time.Now().UTC(), 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}
	if got := req.headers.Get("Authorization"); got != "Bearer "+rawToken {
		t.Fatalf("Authorization = %q, want Bearer %s", got, rawToken)
	}

	// Verify CloudEvents v1.0 Binary headers.
	if got := req.headers.Get("ce-specversion"); got != "1.0" {
		t.Fatalf("ce-specversion = %q, want 1.0", got)
	}
	if got := req.headers.Get("ce-id"); got == "" || got != req.headers.Get("webhook-id") {
		t.Fatalf("ce-id = %q, webhook-id = %q", got, req.headers.Get("webhook-id"))
	}
	if got := req.headers.Get("ce-source"); got != "arn:aws:s3:::media" {
		t.Fatalf("ce-source = %q, want arn:aws:s3:::media", got)
	}
	if got := req.headers.Get("ce-type"); got != "s3.ObjectCreated:Put" {
		t.Fatalf("ce-type = %q, want s3.ObjectCreated:Put", got)
	}
	if got := req.headers.Get("ce-subject"); got != "uploads/hello%20world.png" {
		t.Fatalf("ce-subject = %q, want uploads/hello%%20world.png", got)
	}
	if got := req.headers.Get("ce-time"); got == "" {
		t.Fatal("missing ce-time header")
	}

	// Verify AWS S3 Event Notification JSON payload.
	var payload notifications.Payload
	if err := json.Unmarshal(req.body, &payload); err != nil {
		t.Fatalf("unmarshal S3 payload: %v", err)
	}
	if len(payload.Records) != 1 {
		t.Fatalf("len(Records) = %d, want 1", len(payload.Records))
	}
	rec := payload.Records[0]
	if rec.EventVersion != "2.1" || rec.EventSource != "aws:s3" || rec.EventName != "ObjectCreated:Put" {
		t.Fatalf("unexpected record envelope: %+v", rec)
	}
	if rec.UserIdentity.PrincipalID != "snowy:user:7" || rec.RequestParameters.SourceIPAddress != "127.0.0.1" || rec.ResponseElements.XAmzRequestID != "req-abc" {
		t.Fatalf("unexpected actor/request fields: %+v", rec)
	}
	if rec.S3.S3SchemaVersion != "1.0" || rec.S3.ConfigurationID != "img-rule" || rec.S3.Bucket.Name != "media" || rec.S3.Bucket.ARN != "arn:aws:s3:::media" || rec.S3.Bucket.OwnerIdentity.PrincipalID != "42" {
		t.Fatalf("unexpected s3 bucket entity: %+v", rec.S3)
	}
	if rec.S3.Object.Key != "uploads/hello world.png" || rec.S3.Object.Size == nil || *rec.S3.Object.Size != 1234 || rec.S3.Object.ETag != "d41d8cd98f00b204e9800998ecf8427e" || rec.S3.Object.VersionID != "v-123" || rec.S3.Object.Sequencer == "" {
		t.Fatalf("unexpected s3 object entity: %+v", rec.S3.Object)
	}

	// Verify in-memory recent deliveries ring recorded the succeeded delivery.
	waitForCondition(t, 15*time.Second, func() bool {
		return len(disp.RecentDeliveries("ops-alerts")) == 1
	})
	deliveries := disp.RecentDeliveries("ops-alerts")
	if deliveries[0].Status != notifications.StatusSucceeded || deliveries[0].Attempts != 1 || deliveries[0].LastHTTPStatus != 200 || deliveries[0].Bucket != "media" || deliveries[0].ObjectKey != "uploads/hello world.png" {
		t.Fatalf("unexpected delivery record: %+v", deliveries[0])
	}

	// Verify Prometheus metrics output.
	var prom bytes.Buffer
	if err := reg.WritePrometheus(&prom); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	if !strings.Contains(prom.String(), `snowy_webhook_deliveries_total{status="succeeded"} 1`) {
		t.Fatalf("expected succeeded metric in:\n%s", prom.String())
	}
}

func TestDispatcherZeroSQLiteWritesIndependentDataVersion(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "dataversion.sqlite")
	rwDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("sql.Open rw: %v", err)
	}
	defer func() { _ = rwDB.Close() }()

	if _, err := rwDB.Exec(`
		CREATE TABLE webhooks (
			name TEXT PRIMARY KEY,
			url TEXT NOT NULL,
			encrypted_secret TEXT NOT NULL DEFAULT '',
			encrypted_auth_token TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1
		)
	`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := rwDB.Exec(`
		INSERT INTO webhooks (name, url, encrypted_secret, encrypted_auth_token, enabled)
		VALUES (?, ?, '', '', 1)
	`, "dv-hook", srv.URL+"/events"); err != nil {
		t.Fatalf("insert webhook: %v", err)
	}

	// Open an independent read-only connection to observe PRAGMA data_version across dispatch.
	observerDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?mode=ro")
	if err != nil {
		t.Fatalf("sql.Open observer: %v", err)
	}
	defer func() { _ = observerDB.Close() }()

	var versionBefore int64
	if err := observerDB.QueryRow("PRAGMA data_version").Scan(&versionBefore); err != nil {
		t.Fatalf("PRAGMA data_version before: %v", err)
	}

	// Wire the dispatcher against the RW SQLite DB so any accidental write would succeed and bump data_version.
	disp := notifications.NewDispatcher(notifications.Config{
		Client: newTestWebhookClient(15 * time.Second),
		Resolver: notifications.TargetResolverFunc(func(ctx context.Context, name string) (notifications.ResolvedTarget, bool, error) {
			var out notifications.ResolvedTarget
			var enabledInt int
			qErr := rwDB.QueryRowContext(ctx, `
				SELECT name, url, encrypted_secret, encrypted_auth_token, enabled
				FROM webhooks WHERE name = ?
			`, name).Scan(&out.Name, &out.URL, &out.EncryptedSecret, &out.EncryptedAuthToken, &enabledInt)
			if qErr == sql.ErrNoRows {
				return notifications.ResolvedTarget{}, false, nil
			}
			if qErr != nil {
				return notifications.ResolvedTarget{}, false, qErr
			}
			out.Enabled = enabledInt != 0
			return out, true, nil
		}),
		QueueSize:   64,
		Concurrency: 2,
		Backoffs:    []time.Duration{0, 10 * time.Millisecond},
	})

	bkt := storage.Bucket{
		Name:               "dv-bkt",
		NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "dv-hook", Events: []string{storage.EventObjectCreatedPut}}),
	}
	const count = 10
	for i := range count {
		disp.Emit(bkt, notifications.Event{
			EventName: storage.EmittedObjectCreatedPut,
			ObjectKey: fmt.Sprintf("k-%d.txt", i),
		})
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := disp.Close(drainCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := hits.Load(); got != count {
		t.Fatalf("delivered %d/%d events", got, count)
	}

	var versionAfter int64
	if err := observerDB.QueryRow("PRAGMA data_version").Scan(&versionAfter); err != nil {
		t.Fatalf("PRAGMA data_version after: %v", err)
	}
	if versionAfter != versionBefore {
		t.Fatalf("SQLite PRAGMA data_version changed during hot-path dispatch: before=%d after=%d (expected zero writes)", versionBefore, versionAfter)
	}
}

func TestDispatcherRetriesFastFailRedirectBlockTimeoutAndDrain(t *testing.T) {
	t.Parallel()
	t.Run("500 retry then succeed", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) < 3 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			Backoffs: []time.Duration{0, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond},
		})
		defer func() { _ = disp.Close(context.Background()) }()

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "t1", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})

		waitForCondition(t, 15*time.Second, func() bool {
			recs := disp.RecentDeliveries("t1")
			return len(recs) == 1 && recs[0].Status == notifications.StatusSucceeded
		})
		rec := disp.RecentDeliveries("t1")[0]
		if rec.Attempts != 3 || rec.LastHTTPStatus != http.StatusNoContent {
			t.Fatalf("got %+v, want attempts=3 status=204", rec)
		}
	})

	t.Run("408 Request Timeout retries then succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			Backoffs: []time.Duration{0, 10 * time.Millisecond, 10 * time.Millisecond},
		})
		defer func() { _ = disp.Close(context.Background()) }()

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "t408", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k408"})

		waitForCondition(t, 15*time.Second, func() bool {
			recs := disp.RecentDeliveries("t408")
			return len(recs) == 1 && recs[0].Status == notifications.StatusSucceeded
		})
		rec := disp.RecentDeliveries("t408")[0]
		if rec.Attempts != 2 || rec.LastHTTPStatus != http.StatusOK || attempts.Load() != 2 {
			t.Fatalf("408 should retry to success: rec=%+v attempts=%d", rec, attempts.Load())
		}
	})

	t.Run("429 respects Retry-After capped", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "600") // will be capped by MaxRetryAfter
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			Backoffs:      []time.Duration{0, 5 * time.Millisecond, 5 * time.Millisecond},
			MaxRetryAfter: 25 * time.Millisecond,
		})
		defer func() { _ = disp.Close(context.Background()) }()

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "t429", Events: []string{storage.EventObjectCreatedPut}}),
		}
		start := time.Now()
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})

		waitForCondition(t, 15*time.Second, func() bool {
			recs := disp.RecentDeliveries("t429")
			return len(recs) == 1 && recs[0].Status == notifications.StatusSucceeded
		})
		if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
			t.Fatalf("expected capped Retry-After delay (>=20ms), got %s", elapsed)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	t.Run("400 fast-fail single attempt", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			Backoffs: []time.Duration{0, 10 * time.Millisecond, 10 * time.Millisecond},
		})
		defer func() { _ = disp.Close(context.Background()) }()

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "t400", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})

		waitForCondition(t, 15*time.Second, func() bool {
			recs := disp.RecentDeliveries("t400")
			return len(recs) == 1 && recs[0].Status == notifications.StatusFailed
		})
		rec := disp.RecentDeliveries("t400")[0]
		if rec.Attempts != 1 || rec.LastHTTPStatus != http.StatusBadRequest || attempts.Load() != 1 {
			t.Fatalf("400 should fast-fail after 1 attempt: rec=%+v attempts=%d", rec, attempts.Load())
		}
	})

	t.Run("302 redirect blocked and fast-fails", func(t *testing.T) {
		var redirectDestHits atomic.Int32
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirectDestHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer dest.Close()

		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			http.Redirect(w, r, dest.URL+"/secret", http.StatusFound)
		}))
		defer srv.Close()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			Backoffs: []time.Duration{0, 10 * time.Millisecond, 10 * time.Millisecond},
		})
		defer func() { _ = disp.Close(context.Background()) }()

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "t302", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})

		waitForCondition(t, 15*time.Second, func() bool {
			recs := disp.RecentDeliveries("t302")
			return len(recs) == 1 && recs[0].Status == notifications.StatusFailed
		})
		rec := disp.RecentDeliveries("t302")[0]
		if rec.Attempts != 1 || rec.LastHTTPStatus != http.StatusFound || redirectDestHits.Load() != 0 {
			t.Fatalf("302 redirect must be blocked & fast-fail: rec=%+v destHits=%d", rec, redirectDestHits.Load())
		}
	})

	t.Run("timeout retries then fails", func(t *testing.T) {
		var attempts atomic.Int32
		unblock := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			select {
			case <-unblock:
			case <-time.After(2 * time.Second):
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer func() {
			close(unblock)
			srv.Close()
		}()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(60 * time.Millisecond),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			Backoffs: []time.Duration{0, 10 * time.Millisecond, 10 * time.Millisecond},
		})
		defer func() { _ = disp.Close(context.Background()) }()

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "tto", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})

		waitForCondition(t, 15*time.Second, func() bool {
			recs := disp.RecentDeliveries("tto")
			return len(recs) == 1 && recs[0].Status == notifications.StatusFailed
		})
		rec := disp.RecentDeliveries("tto")[0]
		if rec.Attempts != 3 || attempts.Load() != 3 {
			t.Fatalf("timeout should retry 3 attempts: rec=%+v attempts=%d", rec, attempts.Load())
		}
	})

	t.Run("disabled target skipped cleanly", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		reg := metrics.NewRegistry()
		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: false}, true, nil
			}),
			Metrics: reg,
		})

		bkt := storage.Bucket{
			Name:               "b1",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "disabled-t", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})
		_ = disp.Close(context.Background())

		if hits.Load() != 0 {
			t.Fatalf("disabled target received %d HTTP hits, want 0", hits.Load())
		}
		var prom bytes.Buffer
		_ = reg.WritePrometheus(&prom)
		if !strings.Contains(prom.String(), `snowy_webhook_deliveries_total{status="skipped"} 1`) {
			t.Fatalf("expected skipped metric, got:\n%s", prom.String())
		}
	})

	t.Run("graceful drain delivers all queued events and 100-entry ring bounds history", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			QueueSize:   256,
			Concurrency: 4,
			RecentSize:  100,
		})

		bkt := storage.Bucket{
			Name:               "ring-bkt",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "ring-t", Events: []string{storage.EventObjectCreatedPut}}),
		}
		const total = 115
		for i := range total {
			disp.Emit(bkt, notifications.Event{
				EventName: storage.EmittedObjectCreatedPut,
				ObjectKey: fmt.Sprintf("item-%03d", i),
			})
		}

		drainCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := disp.Close(drainCtx); err != nil {
			t.Fatalf("Close drain failed: %v", err)
		}
		if got := hits.Load(); got != total {
			t.Fatalf("graceful drain delivered %d/%d events", got, total)
		}
		recs := disp.RecentDeliveries("ring-t")
		if len(recs) != 100 {
			t.Fatalf("ring length = %d, want 100", len(recs))
		}
		disp.PruneTarget("ring-t")
		if len(disp.RecentDeliveries("ring-t")) != 0 {
			t.Fatal("expected empty ring after PruneTarget")
		}
	})

	t.Run("queue overflow drops without blocking and increments dropped metric", func(t *testing.T) {
		block := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-block
			w.WriteHeader(http.StatusOK)
		}))
		defer func() {
			close(block)
			srv.Close()
		}()

		reg := metrics.NewRegistry()
		disp := notifications.NewDispatcher(notifications.Config{
			Client: newTestWebhookClient(15 * time.Second),
			Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
				return notifications.ResolvedTarget{Name: name, URL: srv.URL, Enabled: true}, true, nil
			}),
			QueueSize:   1,
			Concurrency: 1,
			Metrics:     reg,
		})

		bkt := storage.Bucket{
			Name:               "full-bkt",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "full-t", Events: []string{storage.EventObjectCreatedPut}}),
		}
		for i := range 20 {
			disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: fmt.Sprintf("k-%d", i)})
		}

		var prom bytes.Buffer
		_ = reg.WritePrometheus(&prom)
		if strings.Contains(prom.String(), "snowy_webhook_dropped_total 0\n") {
			t.Fatalf("expected snowy_webhook_dropped_total > 0, got:\n%s", prom.String())
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_ = disp.Close(ctx)
	})

	t.Run("misconfigured dispatcher records failed delivery and metric", func(t *testing.T) {
		reg := metrics.NewRegistry()
		disp := notifications.NewDispatcher(notifications.Config{
			Client:  nil,
			Metrics: reg,
		})

		bkt := storage.Bucket{
			Name:               "misconfig-bkt",
			NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "misconfig-t", Events: []string{storage.EventObjectCreatedPut}}),
		}
		disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "k1"})
		if depth := disp.QueueDepth(); depth < 0 {
			t.Fatalf("QueueDepth() = %d, want >= 0", depth)
		}

		drainCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := disp.Close(drainCtx); err != nil {
			t.Fatalf("Close: %v", err)
		}

		recs := disp.RecentDeliveries("misconfig-t")
		if len(recs) != 1 || recs[0].Status != notifications.StatusFailed || recs[0].LastError == "" {
			t.Fatalf("expected failed delivery record for misconfigured dispatcher, got %+v", recs)
		}
		var prom bytes.Buffer
		_ = reg.WritePrometheus(&prom)
		if !strings.Contains(prom.String(), `snowy_webhook_deliveries_total{status="failed"} 1`) {
			t.Fatalf("expected failed delivery metric, got:\n%s", prom.String())
		}
	})
}

type syncBufWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncBufWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncBufWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestDispatcherFailureLogsAndHistoryNeverDiscloseDestinationURL(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_, closedPort, _ := net.SplitHostPort(closedAddr)
	_ = ln.Close()

	var logBuf syncBufWriter
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	client := newTestWebhookClient(2 * time.Second)
	defer client.CloseIdleConnections()

	disp := notifications.NewDispatcher(notifications.Config{
		Client: client,
		Resolver: notifications.TargetResolverFunc(func(_ context.Context, name string) (notifications.ResolvedTarget, bool, error) {
			return notifications.ResolvedTarget{
				Name:    name,
				URL:     "http://" + closedAddr + "/secret-ingest/v2?api_key=never-leak-token",
				Enabled: true,
			}, true, nil
		}),
		Backoffs: []time.Duration{0},
		Logger:   logger,
	})
	defer func() { _ = disp.Close(context.Background()) }()

	bkt := storage.Bucket{
		Name:               "redact-bkt",
		NotificationConfig: encodeBucketNotif(t, storage.NotificationRule{TargetName: "secret-hook", Events: []string{storage.EventObjectCreatedPut}}),
	}
	disp.Emit(bkt, notifications.Event{EventName: storage.EmittedObjectCreatedPut, ObjectKey: "file.txt"})

	waitForCondition(t, 15*time.Second, func() bool {
		recs := disp.RecentDeliveries("secret-hook")
		return len(recs) == 1 && recs[0].Status == notifications.StatusFailed
	})
	waitForCondition(t, 15*time.Second, func() bool {
		return strings.Contains(logBuf.String(), "bucket event notification delivery failed")
	})

	rec := disp.RecentDeliveries("secret-hook")[0]
	if !strings.Contains(strings.ToLower(rec.LastError), "connection refused") {
		t.Fatalf("expected connection refused reason in LastError, got %q", rec.LastError)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "bucket event notification delivery failed") {
		t.Fatalf("expected failure warning in logs, got %q", logs)
	}

	for _, forbidden := range []string{"127.0.0.1", closedPort, "/secret-ingest/v2", "never-leak-token", "http://"} {
		if strings.Contains(rec.LastError, forbidden) {
			t.Fatalf("delivery history LastError disclosed %q: %q", forbidden, rec.LastError)
		}
		if strings.Contains(logs, forbidden) {
			t.Fatalf("failure log disclosed %q: %s", forbidden, logs)
		}
	}
}
