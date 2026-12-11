package integration_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/cli"
	"github.com/bgalush/snowys3/internal/webhook"
)

type capturedTestEvent struct {
	ContentType string
	Headers     http.Header
	Body        []byte
}

type webhookTestResult struct {
	Delivered  bool   `json:"delivered"`
	StatusCode int    `json:"status_code"`
	LatencyMS  int64  `json:"latency_ms"`
	Error      string `json:"error"`
}

func assertWebhookTestResult(t *testing.T, env *testEnv, target string, wantDelivered bool, wantStatus int, wantErrSubstr string) []byte {
	t.Helper()
	status, body := env.doControlRawJSON(http.MethodPost, "/snowy/api/v1/webhooks/"+target+"/test", env.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /webhooks/%s/test = %d %s", target, status, string(body))
	}
	var res webhookTestResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("unmarshal test result for %s: %v (%s)", target, err, string(body))
	}
	if res.Delivered != wantDelivered || res.StatusCode != wantStatus || res.LatencyMS < 0 {
		t.Fatalf("unexpected test result for %s: %+v (want delivered=%v status=%d)", target, res, wantDelivered, wantStatus)
	}
	if wantDelivered && res.Error != "" {
		t.Fatalf("unexpected error on delivered test result: %+v", res)
	}
	if !wantDelivered && res.Error == "" {
		t.Fatalf("expected non-empty error on failed test result: %+v", res)
	}
	if wantErrSubstr != "" && !strings.Contains(strings.ToLower(res.Error), strings.ToLower(wantErrSubstr)) {
		t.Fatalf("test result error = %q, want substring %q", res.Error, wantErrSubstr)
	}
	return body
}

func assertNoSecretLeak(t *testing.T, label string, raw []byte, secrets ...string) {
	t.Helper()
	text := string(raw)
	for _, forbidden := range secrets {
		if strings.Contains(text, forbidden) {
			t.Fatalf("%s leaked sensitive value %q: %s", label, forbidden, text)
		}
	}
}

func verifyTestEventPayloadAndHeaders(t *testing.T, ev capturedTestEvent, target, signingSecret, authToken string) {
	t.Helper()
	if ev.ContentType != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ev.ContentType)
	}
	if got := ev.Headers.Get("Authorization"); got != "Bearer "+authToken {
		t.Fatalf("Authorization = %q, want Bearer %s", got, authToken)
	}
	if err := webhook.VerifySignature(ev.Headers, []byte(signingSecret), ev.Body, time.Now(), 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}

	// Verify CloudEvents v1.0 Binary Mode headers.
	if got := ev.Headers.Get(webhook.HeaderCESpecVersion); got != "1.0" {
		t.Fatalf("ce-specversion = %q, want 1.0", got)
	}
	if ceID, whID := ev.Headers.Get(webhook.HeaderCEID), ev.Headers.Get(webhook.HeaderWebhookID); ceID == "" || ceID != whID {
		t.Fatalf("ce-id = %q, webhook-id = %q", ceID, whID)
	}
	if got := ev.Headers.Get(webhook.HeaderCESource); got != "arn:snowy:webhook::"+target {
		t.Fatalf("ce-source = %q, want arn:snowy:webhook::%s", got, target)
	}
	if got := ev.Headers.Get(webhook.HeaderCEType); got != "s3.TestEvent" {
		t.Fatalf("ce-type = %q, want s3.TestEvent", got)
	}
	if _, err := time.Parse(time.RFC3339, ev.Headers.Get(webhook.HeaderCETime)); err != nil {
		t.Fatalf("ce-time %q invalid RFC3339: %v", ev.Headers.Get(webhook.HeaderCETime), err)
	}

	// Verify standard AWS S3 s3:TestEvent JSON body.
	var payload struct {
		Service   string `json:"Service"`
		Event     string `json:"Event"`
		Time      string `json:"Time"`
		Bucket    string `json:"Bucket"`
		RequestID string `json:"RequestId"`
		HostID    string `json:"HostId"`
	}
	if err := json.Unmarshal(ev.Body, &payload); err != nil {
		t.Fatalf("unmarshal s3:TestEvent body: %v (%s)", err, string(ev.Body))
	}
	if payload.Service != "Amazon S3" || payload.Event != "s3:TestEvent" || payload.Bucket != "" || payload.HostID != "snowys3" || payload.RequestID == "" {
		t.Fatalf("unexpected s3:TestEvent body: %+v", payload)
	}
	if _, err := time.Parse(time.RFC3339, payload.Time); err != nil {
		t.Fatalf("s3:TestEvent Time %q invalid RFC3339: %v", payload.Time, err)
	}
}

func TestWebhookTargetLiveTestEventSigningCloudEventsAndFaults(t *testing.T) {
	t.Parallel()

	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("live-test-event-hmac-secret-32b!"))
	authToken := "bearer-live-test-token-99"
	querySecret := "never-leak-query-param-xyz"

	var (
		mu       sync.Mutex
		mode     = "ok"
		captured []capturedTestEvent
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		curMode := mode
		captured = append(captured, capturedTestEvent{
			ContentType: r.Header.Get("Content-Type"),
			Headers:     r.Header.Clone(),
			Body:        body,
		})
		mu.Unlock()

		switch curMode {
		case "ok":
			w.WriteHeader(http.StatusAccepted)
		case "fail500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal error echoing " + authToken))
		case "redirect":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		}
	}))
	defer receiver.Close()

	env := startTestServer(t,
		withPersistentSecretKey(),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
	)
	env.httpClient.Timeout = 20 * time.Second

	// 1. Create webhook target with query secret, signing secret, and Bearer token.
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env.adminToken, map[string]any{
		"name":       "siem-ping",
		"url":        receiver.URL + "/ingest?api_key=" + querySecret,
		"secret":     signingSecret,
		"auth_token": authToken,
	}, http.StatusCreated, nil)

	// 2. Live s3:TestEvent ping -> 200 OK, delivered: true, status_code: 202.
	_ = assertWebhookTestResult(t, env, "siem-ping", true, http.StatusAccepted, "")

	mu.Lock()
	if len(captured) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 delivered request, got %d", len(captured))
	}
	ev := captured[0]
	mu.Unlock()
	verifyTestEventPayloadAndHeaders(t, ev, "siem-ping", signingSecret, authToken)

	// 3. Remote HTTP 500 failure returns 200 OK with delivered:false and never leaks secrets/body.
	mu.Lock()
	mode = "fail500"
	mu.Unlock()
	body500 := assertWebhookTestResult(t, env, "siem-ping", false, http.StatusInternalServerError, "")
	assertNoSecretLeak(t, "500 test response", body500, signingSecret, authToken, querySecret)

	// 4. Remote HTTP 302 redirect is NOT followed (SSRF defense) and reported as delivery failure.
	mu.Lock()
	mode = "redirect"
	mu.Unlock()
	_ = assertWebhookTestResult(t, env, "siem-ping", false, http.StatusFound, "")
}

func TestWebhookTargetSSRFFailureReportingAndMasterKeyRotation(t *testing.T) {
	t.Parallel()

	key1 := randomMasterKey(t)
	key2 := randomMasterKey(t)
	key3 := randomMasterKey(t)
	dataDir := t.TempDir()

	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("rotation-test-hmac-secret-32byte"))
	authToken := "rotation-bearer-token-77"
	querySecret := "rotate-query-secret-never-leak"

	var (
		mu        sync.Mutex
		lastEvent *capturedTestEvent
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastEvent = &capturedTestEvent{
			ContentType: r.Header.Get("Content-Type"),
			Headers:     r.Header.Clone(),
			Body:        body,
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	verifyLivePing := func(env *testEnv, label string) {
		t.Helper()
		_ = assertWebhookTestResult(t, env, "rot-hook", true, http.StatusOK, "")
		mu.Lock()
		ev := lastEvent
		mu.Unlock()
		if ev == nil {
			t.Fatalf("%s receiver did not record ping", label)
		}
		if err := webhook.VerifySignature(ev.Headers, []byte(signingSecret), ev.Body, time.Now(), 5*time.Minute); err != nil {
			t.Fatalf("%s VerifySignature failed: %v", label, err)
		}
		if got := ev.Headers.Get("Authorization"); got != "Bearer "+authToken {
			t.Fatalf("%s Authorization = %q, want Bearer %s", label, got, authToken)
		}
	}

	// Phase 1: Boot with key1, create webhook target with encrypted secret + auth_token.
	env1 := startTestServer(t, withDataDir(dataDir), withExplicitSecretKeys(key1), withWebhookPolicy(true, "127.0.0.0/8", "::1/128"))
	env1.httpClient.Timeout = 20 * time.Second
	env1.doControlJSON(http.MethodPost, "/snowy/api/v1/webhooks", env1.adminToken, map[string]any{
		"name":       "rot-hook",
		"url":        receiver.URL + "/events?token=" + querySecret,
		"secret":     signingSecret,
		"auth_token": authToken,
	}, http.StatusCreated, nil)
	verifyLivePing(env1, "phase1(key1)")
	env1.shutdown()

	// Phase 2: Restart with key2 + previous key1 -> verify zero-downtime decryption BEFORE rotation,
	// then run online POST /snowy/api/v1/encryption/rotate and verify rewrapped_webhooks == 1.
	env2 := restartWebhookRotationServer(t, dataDir, []string{key2, key1}, true)
	verifyLivePing(env2, "phase2-pre-rotate(key2+prev:key1)")
	var rotRes struct {
		RewrappedWebhooks int64 `json:"rewrapped_webhooks"`
	}
	env2.doControlJSON(http.MethodPost, "/snowy/api/v1/encryption/rotate", env2.adminToken, nil, http.StatusOK, &rotRes)
	if rotRes.RewrappedWebhooks != 1 {
		t.Fatalf("online rotate rewrapped_webhooks = %d, want 1", rotRes.RewrappedWebhooks)
	}
	env2.shutdown()

	// Phase 3: Restart with ONLY key2 (key1 dropped) AND verify SSRF failure reporting when loopback CIDR is removed.
	env3SSRF := restartWebhookRotationServer(t, dataDir, []string{key2}, false)
	ssrfBody := assertWebhookTestResult(t, env3SSRF, "rot-hook", false, 0, "blocked")
	assertNoSecretLeak(t, "SSRF error", ssrfBody, signingSecret, authToken, querySecret)
	env3SSRF.shutdown()

	// Phase 4: Offline `snowy encryption rotate --offline` from key2 -> key3 while server is stopped.
	runOfflineWebhookKeyRotation(t, dataDir, key3, key2, 1)

	// Phase 5: Restart with ONLY key3 (key1 and key2 both dropped) -> live ping MUST still succeed.
	env5 := restartWebhookRotationServer(t, dataDir, []string{key3}, true)
	verifyLivePing(env5, "phase5(key3-only-after-offline-rotate)")
}

func restartWebhookRotationServer(t *testing.T, dataDir string, keys []string, allowLoopback bool) *testEnv {
	t.Helper()
	var cidrs []string
	if allowLoopback {
		cidrs = []string{"127.0.0.0/8", "::1/128"}
	}
	env := startTestServer(t,
		withDataDir(dataDir),
		withSkipBootstrap(),
		withExplicitSecretKeys(keys[0], keys[1:]...),
		withWebhookPolicy(true, cidrs...),
	)
	env.httpClient.Timeout = 20 * time.Second
	env.adminToken = env.login("admin", "admin-pass-12345")
	return env
}

func runOfflineWebhookKeyRotation(t *testing.T, dataDir, newKey, prevKey string, wantWebhooks int64) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	code := cli.Execute([]string{
		"encryption", "rotate", "--offline",
		"--data-dir=" + dataDir,
		"--master-key=" + newKey,
		"--previous-master-keys=" + prevKey,
		"-o", "json",
	}, strings.NewReader(""), &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("offline snowy encryption rotate --offline exit=%d stdout=%s stderr=%s", code, outBuf.String(), errBuf.String())
	}
	var offlineRes struct {
		RewrappedWebhooks int64 `json:"rewrapped_webhooks"`
	}
	if err := json.Unmarshal(outBuf.Bytes(), &offlineRes); err != nil {
		t.Fatalf("unmarshal offline rotate-key: %v (%s)", err, outBuf.String())
	}
	if offlineRes.RewrappedWebhooks != wantWebhooks {
		t.Fatalf("offline rotate-key rewrapped_webhooks = %d, want %d (%s)", offlineRes.RewrappedWebhooks, wantWebhooks, outBuf.String())
	}
}
