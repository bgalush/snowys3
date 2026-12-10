package integration_test

import (
	"bytes"
	"crypto/rand"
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

func doControlPlaneJSON(t *testing.T, client *http.Client, method, url, token string, payload any) (int, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, bodyReader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, url, err)
	}
	return resp.StatusCode, data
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
	status, body := doControlPlaneJSON(t, env.httpClient, http.MethodPost, env.baseURL+"/snowy/api/v1/webhooks", env.adminToken, map[string]any{
		"name":       "siem-ping",
		"url":        receiver.URL + "/ingest?api_key=" + querySecret,
		"secret":     signingSecret,
		"auth_token": authToken,
	})
	if status != http.StatusCreated {
		t.Fatalf("POST /webhooks = %d %s", status, string(body))
	}

	// 2. Live s3:TestEvent ping -> 200 OK, delivered: true, status_code: 202.
	status, body = doControlPlaneJSON(t, env.httpClient, http.MethodPost, env.baseURL+"/snowy/api/v1/webhooks/siem-ping/test", env.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /webhooks/siem-ping/test = %d %s", status, string(body))
	}
	var testRes struct {
		Delivered  bool   `json:"delivered"`
		StatusCode int    `json:"status_code"`
		LatencyMS  int64  `json:"latency_ms"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(body, &testRes); err != nil {
		t.Fatalf("unmarshal test result: %v (%s)", err, string(body))
	}
	if !testRes.Delivered || testRes.StatusCode != http.StatusAccepted || testRes.Error != "" || testRes.LatencyMS < 0 {
		t.Fatalf("unexpected test result: %+v", testRes)
	}

	mu.Lock()
	if len(captured) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 delivered request, got %d", len(captured))
	}
	ev := captured[0]
	mu.Unlock()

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
	if ev.Headers.Get(webhook.HeaderCESpecVersion) != "1.0" {
		t.Fatalf("ce-specversion = %q, want 1.0", ev.Headers.Get(webhook.HeaderCESpecVersion))
	}
	if ev.Headers.Get(webhook.HeaderCEID) == "" || ev.Headers.Get(webhook.HeaderCEID) != ev.Headers.Get(webhook.HeaderWebhookID) {
		t.Fatalf("ce-id = %q, webhook-id = %q", ev.Headers.Get(webhook.HeaderCEID), ev.Headers.Get(webhook.HeaderWebhookID))
	}
	if ev.Headers.Get(webhook.HeaderCESource) != "arn:snowy:webhook::siem-ping" {
		t.Fatalf("ce-source = %q, want arn:snowy:webhook::siem-ping", ev.Headers.Get(webhook.HeaderCESource))
	}
	if ev.Headers.Get(webhook.HeaderCEType) != "s3.TestEvent" {
		t.Fatalf("ce-type = %q, want s3.TestEvent", ev.Headers.Get(webhook.HeaderCEType))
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

	// 3. Remote HTTP 500 failure returns 200 OK with delivered:false and never leaks secrets/body.
	mu.Lock()
	mode = "fail500"
	mu.Unlock()
	status, body = doControlPlaneJSON(t, env.httpClient, http.MethodPost, env.baseURL+"/snowy/api/v1/webhooks/siem-ping/test", env.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /test on 500 = %d %s", status, string(body))
	}
	if err := json.Unmarshal(body, &testRes); err != nil {
		t.Fatalf("unmarshal 500 test result: %v", err)
	}
	if testRes.Delivered || testRes.StatusCode != http.StatusInternalServerError || testRes.Error == "" {
		t.Fatalf("expected delivered=false status_code=500, got %+v", testRes)
	}
	for _, forbidden := range []string{signingSecret, authToken, querySecret} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("500 test response leaked sensitive value %q: %s", forbidden, string(body))
		}
	}

	// 4. Remote HTTP 302 redirect is NOT followed (SSRF defense) and reported as delivery failure.
	mu.Lock()
	mode = "redirect"
	mu.Unlock()
	status, body = doControlPlaneJSON(t, env.httpClient, http.MethodPost, env.baseURL+"/snowy/api/v1/webhooks/siem-ping/test", env.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("POST /test on 302 = %d %s", status, string(body))
	}
	if err := json.Unmarshal(body, &testRes); err != nil {
		t.Fatalf("unmarshal 302 test result: %v", err)
	}
	if testRes.Delivered || testRes.StatusCode != http.StatusFound || testRes.Error == "" {
		t.Fatalf("expected delivered=false status_code=302, got %+v", testRes)
	}
}

func TestWebhookTargetSSRFFailureReportingAndMasterKeyRotation(t *testing.T) {
	t.Parallel()

	key1 := randomIntegrationMasterKey(t)
	key2 := randomIntegrationMasterKey(t)
	key3 := randomIntegrationMasterKey(t)
	dataDir := t.TempDir()

	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("rotation-test-hmac-secret-32byte"))
	authToken := "rotation-bearer-token-77"
	querySecret := "rotate-query-secret-never-leak"

	var (
		mu        sync.Mutex
		lastEvent *capturedTestEvent
		recvCount int
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		recvCount++
		lastEvent = &capturedTestEvent{
			ContentType: r.Header.Get("Content-Type"),
			Headers:     r.Header.Clone(),
			Body:        body,
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	verifyLivePing := func(t *testing.T, env *testEnv, label string) {
		t.Helper()
		status, body := doControlPlaneJSON(t, env.httpClient, http.MethodPost, env.baseURL+"/snowy/api/v1/webhooks/rot-hook/test", env.adminToken, nil)
		if status != http.StatusOK {
			t.Fatalf("%s POST /test = %d %s", label, status, string(body))
		}
		var res struct {
			Delivered  bool   `json:"delivered"`
			StatusCode int    `json:"status_code"`
			Error      string `json:"error"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatalf("%s unmarshal test res: %v", label, err)
		}
		if !res.Delivered || res.StatusCode != http.StatusOK || res.Error != "" {
			t.Fatalf("%s test ping failed: %+v", label, res)
		}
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
	env1 := startTestServer(t,
		withDataDir(dataDir),
		withExplicitSecretKeys(key1),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
	)
	env1.httpClient.Timeout = 20 * time.Second

	status, body := doControlPlaneJSON(t, env1.httpClient, http.MethodPost, env1.baseURL+"/snowy/api/v1/webhooks", env1.adminToken, map[string]any{
		"name":       "rot-hook",
		"url":        receiver.URL + "/events?token=" + querySecret,
		"secret":     signingSecret,
		"auth_token": authToken,
	})
	if status != http.StatusCreated {
		t.Fatalf("phase 1 POST /webhooks = %d %s", status, string(body))
	}
	verifyLivePing(t, env1, "phase1(key1)")
	env1.shutdown()

	// Phase 2: Restart with key2 + previous key1 -> verify zero-downtime decryption BEFORE rotation,
	// then run online POST /snowy/api/v1/encryption/rotate and verify rewrapped_webhooks == 1.
	env2 := startTestServer(t,
		withDataDir(dataDir),
		withSkipBootstrap(),
		withExplicitSecretKeys(key2, key1),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
	)
	env2.httpClient.Timeout = 20 * time.Second
	env2.adminToken = env2.login("admin", "admin-pass-12345")

	verifyLivePing(t, env2, "phase2-pre-rotate(key2+prev:key1)")

	status, body = doControlPlaneJSON(t, env2.httpClient, http.MethodPost, env2.baseURL+"/snowy/api/v1/encryption/rotate", env2.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("online rotate = %d %s", status, string(body))
	}
	var rotRes struct {
		RewrappedWebhooks int64 `json:"rewrapped_webhooks"`
	}
	if err := json.Unmarshal(body, &rotRes); err != nil {
		t.Fatalf("unmarshal online rotate: %v (%s)", err, string(body))
	}
	if rotRes.RewrappedWebhooks != 1 {
		t.Fatalf("online rotate rewrapped_webhooks = %d, want 1 (%s)", rotRes.RewrappedWebhooks, string(body))
	}
	env2.shutdown()

	// Phase 3: Restart with ONLY key2 (key1 dropped) AND verify SSRF failure reporting when loopback CIDR is removed.
	env3SSRF := startTestServer(t,
		withDataDir(dataDir),
		withSkipBootstrap(),
		withExplicitSecretKeys(key2),
		withWebhookPolicy(true), // allow http, but NO 127.0.0.0/8 CIDR -> SSRF blocks dial!
	)
	env3SSRF.httpClient.Timeout = 20 * time.Second
	env3SSRF.adminToken = env3SSRF.login("admin", "admin-pass-12345")

	status, body = doControlPlaneJSON(t, env3SSRF.httpClient, http.MethodPost, env3SSRF.baseURL+"/snowy/api/v1/webhooks/rot-hook/test", env3SSRF.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("SSRF blocked POST /test = %d %s", status, string(body))
	}
	var ssrfRes struct {
		Delivered  bool   `json:"delivered"`
		StatusCode int    `json:"status_code"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(body, &ssrfRes); err != nil {
		t.Fatalf("unmarshal SSRF test res: %v", err)
	}
	if ssrfRes.Delivered || ssrfRes.StatusCode != 0 || !strings.Contains(strings.ToLower(ssrfRes.Error), "blocked") {
		t.Fatalf("expected SSRF blocked delivery failure, got %+v", ssrfRes)
	}
	for _, forbidden := range []string{signingSecret, authToken, querySecret} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("SSRF error leaked sensitive value %q: %s", forbidden, string(body))
		}
	}
	env3SSRF.shutdown()

	// Phase 4: Offline `snowy encryption rotate --offline` from key2 -> key3 while server is stopped!
	var outBuf, errBuf bytes.Buffer
	code := cli.Execute([]string{
		"encryption", "rotate", "--offline",
		"--data-dir=" + dataDir,
		"--master-key=" + key3,
		"--previous-master-keys=" + key2,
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
	if offlineRes.RewrappedWebhooks != 1 {
		t.Fatalf("offline rotate-key rewrapped_webhooks = %d, want 1 (%s)", offlineRes.RewrappedWebhooks, outBuf.String())
	}

	// Phase 5: Restart with ONLY key3 (key1 and key2 both dropped!) -> live ping MUST still succeed!
	env5 := startTestServer(t,
		withDataDir(dataDir),
		withSkipBootstrap(),
		withExplicitSecretKeys(key3),
		withWebhookPolicy(true, "127.0.0.0/8", "::1/128"),
	)
	env5.httpClient.Timeout = 20 * time.Second
	env5.adminToken = env5.login("admin", "admin-pass-12345")
	verifyLivePing(t, env5, "phase5(key3-only-after-offline-rotate)")
}

func randomIntegrationMasterKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(b)
}
