package cli

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/webhook"
	"github.com/bgalush/snowys3/tests"
)

func TestWebhookCLIFlagValidation(t *testing.T) {
	isolateHome(t)
	t.Setenv("SNOWY_ADDR", "http://127.0.0.1:9999")
	t.Setenv("SNOWY_TOKEN", "snowy_tok_dummy_secret")

	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"create missing url", []string{"webhook", "create", "ops"}, "--url is required"},
		{"create secret and secret-file conflict", []string{"webhook", "create", "ops", "--url=https://hooks.example.com/a", "--secret=abc", "--secret-file=/tmp/s"}, "--secret and --secret-file cannot be set together"},
		{"create auth-token and auth-token-file conflict", []string{"webhook", "create", "ops", "--url=https://hooks.example.com/a", "--auth-token=abc", "--auth-token-file=/tmp/t"}, "--auth-token and --auth-token-file cannot be set together"},
		{"create enabled and disabled conflict", []string{"webhook", "create", "ops", "--url=https://hooks.example.com/a", "--enabled", "--disabled"}, "--enabled and --disabled cannot be set together"},
		{"update no fields", []string{"webhook", "update", "ops"}, "at least one of"},
		{"update secret and clear-secret conflict", []string{"webhook", "update", "ops", "--secret=abc", "--clear-secret"}, "--clear-secret cannot be combined"},
		{"update auth-token and clear-auth-token conflict", []string{"webhook", "update", "ops", "--auth-token=abc", "--clear-auth-token"}, "--clear-auth-token cannot be combined"},
		{"update enabled and disabled conflict", []string{"webhook", "update", "ops", "--enabled", "--disabled"}, "--enabled and --disabled cannot be set together"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLI(nil, tc.args...)
			if res.Code == 0 || !strings.Contains(res.Stderr, tc.wantErr) {
				t.Fatalf("execCLI(%v) = (%d, %q), want non-zero with %q", tc.args, res.Code, res.Stderr, tc.wantErr)
			}
		})
	}
}

func TestWebhookTestCommandLiveDeliveryAndFailureExit(t *testing.T) {
	signingSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("cli-live-webhook-secret-32bytes!"))
	authToken := "cli-live-bearer-token-55"

	var (
		mu       sync.Mutex
		failNext bool
		gotHdrs  http.Header
		gotBody  []byte
		hitCount int
	)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		hitCount++
		gotHdrs = r.Header.Clone()
		gotBody = body
		shouldFail := failNext
		mu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	env := startLiveCLIEnv(t, tests.WithDev(true), tests.WithWebhooks([]string{"127.0.0.0/8", "::1/128"}, true))
	env.SetEnv(t)

	tmp := t.TempDir()
	secretFile := filepath.Join(tmp, "wh.secret")
	tokenFile := filepath.Join(tmp, "wh.token")
	_ = os.WriteFile(secretFile, []byte(signingSecret+"\n"), 0o600)
	_ = os.WriteFile(tokenFile, []byte(authToken+"\n"), 0o600)

	if res := execCLI(nil, "webhook", "create", "ops-hook", "--url="+receiver.URL+"/events", "--secret-file="+secretFile, "--auth-token-file="+tokenFile); res.Code != 0 {
		t.Fatalf("webhook create failed (%d): %s", res.Code, res.Stderr)
	}

	// 1. Live `snowy webhook test ops-hook -o json` signs with HMAC & sends Bearer token.
	res := execCLI(nil, "webhook", "test", "ops-hook", "-o", "json")
	var testRes apiWebhookTestResult
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &testRes) != nil || !testRes.Delivered || testRes.StatusCode != http.StatusOK || testRes.Error != "" {
		t.Fatalf("webhook test = (%+v, parsed=%+v)", res, testRes)
	}
	mu.Lock()
	hits, hdrs, body := hitCount, gotHdrs, gotBody
	failNext = true
	mu.Unlock()
	if hits != 1 || hdrs.Get("Authorization") != "Bearer "+authToken {
		t.Fatalf("hits=%d Authorization=%q", hits, hdrs.Get("Authorization"))
	}
	if err := webhook.VerifySignature(hdrs, []byte(signingSecret), body, time.Now(), 5*time.Minute); err != nil {
		t.Fatalf("VerifySignature failed: %v", err)
	}

	// 2. Failed delivery (`delivered: false`, HTTP 500) exits non-zero and emits a single
	// structured JSON error envelope on stderr with result details (empty stdout).
	res = execCLI(nil, "webhook", "test", "ops-hook", "-o", "json")
	var jsonErr struct {
		Error struct {
			Code    string               `json:"code"`
			Message string               `json:"message"`
			Details apiWebhookTestResult `json:"details"`
		} `json:"error"`
	}
	if res.Code == 0 || res.Stdout != "" || json.Unmarshal([]byte(res.Stderr), &jsonErr) != nil ||
		jsonErr.Error.Details.Delivered || jsonErr.Error.Details.StatusCode != http.StatusInternalServerError ||
		jsonErr.Error.Details.Error == "" || !strings.Contains(jsonErr.Error.Message, "webhook test delivery failed") {
		t.Fatalf("failed webhook test -o json = (%+v, parsed=%+v)", res, jsonErr)
	}

	// 3. Failed delivery under -o yaml emits a single valid YAML error envelope on stderr.
	res = execCLI(nil, "webhook", "test", "ops-hook", "-o", "yaml")
	var yamlErr struct {
		Error struct {
			Code    string               `yaml:"code"`
			Message string               `yaml:"message"`
			Details apiWebhookTestResult `yaml:"details"`
		} `yaml:"error"`
	}
	if res.Code == 0 || res.Stdout != "" || yaml.Unmarshal([]byte(res.Stderr), &yamlErr) != nil ||
		yamlErr.Error.Details.Delivered || yamlErr.Error.Details.StatusCode != http.StatusInternalServerError {
		t.Fatalf("failed webhook test -o yaml = (%+v, parsed=%+v)", res, yamlErr)
	}
}

func TestWebhookQuietHeadersDeliveriesDeleteAndSanitization(t *testing.T) {
	t.Parallel()

	rawURL := "https://hooks.example/\x1b[31mevil\x1b[0m"
	hasSec := true
	hasTok := false
	sample := apiWebhook{
		Name: "ops-hook", ARN: "arn:snowy:webhook::ops-hook", URL: &rawURL,
		Enabled: true, HasSecret: &hasSec, HasAuthToken: &hasTok,
		CreatedAt: "2026-06-01T00:00:00Z", UpdatedAt: "2026-06-01T00:00:00Z",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/webhooks":
			_ = json.NewEncoder(w).Encode(apiPage[apiWebhook]{Items: []apiWebhook{sample}})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/webhooks/ops-hook":
			_ = json.NewEncoder(w).Encode(sample)
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/webhooks":
			_ = json.NewEncoder(w).Encode(sample)
		case r.Method == http.MethodPatch && r.URL.Path == "/snowy/api/v1/webhooks/ops-hook":
			_ = json.NewEncoder(w).Encode(sample)
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/webhooks/ops-hook":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/webhooks/ops-hook/test":
			_ = json.NewEncoder(w).Encode(apiWebhookTestResult{Delivered: false, StatusCode: 500, Error: "bad\x1b[31merr\x1b[0m"})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/webhooks/ops-hook/deliveries":
			_ = json.NewEncoder(w).Encode(apiPage[apiWebhookDelivery]{Items: []apiWebhookDelivery{{
				DeliveryID: "del-1", Bucket: "docs", EventName: "s3:ObjectCreated:Put", ObjectKey: "a.txt",
				Status: "delivered", Attempts: 1, LastHTTPStatus: 200,
				CreatedAt: "2026-06-01T00:00:00Z", LastAttemptAt: "2026-06-01T00:00:01Z",
			}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	_, lookup := isolatedEnv(t)
	ctx := WithEnvLookup(t.Context(), lookup)
	base := []string{"--addr", srv.URL, "--token", "tok"}
	run := func(args ...string) cliResult {
		return execCLIWithCtx(ctx, nil, append(args, base...)...)
	}

	if res := run("webhook", "list"); res.Code != 0 || !strings.Contains(res.Stdout, "HAS_SECRET") || !strings.Contains(res.Stdout, "HAS_AUTH_TOKEN") || strings.Contains(res.Stdout, "\x1b") {
		t.Fatalf("webhook list = %+v", res)
	}
	if res := run("webhook", "create", "ops-hook", "--url", "https://hooks.example/a", "-q"); res.Code != 0 || strings.TrimSpace(res.Stdout) != "ops-hook" {
		t.Fatalf("webhook create -q = %+v", res)
	}
	if res := run("webhook", "get", "ops-hook", "-q"); res.Code != 0 || strings.TrimSpace(res.Stdout) != "ops-hook" {
		t.Fatalf("webhook get -q = %+v", res)
	}
	if res := run("webhook", "update", "ops-hook", "--disabled", "-q"); res.Code != 0 || res.Stdout != "" {
		t.Fatalf("webhook update -q = %+v", res)
	}
	res := run("webhook", "delete", "ops-hook", "-y", "-o", "json")
	var delObj map[string]any
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &delObj) != nil || delObj["deleted"] != true || delObj["name"] != "ops-hook" {
		t.Fatalf("webhook delete -o json = (%+v, %+v)", res, delObj)
	}
	if res := run("webhook", "deliveries", "ops-hook"); res.Code != 0 || !strings.Contains(res.Stdout, "CREATED") || !strings.Contains(res.Stdout, "2026-06-01T00:00:00Z") {
		t.Fatalf("webhook deliveries = %+v", res)
	}
	if res := run("webhook", "test", "ops-hook"); res.Code == 0 || strings.Contains(res.Stdout, "\x1b") || strings.Contains(res.Stderr, "\x1b") {
		t.Fatalf("webhook test must sanitize remote error escapes: %+v", res)
	}
}
