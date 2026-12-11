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

	// 2. Failed delivery (`delivered: false`, HTTP 500) exits non-zero while still rendering JSON result on stdout.
	res = execCLI(nil, "webhook", "test", "ops-hook", "-o", "json")
	var failRes apiWebhookTestResult
	if res.Code == 0 || json.Unmarshal([]byte(res.Stdout), &failRes) != nil || failRes.Delivered || failRes.StatusCode != http.StatusInternalServerError || failRes.Error == "" || !strings.Contains(res.Stderr, "webhook test delivery failed") {
		t.Fatalf("failed webhook test = (%+v, parsed=%+v)", res, failRes)
	}
}
