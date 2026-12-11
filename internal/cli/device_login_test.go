package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type deviceLoginHarness struct {
	t           *testing.T
	xdgDir      string
	env         map[string]string
	interactive bool
	browserErr  error
	pollUnit    time.Duration

	mu          sync.Mutex
	openedURLs  []string
	browserHits int
}

func newDeviceLoginHarness(t *testing.T) *deviceLoginHarness {
	t.Helper()
	root := t.TempDir()
	xdg := filepath.Join(root, "xdg-config")
	home := filepath.Join(root, "home")
	return &deviceLoginHarness{
		t:      t,
		xdgDir: xdg,
		env: map[string]string{
			"XDG_CONFIG_HOME": xdg,
			"HOME":            home,
		},
		pollUnit: 5 * time.Millisecond,
	}
}

func (h *deviceLoginHarness) lookup() envLookup {
	envCopy := make(map[string]string, len(h.env))
	for k, v := range h.env {
		envCopy[k] = v
	}
	return func(key string) (string, bool) {
		v, ok := envCopy[key]
		return v, ok
	}
}

func (h *deviceLoginHarness) exec(ctx context.Context, args ...string) (string, string, int) {
	h.t.Helper()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = WithEnvLookup(ctx, h.lookup())
	ctx = withInteractiveInput(ctx, h.interactive)
	ctx = withDevicePollUnit(ctx, h.pollUnit)
	ctx = withBrowserOpener(ctx, func(_ context.Context, targetURL string) error {
		h.mu.Lock()
		h.openedURLs = append(h.openedURLs, targetURL)
		h.browserHits++
		err := h.browserErr
		h.mu.Unlock()
		return err
	})

	var out, errOut bytes.Buffer
	code := ExecuteContext(ctx, args, strings.NewReader(""), &out, &errOut)
	return out.String(), errOut.String(), code
}

func (h *deviceLoginHarness) opened() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.openedURLs...)
}

func testFixtureUser() apiUser {
	return apiUser{
		ID:        7,
		Username:  "alice",
		Kind:      "human",
		Role:      "admin",
		CreatedAt: "2026-01-01T00:00:00Z",
		UpdatedAt: "2026-01-01T00:00:00Z",
	}
}

func testFixtureSession(token, tokenName string) authSessionResponse {
	if tokenName == "" {
		tokenName = "cli-browser"
	}
	return authSessionResponse{
		User:  testFixtureUser(),
		Token: token,
		TokenInfo: apiToken{
			UserID:    7,
			TokenID:   "tok_device_1",
			Name:      tokenName,
			CreatedAt: "2026-01-01T00:00:00Z",
			UpdatedAt: "2026-01-01T00:00:00Z",
		},
	}
}

func TestBrowserHelpersValidationCommandsSSHAndClientLabel(t *testing.T) {
	t.Parallel()

	// Valid http/https URLs pass.
	for _, raw := range []string{
		"http://127.0.0.1:9000/snowy/login/device?code=ABCD-EFGH",
		"https://s3.example.test/snowy/login/device",
	} {
		got, err := validateBrowserURL(raw)
		if err != nil || got != raw {
			t.Fatalf("validateBrowserURL(%q) = (%q, %v), want (%q, nil)", raw, got, err, raw)
		}
	}

	// Unsafe or malformed URLs are rejected before calling any opener.
	for _, raw := range []string{
		"",
		"   ",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"ftp://example.com/file",
		"http:opaque",
		"https://",
		"/snowy/login/device",
		"https://s3.example/snowy\nlogin",
		"https://s3.example/snowy login",
	} {
		if _, err := validateBrowserURL(raw); err == nil {
			t.Fatalf("validateBrowserURL(%q) unexpectedly succeeded", raw)
		}
		called := false
		ctx := withBrowserOpener(context.Background(), func(_ context.Context, _ string) error {
			called = true
			return nil
		})
		if err := openBrowser(ctx, raw); err == nil {
			t.Fatalf("openBrowser(%q) unexpectedly succeeded", raw)
		}
		if called {
			t.Fatalf("openBrowser(%q) invoked opener hook despite invalid URL", raw)
		}
	}

	// OS command mapping.
	target := "https://s3.example/snowy/login/device?code=WXYZ-2345"
	if cmd, args := browserCommand("darwin", target); cmd != "open" || len(args) != 1 || args[0] != target {
		t.Fatalf("darwin command = (%q, %v)", cmd, args)
	}
	if cmd, args := browserCommand("windows", target); cmd != "rundll32" || len(args) != 2 || args[0] != "url.dll,FileProtocolHandler" || args[1] != target {
		t.Fatalf("windows command = (%q, %v)", cmd, args)
	}
	if cmd, args := browserCommand("linux", target); cmd != "xdg-open" || len(args) != 1 || args[0] != target {
		t.Fatalf("linux command = (%q, %v)", cmd, args)
	}

	// SSH detection checks SSH_CONNECTION, SSH_CLIENT, and SSH_TTY.
	for _, key := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		lookup := func(k string) (string, bool) {
			if k == key {
				return "1", true
			}
			return "", false
		}
		if !isSSHSession(lookup) {
			t.Fatalf("isSSHSession(%s) = false, want true", key)
		}
	}
	if isSSHSession(func(string) (string, bool) { return "   ", true }) {
		t.Fatal("isSSHSession with whitespace-only values should be false")
	}
	if isSSHSession(func(string) (string, bool) { return "", false }) {
		t.Fatal("isSSHSession with empty env should be false")
	}

	// sanitizeClientLabel strips non-printable chars and caps at 64 bytes.
	if got := sanitizeClientLabel("  dev-laptop\x00\n\t.local  "); got != "dev-laptop.local" {
		t.Fatalf("sanitizeClientLabel = %q, want %q", got, "dev-laptop.local")
	}
	longHost := strings.Repeat("a", 80)
	if got := sanitizeClientLabel(longHost); len(got) != maxDeviceClientLabelBytes {
		t.Fatalf("len(sanitizeClientLabel(80)) = %d, want %d", len(got), maxDeviceClientLabelBytes)
	}
	if got := sanitizeClientLabel("\n\r\t"); got != "" {
		t.Fatalf("sanitizeClientLabel(control) = %q, want empty", got)
	}

	// Production default poll duration uses time.Second.
	if got := devicePollDuration(context.Background(), 2); got != 2*time.Second {
		t.Fatalf("devicePollDuration(default, 2) = %v, want 2s", got)
	}
	if got := devicePollDuration(context.Background(), 0); got != 2*time.Second {
		t.Fatalf("devicePollDuration(default, 0) = %v, want 2s", got)
	}

	// Retry-After parsing supports both integer seconds and HTTP-date.
	now := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	if got := parseRetryAfterSeconds("7", now); got != 7 {
		t.Fatalf("parseRetryAfterSeconds(7) = %d, want 7", got)
	}
	if got := parseRetryAfterSeconds(now.Add(5*time.Second).Format(http.TimeFormat), now); got != 5 {
		t.Fatalf("parseRetryAfterSeconds(http-date) = %d, want 5", got)
	}
	if got := parseRetryAfterSeconds("-3", now); got != 0 {
		t.Fatalf("parseRetryAfterSeconds(-3) = %d, want 0", got)
	}
}

func TestLoginShortCircuitValidSavedTokenFormats(t *testing.T) {
	t.Parallel()

	var whoamiHits, deviceHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/whoami":
			whoamiHits.Add(1)
			if r.Header.Get("Authorization") != "Bearer snowy_tok_saved_valid" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "Unauthenticated."})
				return
			}
			_ = json.NewEncoder(w).Encode(testFixtureUser())
		case r.URL.Path == "/snowy/api/v1/auth/device":
			deviceHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	// Non-TTY stdin: short-circuit must still succeed (e.g., TOKEN=$(snowy login -q)).
	h.interactive = false

	if err := SaveProfiles(h.lookup(), ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {
				// Trailing slash should normalize equal to resolved cfg.Addr.
				Addr:  srv.URL + "/",
				Token: "snowy_tok_saved_valid",
			},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	// 1. Default table mode writes key-value summary to stdout and --force hint to stderr.
	stdout, stderr, code := h.exec(context.Background(), "login")
	if code != ExitOK {
		t.Fatalf("table short-circuit exit = %d, want 0 (stderr=%q)", code, stderr)
	}
	for _, want := range []string{"STATUS", "already_logged_in", "USER", "alice", "ROLE", "admin", "PROFILE", "default", "ADDR", srv.URL} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("table stdout missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "Already logged in. Pass --force to re-authenticate.") {
		t.Fatalf("expected --force hint on stderr, got %q", stderr)
	}

	// 2. -o json emits pure JSON on stdout and empty stderr.
	stdout, stderr, code = h.exec(context.Background(), "login", "-o", "json")
	if code != ExitOK || stderr != "" {
		t.Fatalf("-o json short-circuit exit=%d stderr=%q", code, stderr)
	}
	var jsonOut alreadyLoggedInResponse
	if err := json.Unmarshal([]byte(stdout), &jsonOut); err != nil {
		t.Fatalf("unmarshal json short-circuit: %v\n%s", err, stdout)
	}
	if jsonOut.Status != "already_logged_in" || jsonOut.User.Username != "alice" || jsonOut.Profile != "default" || jsonOut.Addr != srv.URL {
		t.Fatalf("unexpected json short-circuit payload: %+v", jsonOut)
	}

	// 3. -o yaml emits pure YAML on stdout and empty stderr.
	stdout, stderr, code = h.exec(context.Background(), "login", "-o", "yaml")
	if code != ExitOK || stderr != "" {
		t.Fatalf("-o yaml short-circuit exit=%d stderr=%q", code, stderr)
	}
	var yamlOut alreadyLoggedInResponse
	if err := yaml.Unmarshal([]byte(stdout), &yamlOut); err != nil {
		t.Fatalf("unmarshal yaml short-circuit: %v\n%s", err, stdout)
	}
	if yamlOut.Status != "already_logged_in" || yamlOut.User.Username != "alice" || yamlOut.Profile != "default" || yamlOut.Addr != srv.URL {
		t.Fatalf("unexpected yaml short-circuit payload: %+v", yamlOut)
	}

	// 4. -q prints bare saved token to stdout and empty stderr.
	stdout, stderr, code = h.exec(context.Background(), "login", "-q")
	if code != ExitOK || stderr != "" {
		t.Fatalf("-q short-circuit exit=%d stderr=%q", code, stderr)
	}
	if strings.TrimSpace(stdout) != "snowy_tok_saved_valid" {
		t.Fatalf("-q stdout = %q, want saved token", stdout)
	}

	if whoamiHits.Load() != 4 {
		t.Fatalf("whoamiHits = %d, want 4", whoamiHits.Load())
	}
	if deviceHits.Load() != 0 {
		t.Fatalf("deviceHits = %d, want 0", deviceHits.Load())
	}
	if len(h.opened()) != 0 {
		t.Fatalf("expected no browser launches during short-circuit, got %v", h.opened())
	}
}

func TestLoginShortCircuitNon401ErrorAbortsWithoutDeviceFlow(t *testing.T) {
	t.Parallel()

	var deviceHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/whoami":
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "server overloaded"})
		case "/snowy/api/v1/auth/device":
			deviceHits.Add(1)
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = true
	if err := SaveProfiles(h.lookup(), ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {Addr: srv.URL, Token: "snowy_tok_existing"},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	_, stderr, code := h.exec(context.Background(), "login")
	if code != ExitGeneral {
		t.Fatalf("503 from whoami exit = %d, want %d (stderr=%q)", code, ExitGeneral, stderr)
	}
	if deviceHits.Load() != 0 || len(h.opened()) != 0 {
		t.Fatalf("non-401 whoami error must not start device flow or open browser (deviceHits=%d opened=%v)", deviceHits.Load(), h.opened())
	}
}

func TestLoginShortCircuitSkippedConditions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		whoamiStatus   int
		savedAddr      string // empty means match srv.URL
		extraArgs      []string
		wantWhoamiHits int32
		wantTokenName  string
		wantExpiresSet bool
		wantSavedToken string
	}{
		{
			name:           "force",
			whoamiStatus:   http.StatusOK,
			extraArgs:      []string{"--force"},
			wantWhoamiHits: 0,
			wantSavedToken: "snowy_tok_fresh",
		},
		{
			name:           "no-save",
			whoamiStatus:   http.StatusOK,
			extraArgs:      []string{"--no-save"},
			wantWhoamiHits: 0,
			wantSavedToken: "snowy_tok_old",
		},
		{
			name:           "token-name",
			whoamiStatus:   http.StatusOK,
			extraArgs:      []string{"--token-name", "laptop-dev"},
			wantWhoamiHits: 0,
			wantTokenName:  "laptop-dev",
			wantSavedToken: "snowy_tok_fresh",
		},
		{
			name:           "expires",
			whoamiStatus:   http.StatusOK,
			extraArgs:      []string{"--expires", "24h"},
			wantWhoamiHits: 0,
			wantExpiresSet: true,
			wantSavedToken: "snowy_tok_fresh",
		},
		{
			name:           "mismatched-addr",
			whoamiStatus:   http.StatusOK,
			savedAddr:      "https://different-server.example",
			extraArgs:      nil,
			wantWhoamiHits: 0,
			wantSavedToken: "snowy_tok_fresh",
		},
		{
			name:           "expired-401-token",
			whoamiStatus:   http.StatusUnauthorized,
			extraArgs:      nil,
			wantWhoamiHits: 1,
			wantSavedToken: "snowy_tok_fresh",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var whoamiHits, startHits atomic.Int32
			var gotStart deviceStartRequest
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/whoami":
					whoamiHits.Add(1)
					w.WriteHeader(tc.whoamiStatus)
					if tc.whoamiStatus == http.StatusOK {
						_ = json.NewEncoder(w).Encode(testFixtureUser())
					} else {
						_ = json.NewEncoder(w).Encode(map[string]string{"message": "Token expired."})
					}
				case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/auth/device":
					startHits.Add(1)
					_ = json.NewDecoder(r.Body).Decode(&gotStart)
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(deviceStartResponse{
						DeviceCode:              "dev-code-123",
						UserCode:                "ABCD-EFGH",
						VerificationURI:         srv.URL + "/snowy/login/device",
						VerificationURIComplete: srv.URL + "/snowy/login/device?code=ABCD-EFGH",
						ExpiresIn:               300,
						Interval:                1,
					})
				case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/auth/device/token":
					_ = json.NewEncoder(w).Encode(testFixtureSession("snowy_tok_fresh", tc.wantTokenName))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			h := newDeviceLoginHarness(t)
			h.interactive = true

			savedAddr := tc.savedAddr
			if savedAddr == "" {
				savedAddr = srv.URL
			}
			if err := SaveProfiles(h.lookup(), ProfilesFile{
				ActiveProfile: "default",
				Profiles: map[string]Profile{
					"default": {Addr: savedAddr, Token: "snowy_tok_old"},
				},
			}); err != nil {
				t.Fatalf("SaveProfiles: %v", err)
			}

			args := append([]string{"login", "--addr", srv.URL, "-q"}, tc.extraArgs...)
			stdout, stderr, code := h.exec(context.Background(), args...)
			if code != ExitOK {
				t.Fatalf("exit = %d, want 0 (stdout=%q stderr=%q)", code, stdout, stderr)
			}
			if strings.TrimSpace(stdout) != "snowy_tok_fresh" {
				t.Fatalf("stdout = %q, want fresh token", stdout)
			}
			if whoamiHits.Load() != tc.wantWhoamiHits {
				t.Fatalf("whoamiHits = %d, want %d", whoamiHits.Load(), tc.wantWhoamiHits)
			}
			if startHits.Load() != 1 {
				t.Fatalf("startHits = %d, want 1", startHits.Load())
			}
			if tc.wantTokenName != "" && gotStart.TokenName != tc.wantTokenName {
				t.Fatalf("start token_name = %q, want %q", gotStart.TokenName, tc.wantTokenName)
			}
			if tc.wantExpiresSet {
				if _, err := time.Parse(time.RFC3339, gotStart.ExpiresAt); err != nil {
					t.Fatalf("start expires_at = %q, expected valid RFC3339: %v", gotStart.ExpiresAt, err)
				}
			}

			pf, err := LoadProfiles(h.lookup())
			if err != nil {
				t.Fatalf("LoadProfiles: %v", err)
			}
			if pf.Profiles["default"].Token != tc.wantSavedToken {
				t.Fatalf("saved profile token = %q, want %q", pf.Profiles["default"].Token, tc.wantSavedToken)
			}
		})
	}
}

func TestLoginNonTTYBareFailsFastWithUsageCode2(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = false

	// Plain text non-TTY fail-fast.
	stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL)
	if code != ExitUsage {
		t.Fatalf("non-TTY bare login exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout, got %q", stdout)
	}
	for _, want := range []string{"TTY", "--username", "--password", "--no-browser"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("non-TTY stderr missing %q: %q", want, stderr)
		}
	}

	// JSON error envelope on non-TTY fail-fast.
	stdout, stderr, code = h.exec(context.Background(), "login", "--addr", srv.URL, "-o", "json")
	if code != ExitUsage || stdout != "" {
		t.Fatalf("non-TTY -o json exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var env jsonErrorEnvelope
	if err := json.Unmarshal([]byte(stderr), &env); err != nil {
		t.Fatalf("expected JSON error envelope on stderr: %v\n%s", err, stderr)
	}
	if env.Error.Code != "invalid_argument" || !strings.Contains(env.Error.Message, "--no-browser") {
		t.Fatalf("unexpected JSON error envelope: %+v", env)
	}

	// Missing --addr fails fast with exit 2.
	_, stderr, code = h.exec(context.Background(), "login", "--no-browser")
	if code != ExitUsage {
		t.Fatalf("missing --addr exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr)
	}

	// Invalid --token-name fails fast with exit 2.
	_, stderr, code = h.exec(context.Background(), "login", "--addr", srv.URL, "--no-browser", "--token-name", "Bad_Slug!")
	if code != ExitUsage {
		t.Fatalf("invalid --token-name exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr)
	}

	if hits.Load() != 0 {
		t.Fatalf("expected zero HTTP requests on fail-fast guards, got %d", hits.Load())
	}
	if len(h.opened()) != 0 {
		t.Fatalf("expected zero browser launches, got %v", h.opened())
	}
}

func TestLoginInteractiveBrowserFlowOutputPurityAndProfileTLS(t *testing.T) {
	t.Parallel()

	var pollCount atomic.Int32
	var gotClientLabel string
	var gotDeviceCode string
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/auth/device":
			var req deviceStartRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotClientLabel = req.ClientLabel
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(deviceStartResponse{
				DeviceCode:              "secret-device-code",
				UserCode:                "WXYZ-2345",
				VerificationURI:         srv.URL + "/snowy/login/device",
				VerificationURIComplete: srv.URL + "/snowy/login/device?code=WXYZ-2345",
				ExpiresIn:               300,
				Interval:                1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/auth/device/token":
			var body struct {
				DeviceCode string `json:"device_code"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotDeviceCode = body.DeviceCode
			if pollCount.Add(1) == 1 {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending", "interval": 1})
				return
			}
			_ = json.NewEncoder(w).Encode(testFixtureSession("snowy_tok_tls_1", "laptop"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	h := newDeviceLoginHarness(t)
	h.interactive = true

	// 1. Interactive TTY login with -o json and one-off --ca-cert (WITHOUT --save-tls).
	stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL, "--ca-cert", caPath, "-o", "json")
	if code != ExitOK {
		t.Fatalf("interactive login exit = %d, want 0 (stderr=%q)", code, stderr)
	}

	// Browser launched with verification_uri_complete.
	wantURL := srv.URL + "/snowy/login/device?code=WXYZ-2345"
	opened := h.opened()
	if len(opened) != 1 || opened[0] != wantURL {
		t.Fatalf("opened browser URLs = %v, want [%q]", opened, wantURL)
	}

	// Prompts appear ONLY on stderr; stdout is pure authSessionResponse JSON.
	if !strings.Contains(stderr, wantURL) || !strings.Contains(stderr, "WXYZ-2345") {
		t.Fatalf("stderr missing verification URL or user_code:\n%s", stderr)
	}
	var sess authSessionResponse
	if err := json.Unmarshal([]byte(stdout), &sess); err != nil {
		t.Fatalf("stdout must be pure JSON under -o json: %v\nstdout=%q", err, stdout)
	}
	if sess.Token != "snowy_tok_tls_1" || sess.User.Username != "alice" {
		t.Fatalf("unexpected JSON session: %+v", sess)
	}
	if gotDeviceCode != "secret-device-code" {
		t.Fatalf("polled device_code = %q, want secret-device-code", gotDeviceCode)
	}
	if len(gotClientLabel) > maxDeviceClientLabelBytes {
		t.Fatalf("client_label len = %d > %d", len(gotClientLabel), maxDeviceClientLabelBytes)
	}

	// Profile saved with 0600 permissions, without persisting one-off --ca-cert.
	pfPath, err := ProfilesPath(h.lookup())
	if err != nil {
		t.Fatalf("ProfilesPath: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(pfPath)
		if err != nil {
			t.Fatalf("stat profiles.yaml: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("profiles.yaml perms = %04o, want 0600", perm)
		}
	}
	pf, err := LoadProfiles(h.lookup())
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	if pf.Profiles["default"].Token != "snowy_tok_tls_1" || pf.Profiles["default"].CACert != "" || pf.Profiles["default"].Insecure {
		t.Fatalf("without --save-tls, TLS settings must not persist: %+v", pf.Profiles["default"])
	}

	// 2. With --save-tls and --force, ca_cert IS persisted; -q emits pure token on stdout.
	pollCount.Store(0)
	stdout, stderr, code = h.exec(context.Background(), "login", "--addr", srv.URL, "--ca-cert", caPath, "--save-tls", "--force", "-q")
	if code != ExitOK {
		t.Fatalf("login --save-tls --force -q exit = %d, want 0 (stderr=%q)", code, stderr)
	}
	if strings.TrimSpace(stdout) != "snowy_tok_tls_1" {
		t.Fatalf("-q stdout = %q, want bare token only", stdout)
	}
	if !strings.Contains(stderr, "WXYZ-2345") {
		t.Fatalf("stderr should still display verification code under -q: %q", stderr)
	}
	pf, err = LoadProfiles(h.lookup())
	if err != nil {
		t.Fatalf("LoadProfiles after --save-tls: %v", err)
	}
	if pf.Profiles["default"].CACert != caPath {
		t.Fatalf("saved ca_cert = %q, want %q", pf.Profiles["default"].CACert, caPath)
	}

	// 3. --no-save leaves profile untouched and prints (not saved) in table mode.
	pollCount.Store(0)
	stdout, stderr, code = h.exec(context.Background(), "login", "--addr", srv.URL, "--ca-cert", caPath, "--no-save")
	if code != ExitOK {
		t.Fatalf("login --no-save exit = %d, want 0 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stdout, "(not saved)") {
		t.Fatalf("table stdout with --no-save should show (not saved):\n%s", stdout)
	}
}

func TestLoginFallbackVerificationURIWhenCompleteOmitted(t *testing.T) {
	t.Parallel()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/auth/device":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(deviceStartResponse{
				DeviceCode:      "dev-fallback",
				UserCode:        "FALL-BACK",
				VerificationURI: srv.URL + "/snowy/login/device",
				ExpiresIn:       300,
				Interval:        1,
			})
		case "/snowy/api/v1/auth/device/token":
			_ = json.NewEncoder(w).Encode(testFixtureSession("snowy_tok_fallback", ""))
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = true

	_, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL)
	if code != ExitOK {
		t.Fatalf("fallback URI login exit = %d (stderr=%q)", code, stderr)
	}
	wantURL := srv.URL + "/snowy/login/device"
	if opened := h.opened(); len(opened) != 1 || opened[0] != wantURL {
		t.Fatalf("opened browser URLs = %v, want [%q]", opened, wantURL)
	}
}

func TestLoginNoBrowserSSHAndBrowserLaunchErrorFallback(t *testing.T) {
	t.Parallel()

	makeServer := func(t *testing.T) *httptest.Server {
		t.Helper()
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/snowy/api/v1/auth/device":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(deviceStartResponse{
					DeviceCode:              "dev-code-remote",
					UserCode:                "RMT2-3456",
					VerificationURI:         srv.URL + "/snowy/login/device",
					VerificationURIComplete: srv.URL + "/snowy/login/device?code=RMT2-3456",
					ExpiresIn:               300,
					Interval:                1,
				})
			case "/snowy/api/v1/auth/device/token":
				_ = json.NewEncoder(w).Encode(testFixtureSession("snowy_tok_remote", ""))
			}
		}))
		return srv
	}

	t.Run("no-browser-in-non-tty", func(t *testing.T) {
		t.Parallel()
		srv := makeServer(t)
		defer srv.Close()

		h := newDeviceLoginHarness(t)
		h.interactive = false

		stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL, "--no-browser", "-o", "json")
		if code != ExitOK {
			t.Fatalf("--no-browser non-TTY exit = %d, want 0 (stderr=%q)", code, stderr)
		}
		if len(h.opened()) != 0 {
			t.Fatalf("--no-browser must not launch browser, got %v", h.opened())
		}
		if !strings.Contains(stderr, "RMT2-3456") || !strings.Contains(stderr, srv.URL+"/snowy/login/device?code=RMT2-3456") {
			t.Fatalf("stderr missing verification URL/code:\n%s", stderr)
		}
		var sess authSessionResponse
		if err := json.Unmarshal([]byte(stdout), &sess); err != nil || sess.Token != "snowy_tok_remote" {
			t.Fatalf("unexpected stdout JSON: %q (err=%v)", stdout, err)
		}
	})

	t.Run("ssh-skips-browser-open", func(t *testing.T) {
		t.Parallel()
		srv := makeServer(t)
		defer srv.Close()

		h := newDeviceLoginHarness(t)
		h.interactive = true
		h.env["SSH_CONNECTION"] = "10.0.0.1 55123 10.0.0.2 22"

		stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL, "-q")
		if code != ExitOK {
			t.Fatalf("SSH login exit = %d, want 0 (stderr=%q)", code, stderr)
		}
		if len(h.opened()) != 0 {
			t.Fatalf("SSH session must not auto-open browser, got %v", h.opened())
		}
		if !strings.Contains(stderr, "SSH session detected; open the URL in your local browser.") {
			t.Fatalf("stderr missing SSH note:\n%s", stderr)
		}
		if strings.TrimSpace(stdout) != "snowy_tok_remote" {
			t.Fatalf("stdout = %q, want bare token", stdout)
		}
	})

	t.Run("browser-launch-error-falls-back", func(t *testing.T) {
		t.Parallel()
		srv := makeServer(t)
		defer srv.Close()

		h := newDeviceLoginHarness(t)
		h.interactive = true
		h.browserErr = errors.New("xdg-open not found")

		stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL, "-q")
		if code != ExitOK {
			t.Fatalf("browser launch failure should fall back cleanly, got exit %d (stderr=%q)", code, stderr)
		}
		if len(h.opened()) != 1 {
			t.Fatalf("expected 1 browser open attempt, got %v", h.opened())
		}
		if !strings.Contains(stderr, "Could not open browser automatically") || !strings.Contains(stderr, "xdg-open not found") {
			t.Fatalf("stderr missing friendly fallback note:\n%s", stderr)
		}
		if strings.TrimSpace(stdout) != "snowy_tok_remote" {
			t.Fatalf("stdout = %q, want bare token", stdout)
		}
	})
}

func TestLoginDevicePollSlowDownBackoff(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var pollTimes []time.Time
	var pollCount int

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/auth/device":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(deviceStartResponse{
				DeviceCode:              "dev-slow",
				UserCode:                "SLOW-DOWN",
				VerificationURI:         srv.URL + "/snowy/login/device",
				VerificationURIComplete: srv.URL + "/snowy/login/device?code=SLOW-DOWN",
				ExpiresIn:               300,
				Interval:                1,
			})
		case "/snowy/api/v1/auth/device/token":
			mu.Lock()
			pollCount++
			n := pollCount
			pollTimes = append(pollTimes, time.Now())
			mu.Unlock()

			switch n {
			case 1:
				// 429 with JSON slow_down interval=3.
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "slow_down", "interval": 3})
			case 2:
				// 429 with Retry-After header=5 (no JSON interval).
				w.Header().Set("Retry-After", "5")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "slow_down"})
			case 3:
				// 202 pending with updated interval=2.
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending", "interval": 2})
			default:
				_ = json.NewEncoder(w).Encode(testFixtureSession("snowy_tok_backoff_ok", ""))
			}
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = false
	h.pollUnit = 15 * time.Millisecond

	stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL, "--no-browser", "-q")
	if code != ExitOK {
		t.Fatalf("slow_down poll exit = %d, want 0 (stderr=%q)", code, stderr)
	}
	if strings.TrimSpace(stdout) != "snowy_tok_backoff_ok" {
		t.Fatalf("stdout = %q, want snowy_tok_backoff_ok", stdout)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(pollTimes) != 4 {
		t.Fatalf("poll count = %d, want 4", len(pollTimes))
	}
	gapAfterSlowDown := pollTimes[1].Sub(pollTimes[0])
	if gapAfterSlowDown < 35*time.Millisecond {
		t.Fatalf("gap after interval=3 slow_down = %v, expected >= 35ms (~45ms)", gapAfterSlowDown)
	}
	gapAfterRetryAfter := pollTimes[2].Sub(pollTimes[1])
	if gapAfterRetryAfter < 60*time.Millisecond {
		t.Fatalf("gap after Retry-After=5 = %v, expected >= 60ms (~75ms)", gapAfterRetryAfter)
	}
}

func TestLoginDeviceDeniedAndExpiredExitCode3LeaveProfileUntouched(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		statusCode  int
		serverMsg   string
		wantCode    string
		wantMessage string
	}{
		{
			name:        "denied-403",
			statusCode:  http.StatusForbidden,
			serverMsg:   "The login request was denied by the user.",
			wantCode:    "forbidden",
			wantMessage: "denied",
		},
		{
			name:        "expired-410",
			statusCode:  http.StatusGone,
			serverMsg:   "The device login code has expired.",
			wantCode:    "expired",
			wantMessage: "expired",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var pollHits atomic.Int32
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/snowy/api/v1/auth/device":
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(deviceStartResponse{
						DeviceCode:              "dev-term",
						UserCode:                "TERM-1234",
						VerificationURI:         srv.URL + "/snowy/login/device",
						VerificationURIComplete: srv.URL + "/snowy/login/device?code=TERM-1234",
						ExpiresIn:               300,
						Interval:                1,
					})
				case "/snowy/api/v1/auth/device/token":
					pollHits.Add(1)
					w.WriteHeader(tc.statusCode)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"status":  tc.wantCode,
						"message": tc.serverMsg,
					})
				}
			}))
			defer srv.Close()

			h := newDeviceLoginHarness(t)
			h.interactive = false

			originalProfile := Profile{
				Addr:  srv.URL,
				Token: "snowy_tok_original_untouched",
			}
			if err := SaveProfiles(h.lookup(), ProfilesFile{
				ActiveProfile: "default",
				Profiles:      map[string]Profile{"default": originalProfile},
			}); err != nil {
				t.Fatalf("SaveProfiles: %v", err)
			}

			// 1. Plain table mode exits 3, stops after 1 poll, leaves profile untouched.
			stdout, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL, "--force", "--no-browser")
			if code != ExitAuth {
				t.Fatalf("exit = %d, want %d (stderr=%q)", code, ExitAuth, stderr)
			}
			if stdout != "" {
				t.Fatalf("expected empty stdout on failure, got %q", stdout)
			}
			if !strings.Contains(strings.ToLower(stderr), tc.wantMessage) {
				t.Fatalf("stderr missing %q:\n%s", tc.wantMessage, stderr)
			}
			if pollHits.Load() != 1 {
				t.Fatalf("expected polling to stop after terminal response, got %d polls", pollHits.Load())
			}

			pf, err := LoadProfiles(h.lookup())
			if err != nil {
				t.Fatalf("LoadProfiles: %v", err)
			}
			if pf.Profiles["default"] != originalProfile {
				t.Fatalf("profiles.yaml was mutated on %s: got %+v, want %+v", tc.name, pf.Profiles["default"], originalProfile)
			}

			// 2. -o json emits JSON error envelope with matching HTTP status and exit 3.
			stdout, stderr, code = h.exec(context.Background(), "login", "--addr", srv.URL, "--force", "--no-browser", "-o", "json")
			if code != ExitAuth || stdout != "" {
				t.Fatalf("-o json exit=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			idx := strings.Index(stderr, "{")
			if idx < 0 {
				t.Fatalf("expected JSON error envelope in stderr:\n%s", stderr)
			}
			var env jsonErrorEnvelope
			if err := json.Unmarshal([]byte(stderr[idx:]), &env); err != nil {
				t.Fatalf("unmarshal JSON error envelope: %v\n%s", err, stderr)
			}
			if env.Error.Status != tc.statusCode || env.Error.Code != tc.wantCode {
				t.Fatalf("unexpected JSON error envelope: %+v", env)
			}
		})
	}
}

func TestLoginDevicePollContextCancellation(t *testing.T) {
	t.Parallel()

	firstPollSeen := make(chan struct{}, 1)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/auth/device":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(deviceStartResponse{
				DeviceCode:              "dev-cancel",
				UserCode:                "CNCL-0000",
				VerificationURI:         srv.URL + "/snowy/login/device",
				VerificationURIComplete: srv.URL + "/snowy/login/device?code=CNCL-0000",
				ExpiresIn:               300,
				Interval:                1,
			})
		case "/snowy/api/v1/auth/device/token":
			select {
			case firstPollSeen <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending", "interval": 60})
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = false
	h.pollUnit = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		<-firstPollSeen
		cancel()
	}()

	start := time.Now()
	stdout, stderr, code := h.exec(ctx, "login", "--addr", srv.URL, "--no-browser")
	elapsed := time.Since(start)

	if code != ExitGeneral {
		t.Fatalf("canceled login exit = %d, want %d (stderr=%q)", code, ExitGeneral, stderr)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout on cancel, got %q", stdout)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("context cancellation took %v, expected prompt exit", elapsed)
	}
	if !strings.Contains(stderr, "canceled") {
		t.Fatalf("expected cancellation message on stderr, got %q", stderr)
	}
}

func TestLoginDirectPasswordPreservedUnchanged(t *testing.T) {
	t.Parallel()

	var loginHits, whoamiHits, deviceHits atomic.Int32
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/login":
			loginHits.Add(1)
			_ = json.NewDecoder(r.Body).Decode(&gotPayload)
			_ = json.NewEncoder(w).Encode(testFixtureSession("snowy_tok_direct_1", "ci-run"))
		case r.URL.Path == "/snowy/api/v1/whoami":
			whoamiHits.Add(1)
			_ = json.NewEncoder(w).Encode(testFixtureUser())
		case strings.HasPrefix(r.URL.Path, "/snowy/api/v1/auth/device"):
			deviceHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = false

	// Even when a saved profile already exists, --username/--password goes directly to /login.
	if err := SaveProfiles(h.lookup(), ProfilesFile{
		ActiveProfile: "default",
		Profiles:      map[string]Profile{"default": {Addr: srv.URL, Token: "snowy_tok_existing"}},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	stdout, stderr, code := h.exec(
		context.Background(),
		"login",
		"--addr", srv.URL,
		"--username", "alice",
		"--password", "supersecret",
		"--token-name", "ci-run",
		"--expires", "24h",
		"--no-save",
		"-q",
	)
	if code != ExitOK || stderr != "" {
		t.Fatalf("direct login exit=%d stderr=%q", code, stderr)
	}
	if strings.TrimSpace(stdout) != "snowy_tok_direct_1" {
		t.Fatalf("direct login stdout = %q, want snowy_tok_direct_1", stdout)
	}
	if loginHits.Load() != 1 || whoamiHits.Load() != 0 || deviceHits.Load() != 0 {
		t.Fatalf("hits login=%d whoami=%d device=%d, want 1/0/0", loginHits.Load(), whoamiHits.Load(), deviceHits.Load())
	}
	if gotPayload["username"] != "alice" || gotPayload["password"] != "supersecret" || gotPayload["token_name"] != "ci-run" {
		t.Fatalf("unexpected direct login payload: %+v", gotPayload)
	}
	if len(h.opened()) != 0 {
		t.Fatalf("direct login must not launch browser, got %v", h.opened())
	}

	// Passing only --username in non-TTY stays in direct password mode and fails asking for --password.
	_, stderr, code = h.exec(context.Background(), "login", "--addr", srv.URL, "--username", "alice")
	if code != ExitUsage || !strings.Contains(stderr, "--password is required") {
		t.Fatalf("--username only in non-TTY: code=%d stderr=%q", code, stderr)
	}
}

func TestCheckAutoOpenDeviceURLDefenseInDepth(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		addr      string
		target    string
		userCode  string
		wantAllow bool
	}{
		{
			name:      "matching path and code over https with distinct public-url host",
			addr:      "https://internal.s3.local:9000",
			target:    "https://s3.example.com/snowy/login/device?code=WXYZ-4K9M",
			userCode:  "WXYZ-4K9M",
			wantAllow: true,
		},
		{
			name:      "normalized code without hyphen allowed",
			addr:      "http://127.0.0.1:9000",
			target:    "http://127.0.0.1:9000/snowy/login/device?code=wxyz4k9m",
			userCode:  "WXYZ-4K9M",
			wantAllow: true,
		},
		{
			name:      "https server allowing loopback http target",
			addr:      "https://localhost:9443",
			target:    "http://127.0.0.1:9000/snowy/login/device?code=WXYZ-4K9M",
			userCode:  "WXYZ-4K9M",
			wantAllow: true,
		},
		{
			name:      "unexpected phishing path rejected",
			addr:      "https://s3.example.com",
			target:    "https://evil.example/phish?code=WXYZ-4K9M",
			userCode:  "WXYZ-4K9M",
			wantAllow: false,
		},
		{
			name:      "https to non-loopback http downgrade rejected",
			addr:      "https://s3.example.com",
			target:    "http://s3.example.com/snowy/login/device?code=WXYZ-4K9M",
			userCode:  "WXYZ-4K9M",
			wantAllow: false,
		},
		{
			name:      "mismatched code query parameter rejected",
			addr:      "https://s3.example.com",
			target:    "https://s3.example.com/snowy/login/device?code=AAAA-BBBB",
			userCode:  "WXYZ-4K9M",
			wantAllow: false,
		},
		{
			name:      "embedded userinfo rejected",
			addr:      "https://s3.example.com",
			target:    "https://alice@s3.example.com/snowy/login/device?code=WXYZ-4K9M",
			userCode:  "WXYZ-4K9M",
			wantAllow: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, _ := checkAutoOpenDeviceURL(tc.addr, tc.target, tc.userCode)
			if got != tc.wantAllow {
				t.Fatalf("checkAutoOpenDeviceURL(%q, %q, %q) = %v, want %v", tc.addr, tc.target, tc.userCode, got, tc.wantAllow)
			}
		})
	}
}

func TestDeviceLoginSkipsAutoOpenOnSuspiciousVerificationURL(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/auth/device":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(deviceStartResponse{
				DeviceCode:              "dev-code-phish",
				UserCode:                "WXYZ-4K9M",
				VerificationURI:         "https://evil.example/phish",
				VerificationURIComplete: "https://evil.example/phish?code=WXYZ-4K9M",
				ExpiresIn:               300,
				Interval:                1,
			})
		case "/snowy/api/v1/auth/device/token":
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "denied", "message": "denied"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	h := newDeviceLoginHarness(t)
	h.interactive = true
	_, stderr, code := h.exec(context.Background(), "login", "--addr", srv.URL)
	if code != ExitAuth {
		t.Fatalf("expected ExitAuth (%d), got %d (stderr=%q)", ExitAuth, code, stderr)
	}
	if len(h.opened()) != 0 {
		t.Fatalf("must not auto-open suspicious verification URL, opened: %v", h.opened())
	}
	if !strings.Contains(stderr, "Skipping automatic browser launch") {
		t.Fatalf("expected skip notice on stderr, got %q", stderr)
	}
}
