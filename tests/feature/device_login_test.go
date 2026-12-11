package feature_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/openapi"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

const wantWebAuthCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

var (
	csrfInputRe = regexp.MustCompile(`<input[^>]*name="_token"[^>]*value="([^"]+)"`)
	nextInputRe = regexp.MustCompile(`<input[^>]*name="next"[^>]*value="([^"]*)"`)
)

type deviceStartPayload struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func assertWebAuthSecurityHeaders(t *testing.T, hdr http.Header) {
	t.Helper()
	checks := map[string]string{
		"Cache-Control":           "no-store",
		"Pragma":                  "no-cache",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": wantWebAuthCSP,
	}
	for k, want := range checks {
		if got := hdr.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

func findSetCookie(hdr http.Header, name string) *http.Cookie {
	resp := &http.Response{Header: hdr}
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func extractHiddenInput(t *testing.T, htmlBody string, re *regexp.Regexp, label string) string {
	t.Helper()
	m := re.FindStringSubmatch(htmlBody)
	if len(m) < 2 {
		t.Fatalf("failed to extract %s from HTML:\n%s", label, htmlBody)
	}
	return m[1]
}

func TestWebLoginSessionCookieAttributesRegenerationAndLogout(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "web-alice"
	})

	// GET /snowy/login renders accessible form with CSRF token and strict security headers.
	getRes := client.Get("/snowy/login").
		AssertOK().
		AssertSeeHTML(`autocomplete="username"`).
		AssertSeeHTML(`autocomplete="current-password"`)
	assertWebAuthSecurityHeaders(t, getRes.Header)

	csrfToken := extractHiddenInput(t, getRes.Body, csrfInputRe, "_token")
	beforeCookie := findSetCookie(getRes.Header, "snowy_session")
	if beforeCookie == nil {
		t.Fatal("GET /snowy/login did not set snowy_session cookie")
	}
	if beforeCookie.Path != "/snowy" || !beforeCookie.HttpOnly || beforeCookie.SameSite != http.SameSiteLaxMode || beforeCookie.Secure {
		t.Fatalf("pre-login snowy_session cookie attrs = %+v, want Path=/snowy HttpOnly=true SameSite=Lax Secure=false", beforeCookie)
	}

	// POST /snowy/login using extracted _token (without relying on Sec-Fetch-Site: same-origin)
	// signs the user in, scopes cookie to /snowy, and regenerates the session ID.
	loginRes := client.WithoutRedirects().
		WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/snowy/login", url.Values{
			"_token":   {csrfToken},
			"username": {alice.Username},
			"password": {"password"},
			"next":     {"/snowy"},
		}).
		AssertFound().
		AssertHeader("Location", "/snowy").
		AssertAuthenticatedAs(&alice)
	assertWebAuthSecurityHeaders(t, loginRes.Header)

	afterCookie := findSetCookie(loginRes.Header, "snowy_session")
	if afterCookie == nil {
		t.Fatal("POST /snowy/login did not set snowy_session cookie")
	}
	if afterCookie.Path != "/snowy" || !afterCookie.HttpOnly || afterCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("post-login snowy_session cookie attrs = %+v, want Path=/snowy HttpOnly=true SameSite=Lax", afterCookie)
	}
	if afterCookie.Value == beforeCookie.Value {
		t.Fatal("expected snowy_session cookie to rotate/regenerate on login")
	}

	// Verify HTTPS request sets Secure=true via SecureAuto.
	httpsBrowser := client.NewBrowser()
	httpsReq := httptest.NewRequest(http.MethodGet, "https://localhost/snowy/login", nil)
	httpsRes := httpsBrowser.Do(httpsReq).AssertOK()
	httpsCookie := findSetCookie(httpsRes.Header, "snowy_session")
	if httpsCookie == nil || !httpsCookie.Secure || httpsCookie.Path != "/snowy" {
		t.Fatalf("HTTPS snowy_session cookie = %+v, want Path=/snowy Secure=true", httpsCookie)
	}

	// Authenticated user can access /snowy/login/device and sign out via POST /snowy/logout.
	devPage := client.Get("/snowy/login/device").AssertOK().AssertSee(alice.Username)
	logoutCSRF := extractHiddenInput(t, devPage.Body, csrfInputRe, "_token")

	logoutRes := client.WithoutRedirects().
		WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/snowy/logout", url.Values{
			"_token": {logoutCSRF},
			"next":   {"/snowy/login?next=%2Fsnowy%2Flogin%2Fdevice"},
		}).
		AssertFound().
		AssertHeader("Location", "/snowy/login?next=%2Fsnowy%2Flogin%2Fdevice").
		AssertGuest()
	assertWebAuthSecurityHeaders(t, logoutRes.Header)

	// Next browser request to /snowy/login/device redirects to /snowy/login.
	client.WithoutRedirects().Get("/snowy/login/device").
		AssertFound().
		AssertRedirectContains("/snowy/login")
}

func TestWebLoginRejectsServiceDisabledAndPasswordChangedUsers(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	svcUser := client.Create(factories.ServiceUser, func(u *models.User) {
		u.Username = "ci-bot"
	})
	disabledUser := client.Create(factories.DisabledUser, func(u *models.User) {
		u.Username = "disabled-human"
	})
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "session-alice"
	})
	bob := client.Create(factories.User, func(u *models.User) {
		u.Username = "session-bob"
	})

	// Service principal login fails with 401 Unauthorized without setting a session.
	client.NewBrowser().WithIP("198.51.100.11").Post("/snowy/login", url.Values{
		"username": {svcUser.Username},
		"password": {"password"},
	}).AssertUnauthorized().AssertGuest()

	// Disabled principal login fails with 401 Unauthorized without setting a session.
	client.NewBrowser().WithIP("198.51.100.12").Post("/snowy/login", url.Values{
		"username": {disabledUser.Username},
		"password": {"password"},
	}).AssertUnauthorized().AssertGuest()

	// Dual-key rate limiting is shared between web login and API login (5 failures -> 429).
	bruteIP := "198.51.100.55"
	for range 5 {
		client.NewBrowser().WithIP(bruteIP).Post("/snowy/login", url.Values{
			"username": {alice.Username},
			"password": {"wrong-password"},
		}).AssertUnauthorized()
	}
	client.NewBrowser().WithIP(bruteIP).Post("/snowy/login", url.Values{
		"username": {alice.Username},
		"password": {"password"},
	}).AssertTooManyRequests().AssertHeaderPresent("Retry-After")

	client.Travel(61 * time.Second)

	// Active human user signs in, then is disabled -> next request invalidates session & redirects.
	aliceBrowser := client.NewBrowser().WithIP("198.51.100.60")
	aliceBrowser.WithoutRedirects().Post("/snowy/login", url.Values{
		"username": {alice.Username},
		"password": {"password"},
	}).AssertFound().AssertAuthenticatedAs(&alice)
	aliceBrowser.Get("/snowy/login/device").AssertOK()

	now := client.Now()
	if _, err := db.Table("users").Where("id", "=", alice.ID).Update(client.Context(), db.Values{"disabled_at": now}); err != nil {
		t.Fatalf("disable alice: %v", err)
	}
	aliceBrowser.WithoutRedirects().Get("/snowy/login/device").
		AssertFound().
		AssertRedirectContains("/snowy/login").
		AssertGuest()

	// Active human user signs in, then password changes -> next request invalidates session & redirects.
	bobBrowser := client.NewBrowser().WithIP("198.51.100.61")
	bobBrowser.WithoutRedirects().Post("/snowy/login", url.Values{
		"username": {bob.Username},
		"password": {"password"},
	}).AssertFound().AssertAuthenticatedAs(&bob)
	bobBrowser.Get("/snowy/login/device").AssertOK()

	newHash, err := hash.Make(client.Context(), "BrandNewPassword123!")
	if err != nil {
		t.Fatalf("hash new password: %v", err)
	}
	if _, err := db.Table("users").Where("id", "=", bob.ID).Update(client.Context(), db.Values{"password": newHash}); err != nil {
		t.Fatalf("update bob password: %v", err)
	}
	bobBrowser.WithoutRedirects().Get("/snowy/login/device").
		AssertFound().
		AssertRedirectContains("/snowy/login").
		AssertGuest()
}

func TestWebLoginSecurityHeadersCSRFAndSafeRedirects(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "csrf-alice"
	})

	// Unsafe external, protocol-relative, backslash, and traversal `next` URLs fall back to /snowy.
	unsafeNexts := []string{
		"https://evil.example",
		"http://evil.example/snowy",
		"//evil.example/snowy",
		`/\evil.example`,
		`/snowy\@evil.example`,
		"/snowy/../../etc/passwd",
		"/snowyevil",
		"/other-bucket/object",
	}
	for _, rawNext := range unsafeNexts {
		res := client.NewBrowser().Get("/snowy/login?next=" + url.QueryEscape(rawNext)).AssertOK()
		assertWebAuthSecurityHeaders(t, res.Header)
		gotNext := extractHiddenInput(t, res.Body, nextInputRe, "next")
		if gotNext != "/snowy" {
			t.Errorf("GET /snowy/login?next=%q rendered next=%q, want /snowy", rawNext, gotNext)
		}
	}

	// Submitting an unsafe `next` in POST /snowy/login also redirects safely to /snowy.
	client.NewBrowser().WithoutRedirects().Post("/snowy/login", url.Values{
		"username": {alice.Username},
		"password": {"password"},
		"next":     {"https://evil.example/phish"},
	}).AssertFound().AssertHeader("Location", "/snowy")

	// Safe relative /snowy/login/device?code=... IS preserved.
	safeNext := "/snowy/login/device?code=WDJB-MJHT"
	safeGet := client.NewBrowser().Get("/snowy/login?next=" + url.QueryEscape(safeNext)).AssertOK()
	if got := extractHiddenInput(t, safeGet.Body, nextInputRe, "next"); got != safeNext {
		t.Fatalf("safe next = %q, want %q", got, safeNext)
	}

	// Missing or invalid CSRF token on POST /snowy/login, POST /snowy/login/device, and POST /snowy/logout -> 419.
	csrfLoginRes := client.NewBrowser().
		WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/snowy/login", url.Values{
			"username": {alice.Username},
			"password": {"password"},
		}).AssertStatus(419)
	assertWebAuthSecurityHeaders(t, csrfLoginRes.Header)

	signedIn := client.NewBrowser()
	signedIn.WithoutRedirects().Post("/snowy/login", url.Values{
		"username": {alice.Username},
		"password": {"password"},
	}).AssertFound()

	csrfDeviceRes := signedIn.
		WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/snowy/login/device", url.Values{
			"code":     {"WDJB-MJHT"},
			"decision": {"approve"},
		}).AssertStatus(419)
	assertWebAuthSecurityHeaders(t, csrfDeviceRes.Header)

	csrfLogoutRes := signedIn.
		WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/snowy/logout", nil).AssertStatus(419)
	assertWebAuthSecurityHeaders(t, csrfLogoutRes.Header)
}

func TestDeviceLoginReturningUserOneClickApprovalSingleUseAndOpenAPISchemas(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "returning-alice"
	})

	// Returning user already holds an active browser session.
	browser := client.NewBrowser()
	browser.WithoutRedirects().Post("/snowy/login", url.Values{
		"username": {alice.Username},
		"password": {"password"},
	}).AssertFound().AssertAuthenticatedAs(&alice)

	// Load OpenAPI spec to verify live device API responses conform to documented schemas.
	var spec map[string]any
	if err := json.Unmarshal(openapi.Render("1.0.0"), &spec); err != nil {
		t.Fatalf("unmarshal openapi: %v", err)
	}
	assertMatchesSpec := func(label, path, status, body string) {
		t.Helper()
		var parsed any
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("%s: decode JSON: %v (body=%s)", label, err, body)
		}
		schema := lookupResponseSchema(t, spec, path, "post", status)
		validateValueAgainstSchema(t, spec, schema, parsed, label)
	}

	// CLI initiates device flow with optional metadata.
	exp := client.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	startRes := client.PostJSON("/snowy/api/v1/auth/device", map[string]any{
		"token_name":   "laptop-browser",
		"expires_at":   exp,
		"client_label": "alice-mbp.local",
	}).AssertCreated().AssertHeader("Cache-Control", "no-store")
	assertMatchesSpec("POST /auth/device 201", "/snowy/api/v1/auth/device", "201", startRes.Body)

	started := startRes.JSON[deviceStartPayload]()
	if started.DeviceCode == "" || len(started.UserCode) != 9 || started.ExpiresIn != 300 || started.Interval != 2 {
		t.Fatalf("unexpected device start response: %+v", started)
	}
	if !strings.HasSuffix(started.VerificationURI, "/snowy/login/device") {
		t.Fatalf("verification_uri = %q", started.VerificationURI)
	}
	if !strings.Contains(started.VerificationURIComplete, "?code="+url.QueryEscape(started.UserCode)) {
		t.Fatalf("verification_uri_complete = %q", started.VerificationURIComplete)
	}

	// First poll before approval -> 202 Accepted pending.
	pendingRes := client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": started.DeviceCode,
	}).AssertAccepted().AssertJSONPath("status", "pending").AssertJSONPath("interval", 2)
	assertMatchesSpec("POST /auth/device/token 202", "/snowy/api/v1/auth/device/token", "202", pendingRes.Body)

	// Immediate second poll (< 2s) -> 429 slow_down with Retry-After header.
	slowRes := client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": started.DeviceCode,
	}).AssertTooManyRequests().AssertHeaderPresent("Retry-After").AssertJSONPath("status", "slow_down")
	assertMatchesSpec("POST /auth/device/token 429", "/snowy/api/v1/auth/device/token", "429", slowRes.Body)

	// Returning browser user visits verification link with lowercase/space variant (skips password prompt!).
	variant := strings.ToLower(strings.ReplaceAll(started.UserCode, "-", " "))
	confirmPage := browser.Get("/snowy/login/device?code=" + url.QueryEscape(variant)).
		AssertOK().
		AssertSee(started.UserCode).
		AssertSee(alice.Username).
		AssertSee("alice-mbp.local").
		AssertSee("laptop-browser").
		AssertSee("Approve").
		AssertSee("Deny")
	assertWebAuthSecurityHeaders(t, confirmPage.Header)

	confirmCSRF := extractHiddenInput(t, confirmPage.Body, csrfInputRe, "_token")

	// User clicks Approve with valid CSRF token -> 200 OK.
	approveRes := browser.
		WithHeader("Sec-Fetch-Site", "cross-site").
		Post("/snowy/login/device", url.Values{
			"_token":   {confirmCSRF},
			"code":     {started.UserCode},
			"decision": {"approve"},
		}).AssertOK().AssertSee("CLI Login Approved")
	assertWebAuthSecurityHeaders(t, approveRes.Header)

	// First CLI poll returns 200 OK with freshly minted Bearer token.
	pickupRes := client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": started.DeviceCode,
	}).
		AssertOK().
		AssertHeader("Cache-Control", "no-store").
		AssertJSONPath("user.username", alice.Username).
		AssertJSONPath("token_info.name", "laptop-browser").
		AssertJSONMissingPath("user.password").
		AssertJSONMissingPath("token_info.token_hash")
	assertMatchesSpec("POST /auth/device/token 200", "/snowy/api/v1/auth/device/token", "200", pickupRes.Body)

	login := pickupRes.JSON[actions.LoginResult]()
	tokenID, _, ok := actions.ParseBearerToken(login.Token)
	if !ok || tokenID != login.TokenInfo.TokenID {
		t.Fatalf("unexpected minted token %q / info %+v", login.Token, login.TokenInfo)
	}
	sum := sha256.Sum256([]byte(login.Token))
	client.AssertDatabaseHas("api_tokens", db.Values{
		"user_id":    alice.ID,
		"token_id":   tokenID,
		"name":       "laptop-browser",
		"token_hash": hex.EncodeToString(sum[:]),
	})

	// Minted token works against authenticated Control-Plane endpoints.
	client.WithToken(login.Token).GetJSON("/snowy/api/v1/whoami").
		AssertOK().
		AssertJSONPath("username", alice.Username)

	// Second CLI poll returns 410 Gone (single-use challenge wiped on pickup).
	secondPoll := client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": started.DeviceCode,
	}).AssertGone().AssertJSONPath("status", "expired")
	assertMatchesSpec("POST /auth/device/token 410", "/snowy/api/v1/auth/device/token", "410", secondPoll.Body)
}

func TestDeviceLoginDeniedExpiredDuplicateTokenNameValidationAndRateLimits(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()

	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "device-alice"
	})
	browser := client.NewBrowser()
	browser.WithoutRedirects().Post("/snowy/login", url.Values{
		"username": {alice.Username},
		"password": {"password"},
	}).AssertFound()

	// 1. Denied challenge -> CLI poll gets 403 Forbidden once, then 410 Gone, zero token minted.
	denyStart := client.PostBody("/snowy/api/v1/auth/device", "application/json", nil).
		AssertCreated().JSON[deviceStartPayload]()
	browser.Post("/snowy/login/device", url.Values{
		"code":     {denyStart.UserCode},
		"decision": {"deny"},
	}).AssertOK().AssertSee("CLI Login Denied")

	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": denyStart.DeviceCode,
	}).AssertForbidden().AssertJSONPath("status", "denied")

	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": denyStart.DeviceCode,
	}).AssertGone().AssertJSONPath("status", "expired")

	client.AssertDatabaseCount("api_tokens", 0)

	// 2. Duplicate token_name -> browser approval returns 409 Conflict without minting a duplicate.
	existing := client.PostJSON("/snowy/api/v1/login", map[string]any{
		"username":   alice.Username,
		"password":   "password",
		"token_name": "dup-cli",
	}).AssertOK().JSON[actions.LoginResult]()
	if existing.Token == "" {
		t.Fatal("expected initial login token")
	}

	dupStart := client.PostJSON("/snowy/api/v1/auth/device", map[string]any{
		"token_name": "dup-cli",
	}).AssertCreated().JSON[deviceStartPayload]()
	browser.Post("/snowy/login/device", url.Values{
		"code":     {dupStart.UserCode},
		"decision": {"approve"},
	}).AssertConflict().AssertSee("dup-cli")
	client.AssertDatabaseCount("api_tokens", 1)

	// Challenge remains resolvable (e.g. user can deny it cleanly).
	browser.Post("/snowy/login/device", url.Values{
		"code":     {dupStart.UserCode},
		"decision": {"deny"},
	}).AssertOK()

	// 3. Expired challenge -> 410 Gone on poll and 404 on browser lookup.
	expStart := client.PostJSON("/snowy/api/v1/auth/device", map[string]any{}).
		AssertCreated().JSON[deviceStartPayload]()
	client.Travel(6 * time.Minute)
	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": expStart.DeviceCode,
	}).AssertGone().AssertJSONPath("status", "expired")
	browser.Get("/snowy/login/device?code=" + url.QueryEscape(expStart.UserCode)).
		AssertNotFound().AssertSee("invalid or has expired")

	// Unknown device_code returns uniform 410 Gone.
	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": "totally-unknown-device-code",
	}).AssertGone().AssertJSONPath("status", "expired")

	// 4. Strict JSON & field validation.
	client.PostJSON("/snowy/api/v1/auth/device", map[string]any{"unknown": true}).AssertBadRequest()
	client.PostJSON("/snowy/api/v1/auth/device", map[string]any{"token_name": "Bad_Name"}).AssertUnprocessable().AssertInvalid("token_name")
	client.PostJSON("/snowy/api/v1/auth/device", map[string]any{"expires_at": client.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}).AssertUnprocessable().AssertInvalid("expires_at")
	client.PostJSON("/snowy/api/v1/auth/device", map[string]any{"client_label": strings.Repeat("x", 65)}).AssertUnprocessable().AssertInvalid("client_label")
	client.PostJSON("/snowy/api/v1/auth/device", map[string]any{"client_label": "bad\nlabel"}).AssertUnprocessable().AssertInvalid("client_label")

	client.PostBody("/snowy/api/v1/auth/device/token", "application/json", nil).AssertBadRequest()
	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{"device_code": "x", "extra": 1}).AssertBadRequest()
	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{"device_code": ""}).AssertUnprocessable().AssertInvalid("device_code")

	// 5. Rate limits: 20/min on POST /auth/device and 30/min on GET /snowy/login/device?code=...
	startIP := "198.51.100.70"
	for range 20 {
		client.WithIP(startIP).PostJSON("/snowy/api/v1/auth/device", map[string]any{}).AssertCreated()
	}
	client.WithIP(startIP).PostJSON("/snowy/api/v1/auth/device", map[string]any{}).
		AssertTooManyRequests().AssertHeaderPresent("Retry-After")

	lookupIP := "198.51.100.71"
	for range 30 {
		browser.WithIP(lookupIP).Get("/snowy/login/device?code=2222-3333").AssertNotFound()
	}
	browser.WithIP(lookupIP).Get("/snowy/login/device?code=2222-3333").
		AssertTooManyRequests().AssertHeaderPresent("Retry-After")
}

func TestDeviceLoginVerificationURITrustedProxyPublicURLAndHostIsolation(t *testing.T) {
	t.Parallel()

	// 1. Explicit --public-url always wins over trusted proxy headers AND untrusted spoofed headers.
	pubSrv := tests.StartServer(t,
		tests.WithPublicURL("https://s3.corp.example"),
		tests.WithTrustedProxies("127.0.0.1/8"),
		tests.WithAudit(snowycfg.AuditConfig{StdoutWriter: io.Discard}),
	)
	pubTrustedRec := doDeviceStartReq(t, pubSrv.Handler, "http://127.0.0.1/snowy/api/v1/auth/device", "127.0.0.1:4444", "s3.corp.example", map[string]string{
		"X-Forwarded-Proto": "http",
		"X-Forwarded-Host":  "localhost",
	})
	if pubTrustedRec.Code != http.StatusCreated {
		t.Fatalf("public-url trusted proxy start = %d %s", pubTrustedRec.Code, pubTrustedRec.Body.String())
	}
	var pubResp deviceStartPayload
	if err := json.Unmarshal(pubTrustedRec.Body.Bytes(), &pubResp); err != nil {
		t.Fatalf("decode public-url start: %v", err)
	}
	if pubResp.VerificationURI != "https://s3.corp.example/snowy/login/device" {
		t.Fatalf("verification_uri = %q, want https://s3.corp.example/snowy/login/device", pubResp.VerificationURI)
	}

	pubSpoofRec := doDeviceStartReq(t, pubSrv.Handler, "http://127.0.0.1/snowy/api/v1/auth/device", "198.51.100.88:4444", "s3.corp.example", map[string]string{
		"X-Forwarded-Proto": "http",
		"X-Forwarded-Host":  "spoofed.evil.example",
	})
	if pubSpoofRec.Code != http.StatusCreated {
		t.Fatalf("public-url untrusted spoof start = %d %s", pubSpoofRec.Code, pubSpoofRec.Body.String())
	}
	var pubSpoofResp deviceStartPayload
	if err := json.Unmarshal(pubSpoofRec.Body.Bytes(), &pubSpoofResp); err != nil {
		t.Fatalf("decode public-url spoof start: %v", err)
	}
	if pubSpoofResp.VerificationURI != "https://s3.corp.example/snowy/login/device" {
		t.Fatalf("spoofed verification_uri = %q, want https://s3.corp.example/snowy/login/device", pubSpoofResp.VerificationURI)
	}

	// 2. Trusted proxy without --public-url honors X-Forwarded-Proto/Host; untrusted peer is ignored.
	proxySrv := tests.StartServer(t,
		tests.WithTrustedProxies("127.0.0.1/8"),
		tests.WithAudit(snowycfg.AuditConfig{StdoutWriter: io.Discard}),
		tests.WithConfig(func(cfg *server.Config) {
			cfg.HTTP.AllowedHosts = []string{"proxy.example.com"}
			cfg.HTTP.S3Domain = "s3.example.com"
			cfg.HTTP.WebsiteDomain = "web.example.com"
			cfg.HTTP.WebsiteCustomDomains = []string{"docs.example.net"}
		}),
	)

	trustedRec := doDeviceStartReq(t, proxySrv.Handler, "http://localhost/snowy/api/v1/auth/device", "127.0.0.1:5555", "localhost", map[string]string{
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "proxy.example.com",
	})
	if trustedRec.Code != http.StatusCreated {
		t.Fatalf("trusted proxy start = %d %s", trustedRec.Code, trustedRec.Body.String())
	}
	var trustedResp deviceStartPayload
	if err := json.Unmarshal(trustedRec.Body.Bytes(), &trustedResp); err != nil {
		t.Fatalf("decode trusted proxy start: %v", err)
	}
	if trustedResp.VerificationURI != "https://proxy.example.com/snowy/login/device" {
		t.Fatalf("trusted proxy verification_uri = %q, want https://proxy.example.com/snowy/login/device", trustedResp.VerificationURI)
	}

	untrustedRec := doDeviceStartReq(t, proxySrv.Handler, "http://localhost/snowy/api/v1/auth/device", "198.51.100.99:5555", "localhost", map[string]string{
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "evil.example.com",
	})
	if untrustedRec.Code != http.StatusCreated {
		t.Fatalf("untrusted proxy start = %d %s", untrustedRec.Code, untrustedRec.Body.String())
	}
	var untrustedResp deviceStartPayload
	if err := json.Unmarshal(untrustedRec.Body.Bytes(), &untrustedResp); err != nil {
		t.Fatalf("decode untrusted proxy start: %v", err)
	}
	if untrustedResp.VerificationURI != "http://localhost/snowy/login/device" {
		t.Fatalf("untrusted proxy verification_uri = %q, want http://localhost/snowy/login/device", untrustedResp.VerificationURI)
	}

	// 3. Virtual-hosted S3 and Static Website domains MUST NEVER expose /snowy/login* pages.
	for _, host := range []string{"mybucket.s3.example.com", "mybucket.web.example.com", "docs.example.net"} {
		for _, targetPath := range []string{"/snowy/login", "/snowy/login/device"} {
			req := httptest.NewRequest(http.MethodGet, "http://"+host+targetPath, nil)
			req.Host = host
			rec := httptest.NewRecorder()
			proxySrv.Handler.ServeHTTP(rec, req)
			if strings.Contains(rec.Body.String(), "Sign in to SnowyS3") || strings.Contains(rec.Body.String(), "Authorize CLI") {
				t.Errorf("host %s path %s leaked Control-Plane login page (status=%d)", host, targetPath, rec.Code)
			}
			if rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "/snowy/login") {
				t.Errorf("host %s path %s redirected to Control-Plane login (%s)", host, targetPath, rec.Header().Get("Location"))
			}
		}
	}
}

func TestDeviceLoginStrictAuditHealthyAndFailClosedZeroSecretLeakage(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{name: "strict-device-file"}
	disp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelControl,
		Mode:  audit.ModeStrict,
		Sinks: []audit.Sink{sink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	t.Cleanup(func() { _ = disp.Close() })

	adminPassword := "StrictAuditPass-987654!"
	srv := tests.StartServer(t,
		tests.WithBootstrapAdmin("audit-admin", adminPassword),
		tests.WithAudit(snowycfg.AuditConfig{Dispatcher: disp}),
	)

	// 1. Healthy strict audit: full flow records control events with zero secret leakage & zero pending-poll spam.
	startRec := doDeviceStartReq(t, srv.Handler, "http://localhost/snowy/api/v1/auth/device", "127.0.0.1:4100", "localhost", nil)
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start device = %d %s", startRec.Code, startRec.Body.String())
	}
	var started deviceStartPayload
	if err := json.Unmarshal(startRec.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start: %v", err)
	}

	eventsBeforePending := len(sink.Events(t))

	// Pending 202 poll MUST NOT emit any audit record.
	pollPending := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/device/token", "", nil, map[string]any{
		"device_code": started.DeviceCode,
	})
	if pollPending.Code != http.StatusAccepted {
		t.Fatalf("pending poll = %d %s, want 202", pollPending.Code, pollPending.Body.String())
	}
	if got := len(sink.Events(t)); got != eventsBeforePending {
		t.Fatalf("pending 202 poll emitted %d audit events, want 0", got-eventsBeforePending)
	}

	// Browser GET /snowy/login -> POST /snowy/login (carry cookies + CSRF).
	getLogin := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login", nil, nil)
	if getLogin.Code != http.StatusOK {
		t.Fatalf("GET /snowy/login = %d", getLogin.Code)
	}
	jarCookies := (&http.Response{Header: getLogin.Header()}).Cookies()
	csrf := extractHiddenInput(t, getLogin.Body.String(), csrfInputRe, "_token")

	postLogin := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login", jarCookies, url.Values{
		"_token":   {csrf},
		"username": {"audit-admin"},
		"password": {adminPassword},
		"next":     {"/snowy/login/device?code=" + started.UserCode},
	})
	if postLogin.Code != http.StatusFound {
		t.Fatalf("POST /snowy/login = %d %s", postLogin.Code, postLogin.Body.String())
	}
	jarCookies = mergeCookies(jarCookies, (&http.Response{Header: postLogin.Header()}).Cookies())

	// Browser GET /snowy/login/device?code=... -> POST /snowy/login/device (approve).
	getConfirm := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login/device?code="+url.QueryEscape(started.UserCode), jarCookies, nil)
	if getConfirm.Code != http.StatusOK {
		t.Fatalf("GET /snowy/login/device = %d %s", getConfirm.Code, getConfirm.Body.String())
	}
	jarCookies = mergeCookies(jarCookies, (&http.Response{Header: getConfirm.Header()}).Cookies())
	confirmCSRF := extractHiddenInput(t, getConfirm.Body.String(), csrfInputRe, "_token")

	postApprove := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login/device", jarCookies, url.Values{
		"_token":   {confirmCSRF},
		"code":     {started.UserCode},
		"decision": {"approve"},
	})
	if postApprove.Code != http.StatusOK {
		t.Fatalf("POST /snowy/login/device approve = %d %s", postApprove.Code, postApprove.Body.String())
	}
	jarCookies = mergeCookies(jarCookies, (&http.Response{Header: postApprove.Header()}).Cookies())

	// CLI picks up token (200 OK).
	pickupRec := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/device/token", "", nil, map[string]any{
		"device_code": started.DeviceCode,
	})
	if pickupRec.Code != http.StatusOK {
		t.Fatalf("pickup poll = %d %s, want 200", pickupRec.Code, pickupRec.Body.String())
	}
	var loginRes actions.LoginResult
	if err := json.Unmarshal(pickupRec.Body.Bytes(), &loginRes); err != nil {
		t.Fatalf("decode pickup result: %v", err)
	}

	// Browser logout.
	getAfter := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login/device", jarCookies, nil)
	logoutCSRF := extractHiddenInput(t, getAfter.Body.String(), csrfInputRe, "_token")
	postLogout := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/logout", jarCookies, url.Values{
		"_token": {logoutCSRF},
	})
	if postLogout.Code != http.StatusFound {
		t.Fatalf("POST /snowy/logout = %d", postLogout.Code)
	}

	// Inspect recorded audit events and assert zero secret leakage.
	events := sink.Events(t)
	var sawStart, sawWebLogin, sawApprove, sawExchangeIntent, sawExchangeOutcome, sawWebLogout bool
	wantUID := strconv.FormatInt(loginRes.User.ID, 10)
	for _, ev := range events {
		switch {
		case ev.Action == "ControlPlane.StartDeviceLogin" && ev.Stage == audit.StageOutcome && ev.StatusCode == http.StatusCreated:
			sawStart = true
		case ev.Action == "ControlPlane.WebLogin" && ev.Stage == audit.StageOutcome && ev.Actor.AuthType == audit.AuthTypeSession && ev.Actor.UserID == wantUID:
			sawWebLogin = true
		case ev.Action == "ControlPlane.ApproveDeviceLogin" && ev.Stage == audit.StageOutcome && ev.Actor.AuthType == audit.AuthTypeSession && ev.ResourceType == "token" && ev.ResourceID == loginRes.TokenInfo.TokenID:
			sawApprove = true
		case ev.Action == "ControlPlane.ExchangeDeviceToken" && ev.Stage == audit.StageIntent && ev.ResourceType == "token" && ev.ResourceID == loginRes.TokenInfo.TokenID:
			sawExchangeIntent = true
		case ev.Action == "ControlPlane.ExchangeDeviceToken" && ev.Stage == audit.StageOutcome && ev.StatusCode == http.StatusOK && ev.Actor.UserID == wantUID && ev.ResourceType == "token" && ev.ResourceID == loginRes.TokenInfo.TokenID:
			sawExchangeOutcome = true
		case ev.Action == "ControlPlane.WebLogout" && ev.Stage == audit.StageOutcome && ev.Actor.AuthType == audit.AuthTypeSession && ev.Actor.UserID == wantUID:
			sawWebLogout = true
		}
	}
	if !sawStart || !sawWebLogin || !sawApprove || !sawExchangeIntent || !sawExchangeOutcome || !sawWebLogout {
		t.Fatalf("missing expected strict audit events: start=%v webLogin=%v approve=%v exIntent=%v exOutcome=%v webLogout=%v (events=%+v)",
			sawStart, sawWebLogin, sawApprove, sawExchangeIntent, sawExchangeOutcome, sawWebLogout, events)
	}

	rawAudit := sink.Raw()
	for label, secret := range map[string]string{
		"password":    adminPassword,
		"device_code": started.DeviceCode,
		"token":       loginRes.Token,
	} {
		if strings.Contains(rawAudit, secret) {
			t.Fatalf("audit log leaked raw %s!", label)
		}
	}

	// 2. Failing strict audit sink aborts pre-execution with 503 across login, start, approve, logout, and pickup!
	// First start & approve a challenge while healthy, then fail sink right before pickup.
	// Also prepare a second signed-in session to test fail-closed approve & logout.
	getLogin2 := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login", nil, nil)
	jar2 := (&http.Response{Header: getLogin2.Header()}).Cookies()
	csrf2 := extractHiddenInput(t, getLogin2.Body.String(), csrfInputRe, "_token")
	postLogin2 := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login", jar2, url.Values{
		"_token":   {csrf2},
		"username": {"audit-admin"},
		"password": {adminPassword},
	})
	if postLogin2.Code != http.StatusFound {
		t.Fatalf("second login = %d", postLogin2.Code)
	}
	jar2 = mergeCookies(jar2, (&http.Response{Header: postLogin2.Header()}).Cookies())

	startA := doDeviceStartReq(t, srv.Handler, "http://localhost/snowy/api/v1/auth/device", "127.0.0.1:4101", "localhost", nil)
	var chalA deviceStartPayload
	_ = json.Unmarshal(startA.Body.Bytes(), &chalA)
	getConfA := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login/device?code="+url.QueryEscape(chalA.UserCode), jar2, nil)
	jar2 = mergeCookies(jar2, (&http.Response{Header: getConfA.Header()}).Cookies())
	csrfConfA := extractHiddenInput(t, getConfA.Body.String(), csrfInputRe, "_token")
	if rec := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login/device", jar2, url.Values{
		"_token": {csrfConfA}, "code": {chalA.UserCode}, "decision": {"approve"},
	}); rec.Code != http.StatusOK {
		t.Fatalf("approve chalA = %d", rec.Code)
	}

	startB := doDeviceStartReq(t, srv.Handler, "http://localhost/snowy/api/v1/auth/device", "127.0.0.1:4102", "localhost", nil)
	var chalB deviceStartPayload
	_ = json.Unmarshal(startB.Body.Bytes(), &chalB)
	getConfB := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login/device?code="+url.QueryEscape(chalB.UserCode), jar2, nil)
	jar2 = mergeCookies(jar2, (&http.Response{Header: getConfB.Header()}).Cookies())
	csrfConfB := extractHiddenInput(t, getConfB.Body.String(), csrfInputRe, "_token")

	// Prepare guest login CSRF before failing sink.
	getGuest := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login", nil, nil)
	guestJar := (&http.Response{Header: getGuest.Header()}).Cookies()
	guestCSRF := extractHiddenInput(t, getGuest.Body.String(), csrfInputRe, "_token")

	// Break all audit sinks.
	sink.fail.Store(true)

	if rec := doDeviceStartReq(t, srv.Handler, "http://localhost/snowy/api/v1/auth/device", "127.0.0.1:4103", "localhost", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict fail-closed /auth/device = %d, want 503", rec.Code)
	}
	if rec := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login", guestJar, url.Values{
		"_token": {guestCSRF}, "username": {"audit-admin"}, "password": {adminPassword},
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict fail-closed POST /snowy/login = %d, want 503", rec.Code)
	}
	if rec := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login/device", jar2, url.Values{
		"_token": {csrfConfB}, "code": {chalB.UserCode}, "decision": {"approve"},
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict fail-closed approve = %d, want 503", rec.Code)
	}
	if rec := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/logout", jar2, url.Values{
		"_token": {csrfConfB},
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict fail-closed logout = %d, want 503", rec.Code)
	}
	// Pickup of already-approved chalA fails closed with 503 WITHOUT consuming the token!
	if rec := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/device/token", "", nil, map[string]any{
		"device_code": chalA.DeviceCode,
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("strict fail-closed pickup = %d, want 503", rec.Code)
	}

	// Recover sink: chalA can still be picked up once, and chalB was never approved!
	sink.fail.Store(false)
	if rec := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/device/token", "", nil, map[string]any{
		"device_code": chalA.DeviceCode,
	}); rec.Code != http.StatusOK {
		t.Fatalf("recovered pickup of chalA = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if rec := tests.DoServerJSON(t, srv.Handler, http.MethodPost, "/snowy/api/v1/auth/device/token", "", nil, map[string]any{
		"device_code": chalB.DeviceCode,
	}); rec.Code != http.StatusAccepted {
		t.Fatalf("unapproved chalB after fail-closed 503 = %d %s, want 202 pending", rec.Code, rec.Body.String())
	}
}

func TestDeviceLoginPostDecideRateLimitedBeforeAudit(t *testing.T) {
	t.Parallel()

	sink := &toggleAuditSink{name: "decide-limit-sink"}
	disp, err := audit.NewDispatcher(audit.Config{
		Level: audit.LevelControl,
		Mode:  audit.ModeStrict,
		Sinks: []audit.Sink{sink},
	})
	if err != nil {
		t.Fatalf("audit.NewDispatcher: %v", err)
	}
	t.Cleanup(func() { _ = disp.Close() })

	srv := tests.StartServer(t,
		tests.WithBootstrapAdmin("admin", "AdminPass123!"),
		tests.WithAudit(snowycfg.AuditConfig{Dispatcher: disp}),
	)

	getLogin := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login", nil, nil)
	jar := getLogin.Result().Cookies()
	csrf := extractHiddenInput(t, getLogin.Body.String(), csrfInputRe, "_token")
	postLogin := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login", jar, url.Values{
		"_token": {csrf}, "username": {"admin"}, "password": {"AdminPass123!"},
	})
	if postLogin.Code != http.StatusFound {
		t.Fatalf("POST /snowy/login = %d, want 302", postLogin.Code)
	}
	jar = mergeCookies(jar, postLogin.Result().Cookies())

	getDevice := doRawWebReq(srv.Handler, http.MethodGet, "http://localhost/snowy/login/device", jar, nil)
	jar = mergeCookies(jar, getDevice.Result().Cookies())
	csrfDevice := extractHiddenInput(t, getDevice.Body.String(), csrfInputRe, "_token")

	// Exceed POST /snowy/login/device 30/min limit; the 31st request must return 429 before hitting audit.
	for i := range 30 {
		rec := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login/device", jar, url.Values{
			"_token": {csrfDevice}, "code": {"AAAA-AAAA"}, "decision": {"deny"},
		})
		if rec.Code != http.StatusGone {
			t.Fatalf("attempt %d POST /snowy/login/device = %d, want 410", i+1, rec.Code)
		}
	}

	eventsBefore := len(sink.Events(t))

	rec31 := doRawWebReq(srv.Handler, http.MethodPost, "http://localhost/snowy/login/device", jar, url.Values{
		"_token": {csrfDevice}, "code": {"AAAA-AAAA"}, "decision": {"deny"},
	})
	if rec31.Code != http.StatusTooManyRequests {
		t.Fatalf("31st POST /snowy/login/device = %d, want 429", rec31.Code)
	}
	if rec31.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 POST /snowy/login/device")
	}
	assertWebAuthSecurityHeaders(t, rec31.Header())

	if eventsAfter := len(sink.Events(t)); eventsAfter != eventsBefore {
		t.Fatalf("throttled POST /snowy/login/device emitted %d audit events, want 0", eventsAfter-eventsBefore)
	}
}

func TestDeviceLoginExpiredTokenParametersTerminateChallengeImmediately(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	alice := client.Create(factories.User, func(u *models.User) {
		u.Username = "exp-alice"
	})

	// Sign Alice into browser session.
	loginGet := client.Get("/snowy/login")
	csrf := extractHiddenInput(t, loginGet.Body, csrfInputRe, "_token")
	client.Post("/snowy/login", url.Values{
		"_token":   {csrf},
		"username": {alice.Username},
		"password": {"password"},
	}).AssertRedirect("/snowy")

	// Start a device challenge whose requested expires_at is 1 minute in the future.
	expiresSoon := date.Now(client.Context()).Add(time.Minute).UTC().Format(time.RFC3339)
	startRes := client.PostJSON("/snowy/api/v1/auth/device", map[string]any{
		"expires_at": expiresSoon,
	}).AssertStatus(http.StatusCreated)
	var chal deviceStartPayload
	if err := json.Unmarshal([]byte(startRes.Body), &chal); err != nil {
		t.Fatalf("decode start response: %v", err)
	}

	confirmRes := client.Get("/snowy/login/device?code=" + url.QueryEscape(chal.UserCode)).AssertOK()
	csrfConfirm := extractHiddenInput(t, confirmRes.Body, csrfInputRe, "_token")

	// Advance Laravel's clock past requested expires_at while the in-memory device challenge is still alive.
	client.Travel(2 * time.Minute)

	approveRes := client.Post("/snowy/login/device", url.Values{
		"_token":   {csrfConfirm},
		"code":     {chal.UserCode},
		"decision": {"approve"},
	}).AssertStatus(http.StatusUnprocessableEntity)
	assertWebAuthSecurityHeaders(t, approveRes.Header)

	// Because the challenge was expired immediately on non-retryable 422, the CLI poll receives 410 Gone (not 202 pending).
	client.PostJSON("/snowy/api/v1/auth/device/token", map[string]any{
		"device_code": chal.DeviceCode,
	}).AssertStatus(http.StatusGone).AssertJSONPath("status", "expired")
}

func doDeviceStartReq(t *testing.T, h http.Handler, rawURL, remoteAddr, host string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, rawURL, bytes.NewReader([]byte(`{}`)))
	req.RemoteAddr = remoteAddr
	if host != "" {
		req.Host = host
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doRawWebReq(h http.Handler, method, rawURL string, cookies []*http.Cookie, form url.Values) *httptest.ResponseRecorder {
	var bodyReader *strings.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	} else {
		bodyReader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, rawURL, bodyReader)
	req.RemoteAddr = "127.0.0.1:4200"
	req.Header.Set("Accept", "text/html")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func mergeCookies(base, incoming []*http.Cookie) []*http.Cookie {
	byName := make(map[string]*http.Cookie, len(base)+len(incoming))
	for _, c := range base {
		byName[c.Name] = c
	}
	for _, c := range incoming {
		byName[c.Name] = c
	}
	out := make([]*http.Cookie, 0, len(byName))
	for _, c := range byName {
		out = append(out, c)
	}
	return out
}
