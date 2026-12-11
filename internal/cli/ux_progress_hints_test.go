package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestTTYProgressGatingThrottlingAndClearing(t *testing.T) {
	origNow := ttyProgressNow
	t.Cleanup(func() { ttyProgressNow = origNow })

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ttyProgressNow = func() time.Time { return now }

	// 1. Active TTY + table + !quiet emits throttled ANSI line updates and clears on Done().
	var buf bytes.Buffer
	p := newTTYProgressWithWriter(&buf, mapEnvLookup(map[string]string{"TERM": "xterm-256color"}), OutputTable, false, true)
	if !p.Enabled() {
		t.Fatal("expected ttyProgress to be enabled for forced TTY table non-quiet")
	}

	p.Update("Uploading a.bin (1.0 MiB / 4.0 MiB)\nwith newline")
	first := buf.String()
	if !strings.HasPrefix(first, "\r\033[K") || strings.Contains(first, "\n") {
		t.Fatalf("first update = %q, want single-line ANSI clear prefix", first)
	}
	if !strings.Contains(first, "Uploading a.bin (1.0 MiB / 4.0 MiB)") {
		t.Fatalf("first update missing payload: %q", first)
	}

	// Within 100ms throttle window, Update is suppressed.
	now = now.Add(50 * time.Millisecond)
	p.Update("Uploading a.bin (2.0 MiB / 4.0 MiB)")
	if buf.String() != first {
		t.Fatalf("expected throttled update to be suppressed, got %q", buf.String())
	}

	// After >=100ms, Update emits.
	now = now.Add(60 * time.Millisecond)
	p.Updatef("Uploading a.bin (%d / %d)", 3, 4)
	if !strings.Contains(buf.String(), "Uploading a.bin (3 / 4)") {
		t.Fatalf("expected post-throttle update, got %q", buf.String())
	}

	// ForceUpdate bypasses throttle.
	p.ForceUpdate("Finalizing")
	if !strings.Contains(buf.String(), "Finalizing") {
		t.Fatalf("expected ForceUpdate to bypass throttle, got %q", buf.String())
	}

	// Done() clears line once and is idempotent.
	p.Done()
	afterDone := buf.String()
	if !strings.HasSuffix(afterDone, "\r\033[K") {
		t.Fatalf("Done() must emit ANSI clear sequence, got %q", afterDone)
	}
	p.Done()
	if buf.String() != afterDone {
		t.Fatalf("second Done() should be a no-op, got extra bytes")
	}

	// 2. TERM=dumb and NO_COLOR=1 use plain newline lines without ANSI escapes and deduplicate identical lines.
	for _, env := range []map[string]string{
		{"TERM": "dumb"},
		{"TERM": "xterm-256color", "NO_COLOR": "1"},
	} {
		var dumbBuf bytes.Buffer
		dumbP := newTTYProgressWithWriter(&dumbBuf, mapEnvLookup(env), OutputTable, false, true)
		dumbP.Update("Step 1")
		now = now.Add(200 * time.Millisecond)
		dumbP.Update("Step 1") // duplicate suppressed
		now = now.Add(200 * time.Millisecond)
		dumbP.Update("Step 2")
		dumbP.Done()
		if strings.Contains(dumbBuf.String(), "\033[") || dumbBuf.String() != "Step 1\nStep 2\n" {
			t.Fatalf("env=%v output = %q, want %q", env, dumbBuf.String(), "Step 1\nStep 2\n")
		}
	}

	// 3. Non-TTY, quiet, and json/yaml emit 0 bytes.
	for _, tc := range []struct {
		name     string
		format   OutputFormat
		quiet    bool
		forceTTY bool
	}{
		{"non-tty", OutputTable, false, false},
		{"quiet", OutputTable, true, true},
		{"json", OutputJSON, false, true},
		{"yaml", OutputYAML, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			tp := newTTYProgressWithWriter(&out, mapEnvLookup(nil), tc.format, tc.quiet, tc.forceTTY)
			if tp.Enabled() {
				t.Fatalf("%s: expected ttyProgress disabled", tc.name)
			}
			tp.Update("progress 1")
			tp.Updatef("progress %d", 2)
			tp.ForceUpdate("progress 3")
			tp.Done()
			if out.Len() != 0 {
				t.Fatalf("%s: expected 0 bytes, got %q", tc.name, out.String())
			}
		})
	}
}

func TestS3TransferTTYProgressAndNonTTYSilence(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.CreateBucket(t, "uxprog", "cas")

	srcDir := filepath.Join(t.TempDir(), "upload")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	fileA := filepath.Join(srcDir, "a.bin")
	fileB := filepath.Join(srcDir, "b.bin")
	if err := os.WriteFile(fileA, bytes.Repeat([]byte("a"), 8192), 0o600); err != nil {
		t.Fatalf("write a.bin: %v", err)
	}
	if err := os.WriteFile(fileB, bytes.Repeat([]byte("b"), 4096), 0o600); err != nil {
		t.Fatalf("write b.bin: %v", err)
	}

	baseArgs := []string{
		"--addr", env.BaseURL,
		"--access-key", env.AccessKey,
		"--secret-key", env.SecretKey,
	}

	// Non-TTY recursive cp emits 0 bytes on stderr.
	res := execCLI(nil, append([]string{"s3", "cp", "-r", srcDir, "s3://uxprog/batch/"}, baseArgs...)...)
	if res.Code != ExitOK {
		t.Fatalf("non-tty s3 cp -r failed (%d): %s", res.Code, res.Stderr)
	}
	if res.Stderr != "" {
		t.Fatalf("non-tty s3 cp -r expected empty stderr, got %q", res.Stderr)
	}

	// Forced TTY table mode renders progress strictly on stderr and clears cleanly before stdout.
	t.Setenv("TERM", "xterm-256color")
	origForce := ttyProgressForceForTest
	ttyProgressForceForTest = true
	t.Cleanup(func() { ttyProgressForceForTest = origForce })

	res = execCLI(nil, append([]string{"s3", "cp", fileA, "s3://uxprog/single.bin"}, baseArgs...)...)
	if res.Code != ExitOK {
		t.Fatalf("tty s3 cp failed (%d): %s", res.Code, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "Uploading s3://uxprog/single.bin") || !strings.HasSuffix(res.Stderr, "\r\033[K") {
		t.Fatalf("tty s3 cp stderr = %q, want upload progress cleared with ANSI", res.Stderr)
	}
	if strings.Contains(res.Stdout, "\033[") || !strings.Contains(res.Stdout, "Copied") {
		t.Fatalf("tty s3 cp stdout contaminated: %q", res.Stdout)
	}

	// Forced TTY with -q or -o json must emit 0 progress bytes on stderr.
	res = execCLI(nil, append([]string{"s3", "cp", fileA, "s3://uxprog/quiet.bin", "-q"}, baseArgs...)...)
	if res.Code != ExitOK || res.Stderr != "" || res.Stdout != "" {
		t.Fatalf("tty s3 cp -q = (code=%d, stdout=%q, stderr=%q)", res.Code, res.Stdout, res.Stderr)
	}

	res = execCLI(nil, append([]string{"s3", "cp", fileA, "s3://uxprog/json.bin", "-o", "json"}, baseArgs...)...)
	if res.Code != ExitOK || res.Stderr != "" {
		t.Fatalf("tty s3 cp -o json = (code=%d, stderr=%q)", res.Code, res.Stderr)
	}
	var rec s3TransferRecord
	if err := json.Unmarshal([]byte(res.Stdout), &rec); err != nil {
		t.Fatalf("tty s3 cp -o json invalid stdout %q: %v", res.Stdout, err)
	}

	// Forced TTY download renders progress on stderr and keeps stdout clean.
	dlPath := filepath.Join(t.TempDir(), "downloaded.bin")
	res = execCLI(nil, append([]string{"s3", "cp", "s3://uxprog/single.bin", dlPath}, baseArgs...)...)
	if res.Code != ExitOK {
		t.Fatalf("tty s3 cp download failed (%d): %s", res.Code, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "Downloading s3://uxprog/single.bin") || !strings.HasSuffix(res.Stderr, "\r\033[K") {
		t.Fatalf("tty s3 cp download stderr = %q, want download progress cleared with ANSI", res.Stderr)
	}
}

func TestControlPlane401ActionableHintAndTimeouts(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"Unauthenticated."}`))
	}))
	defer srv.Close()

	// 1. With profile + addr, 401 includes re-authentication guidance and target context.
	clientWithProfile, err := NewControlPlaneClient(ClientConfig{
		ProfileName: "prod",
		Addr:        srv.URL,
		Token:       "expired-token",
	})
	if err != nil {
		t.Fatalf("NewControlPlaneClient: %v", err)
	}
	if clientWithProfile.httpClient.Timeout != defaultControlPlaneTimeout {
		t.Fatalf("default httpClient timeout = %v, want %v", clientWithProfile.httpClient.Timeout, defaultControlPlaneTimeout)
	}
	if clientWithProfile.longHTTPClient.Timeout != longControlPlaneTimeout {
		t.Fatalf("longHTTPClient timeout = %v, want %v", clientWithProfile.longHTTPClient.Timeout, longControlPlaneTimeout)
	}
	if clientWithProfile.downloadClient.Timeout != 0 {
		t.Fatalf("downloadClient timeout = %v, want 0 (context-driven)", clientWithProfile.downloadClient.Timeout)
	}

	status, err := clientWithProfile.DoJSON(context.Background(), http.MethodGet, "/snowy/api/v1/buckets", nil, nil)
	if status != http.StatusUnauthorized || err == nil {
		t.Fatalf("DoJSON = (%d, %v), want 401 error", status, err)
	}
	msg := err.Error()
	for _, want := range []string{"Run 'snowy login' to re-authenticate", `profile "prod"`, srv.URL} {
		if !strings.Contains(msg, want) {
			t.Fatalf("401 error %q missing %q", msg, want)
		}
	}
	if ce := classifyError(err); ce.ExitCode != ExitAuth || ce.Code != "unauthorized" {
		t.Fatalf("classifyError(401) = %+v, want ExitAuth/unauthorized", ce)
	}

	// 2. Without profile, 401 still includes addr + re-authentication guidance (no empty profile label).
	clientNoProfile, err := NewControlPlaneClient(ClientConfig{
		Addr:  srv.URL,
		Token: "expired-token",
	})
	if err != nil {
		t.Fatalf("NewControlPlaneClient(no profile): %v", err)
	}
	_, err = clientNoProfile.DoJSONLong(context.Background(), http.MethodPost, "/snowy/api/v1/backups", nil, nil)
	if err == nil {
		t.Fatal("expected 401 error from DoJSONLong")
	}
	if !strings.Contains(err.Error(), "Run 'snowy login' to re-authenticate") ||
		!strings.Contains(err.Error(), srv.URL) ||
		strings.Contains(err.Error(), `profile ""`) {
		t.Fatalf("401 error without profile = %q", err.Error())
	}

	// 3. Direct /login 401 does not suggest running 'snowy login' again.
	_, loginErr := clientNoProfile.DoJSON(context.Background(), http.MethodPost, "/snowy/api/v1/login", map[string]string{}, nil)
	if loginErr == nil || strings.Contains(loginErr.Error(), "Run 'snowy login' to re-authenticate") {
		t.Fatalf("/login 401 error = %v, should not append re-auth hint", loginErr)
	}

	// 4. DownloadToFileWithProgress reports byte progress and enriches 401 errors.
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unauth" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"token expired"}`))
			return
		}
		payload := bytes.Repeat([]byte("z"), 4096)
		w.Header().Set("Content-Length", "4096")
		_, _ = w.Write(payload)
	}))
	defer dlSrv.Close()

	dlCli, err := NewControlPlaneClient(ClientConfig{ProfileName: "staging", Addr: dlSrv.URL, Token: "tok"})
	if err != nil {
		t.Fatalf("NewControlPlaneClient(dl): %v", err)
	}
	var lastWritten, lastTotal int64
	dest := filepath.Join(t.TempDir(), "snap.sqlite")
	n, err := dlCli.DownloadToFileWithProgress(context.Background(), "/ok", dest, func(written, total int64) {
		lastWritten = written
		lastTotal = total
	})
	if err != nil || n != 4096 || lastWritten != 4096 || lastTotal != 4096 {
		t.Fatalf("DownloadToFileWithProgress = (n=%d, err=%v, written=%d, total=%d)", n, err, lastWritten, lastTotal)
	}
	if _, err := dlCli.DownloadToFile(context.Background(), "/unauth", dest); err == nil || !strings.Contains(err.Error(), "Run 'snowy login' to re-authenticate") {
		t.Fatalf("DownloadToFile 401 err = %v, want re-auth hint", err)
	}
}

func TestProfileTypoLevenshteinSuggestions(t *testing.T) {
	t.Parallel()

	profiles := map[string]Profile{
		"prod":    {Addr: "https://prod.example"},
		"staging": {Addr: "https://staging.example"},
		"dev":     {Addr: "https://dev.example"},
		"ab":      {Addr: "https://ab.example"},
	}

	for _, tc := range []struct {
		target string
		want   string
	}{
		{"prd", "prod"},
		{"pro", "prod"},
		{"stagin", "staging"},
		{"stgng", "staging"},
		{"dv", "dev"},
		{"ac", "ab"},
		{"xy", ""},
		{"zzz", ""},
		{"completely-different", ""},
	} {
		if got := suggestProfileName(tc.target, profiles); got != tc.want {
			t.Errorf("suggestProfileName(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}

	// Verify both Control-Plane and S3 profile loaders emit Did you mean "<closest>"? with ExitNotFound.
	_, lookup := isolatedEnv(t)
	if err := SaveProfiles(lookup, ProfilesFile{ActiveProfile: "prod", Profiles: profiles}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	_, cpErr := ResolveClientConfig(nil, &clientFlagValues{}, mapEnvLookup(map[string]string{
		"XDG_CONFIG_HOME": func() string { v, _ := lookup("XDG_CONFIG_HOME"); return v }(),
		"SNOWY_PROFILE":   "prd",
	}), false)
	if cpErr == nil {
		t.Fatal("expected not-found error for --profile prd")
	}
	if ce := classifyError(cpErr); ce.ExitCode != ExitNotFound {
		t.Fatalf("missing profile exit = %d, want %d", ce.ExitCode, ExitNotFound)
	}
	if !strings.Contains(cpErr.Error(), `profile "prd" not found`) || !strings.Contains(cpErr.Error(), `Did you mean "prod"?`) {
		t.Fatalf("Control-Plane missing profile error = %q", cpErr.Error())
	}

	_, s3Err := loadProfileForS3("stagin", lookup)
	if s3Err == nil || !strings.Contains(s3Err.Error(), `Did you mean "staging"?`) {
		t.Fatalf("S3 missing profile error = %v", s3Err)
	}

	_, farErr := loadProfileForS3("zzz", lookup)
	if farErr == nil || strings.Contains(farErr.Error(), "Did you mean") {
		t.Fatalf("distant missing profile should not suggest a match: %v", farErr)
	}
}

func TestWhoamiIncludesProfileAndAddrWithoutChangingStructuredPayload(t *testing.T) {
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/snowy/api/v1/whoami" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(apiUser{
			ID:        7,
			Username:  "alice",
			Kind:      "human",
			Role:      "admin",
			CreatedAt: "2026-12-01T00:00:00Z",
			UpdatedAt: "2026-12-01T00:00:00Z",
		})
	}))
	defer srv.Close()

	if err := SaveProfiles(nil, ProfilesFile{
		ActiveProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {Addr: srv.URL, Token: "tok-prod"},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	// 1. Table output with active profile shows PROFILE prod and ADDR.
	res := execCLI(nil, "whoami")
	if res.Code != ExitOK {
		t.Fatalf("whoami failed (%d): %s", res.Code, res.Stderr)
	}
	for _, want := range []string{"NAME", "alice", "PROFILE", "prod", "ADDR", srv.URL} {
		if !strings.Contains(res.Stdout, want) {
			t.Fatalf("whoami table missing %q:\n%s", want, res.Stdout)
		}
	}

	// 2. Table output without any profile shows PROFILE - and ADDR.
	isolateHome(t)
	res = execCLI(nil, "whoami", "--addr", srv.URL, "--token", "tok-direct")
	if res.Code != ExitOK {
		t.Fatalf("whoami direct failed (%d): %s", res.Code, res.Stderr)
	}
	hasDashProfile := false
	for line := range strings.SplitSeq(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "PROFILE" && fields[1] == "-" {
			hasDashProfile = true
		}
	}
	if !hasDashProfile || !strings.Contains(res.Stdout, srv.URL) {
		t.Fatalf("whoami direct table expected PROFILE - and ADDR:\n%s", res.Stdout)
	}

	// 3. Quiet mode still prints only username.
	res = execCLI(nil, "whoami", "--addr", srv.URL, "--token", "tok-direct", "-q")
	if res.Code != ExitOK || res.Stdout != "alice\n" {
		t.Fatalf("whoami -q = (code=%d, stdout=%q)", res.Code, res.Stdout)
	}

	// 4. JSON and YAML payloads remain pure apiUser without profile/addr fields.
	res = execCLI(nil, "whoami", "--addr", srv.URL, "--token", "tok-direct", "-o", "json")
	if res.Code != ExitOK {
		t.Fatalf("whoami -o json failed (%d): %s", res.Code, res.Stderr)
	}
	var rawJSON map[string]any
	if err := json.Unmarshal([]byte(res.Stdout), &rawJSON); err != nil {
		t.Fatalf("decode whoami json: %v", err)
	}
	if rawJSON["username"] != "alice" || rawJSON["profile"] != nil || rawJSON["addr"] != nil {
		t.Fatalf("whoami -o json unexpected payload: %+v", rawJSON)
	}

	res = execCLI(nil, "whoami", "--addr", srv.URL, "--token", "tok-direct", "-o", "yaml")
	if res.Code != ExitOK {
		t.Fatalf("whoami -o yaml failed (%d): %s", res.Code, res.Stderr)
	}
	var rawYAML map[string]any
	if err := yaml.Unmarshal([]byte(res.Stdout), &rawYAML); err != nil {
		t.Fatalf("decode whoami yaml: %v", err)
	}
	if rawYAML["username"] != "alice" || rawYAML["profile"] != nil || rawYAML["addr"] != nil {
		t.Fatalf("whoami -o yaml unexpected payload: %+v", rawYAML)
	}
}

func TestDeviceLoginSurfacesExpiryOnStderr(t *testing.T) {
	for _, tc := range []struct {
		seconds int
		want    string
	}{
		{0, ""},
		{45, "45s"},
		{90, "1m30s"},
		{600, "10m"},
		{3600, "1h"},
		{5400, "1h30m"},
	} {
		if got := formatDeviceExpiry(tc.seconds); got != tc.want {
			t.Errorf("formatDeviceExpiry(%d) = %q, want %q", tc.seconds, got, tc.want)
		}
	}

	isolateHome(t)
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/snowy/api/v1/auth/device":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(deviceStartResponse{
				DeviceCode:              "dev-code-1",
				UserCode:                "ABCD-EFGH",
				VerificationURI:         "http://" + r.Host + "/snowy/login/device",
				VerificationURIComplete: "http://" + r.Host + "/snowy/login/device?code=ABCD-EFGH",
				ExpiresIn:               600,
				Interval:                1,
			})
		case "/snowy/api/v1/auth/device/token":
			if polls.Add(1) == 1 {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"status":"authorization_pending","interval":1}`))
				return
			}
			_ = json.NewEncoder(w).Encode(authSessionResponse{
				User:      apiUser{ID: 1, Username: "admin", Role: "admin"},
				Token:     "snowy_tok_device_expiry",
				TokenInfo: apiToken{TokenID: "tok-1"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	fastCtx := context.WithValue(context.Background(), devicePollUnitCtxKey{}, time.Millisecond)

	// Non-TTY prints expiry cleanly without ANSI escapes.
	res := execCLIWithCtx(fastCtx, nil, "login", "--addr", srv.URL, "--no-browser", "--no-save")
	if res.Code != ExitOK {
		t.Fatalf("non-tty device login failed (%d): %s", res.Code, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "Waiting for browser approval (expires in 10m)...") {
		t.Fatalf("non-tty device login stderr missing expiry: %q", res.Stderr)
	}
	if strings.Contains(res.Stderr, "\033[") {
		t.Fatalf("non-tty device login stderr must not contain ANSI escapes: %q", res.Stderr)
	}

	// Forced TTY prints live progress with expiry and clears cleanly on completion.
	polls.Store(0)
	t.Setenv("TERM", "xterm-256color")
	origForce := ttyProgressForceForTest
	ttyProgressForceForTest = true
	t.Cleanup(func() { ttyProgressForceForTest = origForce })

	res = execCLIWithCtx(fastCtx, nil, "login", "--addr", srv.URL, "--no-browser", "--no-save")
	if res.Code != ExitOK {
		t.Fatalf("tty device login failed (%d): %s", res.Code, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "expires in 10m") || !strings.HasSuffix(res.Stderr, "\r\033[K") {
		t.Fatalf("tty device login stderr = %q, want cleared expiry progress", res.Stderr)
	}
}

func TestStandardizedUnconfiguredErrorPhrasing(t *testing.T) {
	t.Parallel()

	_, cpAddrErr := NewControlPlaneClient(ClientConfig{})
	if cpAddrErr == nil || !strings.Contains(cpAddrErr.Error(), "server address is required") || !strings.Contains(cpAddrErr.Error(), "'snowy login'") {
		t.Fatalf("Control-Plane missing addr error = %v", cpAddrErr)
	}

	tokErr := requireAuthToken(ClientConfig{Addr: "http://127.0.0.1:9000"})
	if tokErr == nil || !strings.Contains(tokErr.Error(), "authentication token is required") || !strings.Contains(tokErr.Error(), "'snowy login'") {
		t.Fatalf("Control-Plane missing token error = %v", tokErr)
	}

	xdg, lookup := isolatedEnv(t)
	_, s3AddrErr := ResolveS3ClientConfig(nil, nil, lookup)
	if s3AddrErr == nil || s3AddrErr.Error() != cpAddrErr.Error() {
		t.Fatalf("S3 missing addr error = %v, want identical phrasing %q", s3AddrErr, cpAddrErr.Error())
	}

	_, s3CredErr := ResolveS3ClientConfig(nil, nil, mapEnvLookup(map[string]string{
		"XDG_CONFIG_HOME": xdg,
		"SNOWY_ADDR":      "http://127.0.0.1:9000",
	}))
	if s3CredErr == nil ||
		!strings.Contains(s3CredErr.Error(), "S3 credentials are required") ||
		!strings.Contains(s3CredErr.Error(), "SNOWY_ACCESS_KEY_ID") ||
		!strings.Contains(s3CredErr.Error(), "'snowy key create --save'") {
		t.Fatalf("S3 missing credentials error = %v", s3CredErr)
	}
	var ce *CLIError
	if !errors.As(s3CredErr, &ce) || ce.ExitCode != ExitAuth {
		t.Fatalf("S3 missing credentials exit = %v, want ExitAuth", s3CredErr)
	}
}

func TestS3AliasesDispatch(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.CreateBucket(t, "aliasbkt", "cas")

	tmpFile := filepath.Join(t.TempDir(), "hello.txt")
	if err := os.WriteFile(tmpFile, []byte("hello aliases"), 0o600); err != nil {
		t.Fatalf("write tmpFile: %v", err)
	}

	baseArgs := []string{
		"--addr", env.BaseURL,
		"--access-key", env.AccessKey,
		"--secret-key", env.SecretKey,
	}
	if res := execCLI(nil, append([]string{"s3", "cp", tmpFile, "s3://aliasbkt/hello.txt"}, baseArgs...)...); res.Code != ExitOK {
		t.Fatalf("seed s3 cp failed (%d): %s", res.Code, res.Stderr)
	}

	// `s3 list` alias behaves identically to `s3 ls`.
	lsRes := execCLI(nil, append([]string{"s3", "ls", "s3://aliasbkt/"}, baseArgs...)...)
	listRes := execCLI(nil, append([]string{"s3", "list", "s3://aliasbkt/"}, baseArgs...)...)
	if lsRes.Code != ExitOK || listRes.Code != ExitOK || lsRes.Stdout != listRes.Stdout {
		t.Fatalf("s3 list mismatch: ls=(%d, %q) list=(%d, %q)", lsRes.Code, lsRes.Stdout, listRes.Code, listRes.Stdout)
	}

	// `s3 head` alias behaves identically to `s3 stat`.
	statRes := execCLI(nil, append([]string{"s3", "stat", "s3://aliasbkt/hello.txt", "-o", "json"}, baseArgs...)...)
	headRes := execCLI(nil, append([]string{"s3", "head", "s3://aliasbkt/hello.txt", "-o", "json"}, baseArgs...)...)
	if statRes.Code != ExitOK || headRes.Code != ExitOK || statRes.Stdout != headRes.Stdout {
		t.Fatalf("s3 head mismatch: stat=(%d, %q) head=(%d, %q)", statRes.Code, statRes.Stdout, headRes.Code, headRes.Stdout)
	}
}

func TestS3AndAuthHelpHygieneAndCompletionDirectives(t *testing.T) {
	isolateHome(t)

	// Verify Short <= 60 chars, "Show ..." on get commands, no raw REST paths in Long,
	// and unified shared flag descriptions on auth + S3 commands.
	root := NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if len(c.Short) > 60 {
			t.Errorf("%s Short exceeds 60 chars (%d): %q", c.CommandPath(), len(c.Short), c.Short)
		}
		if c.Name() == "get" && !strings.HasPrefix(c.Short, "Show ") {
			t.Errorf("%s Short should start with 'Show ': %q", c.CommandPath(), c.Short)
		}
		if strings.Contains(c.Long, "/snowy/api/v1/") {
			t.Errorf("%s Long must not contain raw REST path: %q", c.CommandPath(), c.Long)
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	for _, top := range []string{"init", "login", "logout", "whoami", "status", "s3"} {
		walk(findSubcommand(t, root, top))
	}

	assertSharedFlagDescriptions(t, root)
	assertCompletionDirectives(t)
}

func assertSharedFlagDescriptions(t *testing.T, root *cobra.Command) {
	t.Helper()
	s3Cmd := findSubcommand(t, root, "s3")
	statusCmd := findSubcommand(t, root, "status")
	for _, name := range []string{"addr", "profile", "ca-cert", "insecure", "output", "quiet"} {
		if s3Cmd.PersistentFlags().Lookup(name).Usage != statusCmd.Flags().Lookup(name).Usage {
			t.Errorf("flag --%s description mismatch: s3=%q status=%q",
				name, s3Cmd.PersistentFlags().Lookup(name).Usage, statusCmd.Flags().Lookup(name).Usage)
		}
	}
	for _, name := range []string{"access-key", "secret-key", "session-token"} {
		usage := s3Cmd.PersistentFlags().Lookup(name).Usage
		if !strings.Contains(usage, "AWS_") {
			t.Errorf("s3 --%s description missing AWS_* fallback mention: %q", name, usage)
		}
	}
}

func assertCompletionDirectives(t *testing.T) {
	t.Helper()
	assertComp := func(args []string, wantContains []string, wantNotContains []string, wantDirective string) {
		t.Helper()
		res := execCLI(nil, append([]string{"__complete"}, args...)...)
		if res.Code != ExitOK {
			t.Fatalf("__complete %v failed (%d): %s", args, res.Code, res.Stderr)
		}
		for _, w := range wantContains {
			if !strings.Contains(res.Stdout, w) {
				t.Errorf("__complete %v stdout missing %q:\n%s", args, w, res.Stdout)
			}
		}
		for _, w := range wantNotContains {
			if strings.Contains(res.Stdout, w) {
				t.Errorf("__complete %v stdout should not contain %q:\n%s", args, w, res.Stdout)
			}
		}
		if !strings.Contains(res.Stdout, wantDirective) {
			t.Errorf("__complete %v stdout missing directive %q:\n%s", args, wantDirective, res.Stdout)
		}
	}

	assertComp([]string{"s3", "cp", "--sse", "aes"}, []string{"AES256"}, nil, ":4")
	assertComp([]string{"s3", "cp", "--sse", "xyz"}, nil, []string{"AES256"}, ":4")
	assertComp([]string{"s3", "cp", "--checksum-algorithm", "CRC32"}, []string{"CRC32", "CRC32C"}, []string{"SHA256", "SHA1"}, ":4")
	assertComp([]string{"status", "--ca-cert", ""}, []string{"pem", "crt", "cer"}, nil, ":8")
	assertComp([]string{"s3", "ls", "--ca-cert", ""}, []string{"pem", "crt", "cer"}, nil, ":8")
	for _, cmdName := range []string{"init", "login", "logout", "whoami", "status"} {
		assertComp([]string{cmdName, ""}, nil, nil, ":4")
	}
	assertComp([]string{"status", "--addr", ""}, nil, nil, ":4")
	assertComp([]string{"s3", "cp", "--tags", ""}, nil, nil, ":4")
}
