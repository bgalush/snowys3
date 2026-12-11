package cli

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

func isolatedEnv(t *testing.T) (string, envLookup) {
	t.Helper()
	xdg := filepath.Join(t.TempDir(), "xdg-config")
	home := filepath.Join(t.TempDir(), "home")
	return xdg, mapEnvLookup(map[string]string{"XDG_CONFIG_HOME": xdg, "HOME": home})
}

func assertProfileFilePermissions(t *testing.T, wantPath string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	if dirInfo, err := os.Stat(filepath.Dir(wantPath)); err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("config dir perms = (%04o, %v), want 0700", dirInfo.Mode().Perm(), err)
	}
	if fileInfo, err := os.Stat(wantPath); err != nil || fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("profiles.yaml perms = (%04o, %v), want 0600", fileInfo.Mode().Perm(), err)
	}
}

func TestProfilesPathSaveLoadAndPermissions(t *testing.T) {
	t.Parallel()

	xdg, lookup := isolatedEnv(t)
	wantPath := filepath.Join(xdg, "snowy", "profiles.yaml")
	if path, err := ProfilesPath(lookup); err != nil || path != wantPath {
		t.Fatalf("ProfilesPath = (%q, %v), want %q", path, err, wantPath)
	}

	homeDir := t.TempDir()
	homePath, err := ProfilesPath(mapEnvLookup(map[string]string{"HOME": homeDir}))
	if err != nil || homePath != filepath.Join(homeDir, ".config", "snowy", "profiles.yaml") {
		t.Fatalf("ProfilesPath(HOME) = (%q, %v)", homePath, err)
	}

	if emptyPF, err := LoadProfiles(lookup); err != nil || emptyPF.ActiveProfile != "" || len(emptyPF.Profiles) != 0 {
		t.Fatalf("LoadProfiles(missing) = (%+v, %v)", emptyPF, err)
	}
	if err := SaveProfiles(lookup, ProfilesFile{ActiveProfile: "Bad_Slug", Profiles: map[string]Profile{"Bad_Slug": {Addr: "http://127.0.0.1:9000"}}}); err == nil {
		t.Fatal("expected SaveProfiles to reject invalid slug")
	}

	want := ProfilesFile{
		ActiveProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {
				Addr: "https://s3.example.test", Token: "snowy_tok_123_secret",
				AccessKeyID: "SNOWYKEY123", SecretAccessKey: "super-secret-key",
				SessionToken: "sess-tok", CACert: "/etc/ssl/ca.pem", Insecure: true,
			},
		},
	}
	if err := SaveProfiles(lookup, want); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}
	assertProfileFilePermissions(t, wantPath)

	got, err := LoadProfiles(lookup)
	if err != nil || got.ActiveProfile != "prod" || got.Profiles["prod"] != want.Profiles["prod"] {
		t.Fatalf("round-trip mismatch: got=(%+v, %v) want=%+v", got, err, want)
	}
}

func TestClientConfigAndS3ProfilePrecedence(t *testing.T) {
	t.Parallel()

	xdg := filepath.Join(t.TempDir(), "xdg")
	lookupBase := mapEnvLookup(map[string]string{"XDG_CONFIG_HOME": xdg})
	if err := SaveProfiles(lookupBase, ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {Addr: "http://default.local:9000", Token: "prof-token", AccessKeyID: "PROF_AK", SecretAccessKey: "PROF_SK", SessionToken: "PROF_ST", CACert: "/prof/ca.pem"},
			"staging": {Addr: "https://staging.local:9000", Token: "staging-token", AccessKeyID: "STAGING_AK", SecretAccessKey: "STAGING_SK", Insecure: true},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	// 1. Active profile fallback.
	var flags clientFlagValues
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.bind(fs)
	if cfg, err := ResolveClientConfig(fs, &flags, lookupBase, false); err != nil || cfg.Addr != "http://default.local:9000" || cfg.Token != "prof-token" || cfg.CACert != "/prof/ca.pem" || cfg.Insecure || cfg.Output != OutputTable {
		t.Fatalf("unexpected active profile config: (%+v, %v)", cfg, err)
	}

	// 2. Flag > SNOWY_* > profile > AWS_* fallback precedence for Control Plane and S3 clients.
	lookup2 := mapEnvLookup(map[string]string{
		"XDG_CONFIG_HOME": xdg, "SNOWY_PROFILE": "staging", "SNOWY_ADDR": "http://env.local:9000/",
		"SNOWY_TOKEN": "env-token", "SNOWY_INSECURE": "false", "SNOWY_OUTPUT": "yaml",
		"AWS_ACCESS_KEY_ID": "AWS_AK", "SNOWY_ACCESS_KEY_ID": "SNOWY_AK", "AWS_SECRET_ACCESS_KEY": "AWS_SK",
		"SNOWY_SESSION_TOKEN": "SNOWY_ST", "SNOWY_CA_CERT": "/env/ca.pem",
	})
	var flags2 clientFlagValues
	fs2 := pflag.NewFlagSet("test2", pflag.ContinueOnError)
	flags2.bind(fs2)
	_ = fs2.Parse([]string{"--addr=https://flag.local:9443/", "--token=flag-token", "-o=json", "--insecure=true"})
	if cfg2, err := ResolveClientConfig(fs2, &flags2, lookup2, false); err != nil || cfg2.ProfileName != "staging" || cfg2.Addr != "https://flag.local:9443" || cfg2.Token != "flag-token" || cfg2.CACert != "/env/ca.pem" || !cfg2.Insecure || cfg2.Output != OutputJSON {
		t.Fatalf("unexpected precedence config: (%+v, %v)", cfg2, err)
	}

	var sFlags s3FlagValues
	sfs := pflag.NewFlagSet("s3test", pflag.ContinueOnError)
	sFlags.bind(sfs)
	_ = sfs.Parse([]string{"--addr=https://flag.local:9443/", "--insecure=true"})
	// SNOWY_ACCESS_KEY_ID overrides profile, while ambient AWS_SECRET_ACCESS_KEY must NOT override profile's STAGING_SK.
	if s3Cfg, err := ResolveS3ClientConfig(sfs, &sFlags, lookup2); err != nil || s3Cfg.Addr != "https://flag.local:9443" || s3Cfg.AccessKeyID != "SNOWY_AK" || s3Cfg.SecretAccessKey != "STAGING_SK" || s3Cfg.SessionToken != "SNOWY_ST" || s3Cfg.CACert != "/env/ca.pem" || !s3Cfg.Insecure {
		t.Fatalf("unexpected S3 profile resolution: (%+v, %v)", s3Cfg, err)
	}
	if s3Base, err := ResolveS3ClientConfig(nil, nil, lookupBase); err != nil || s3Base.AccessKeyID != "PROF_AK" || s3Base.CACert != "/prof/ca.pem" {
		t.Fatalf("unexpected S3 nil-flagset fallback: (%+v, %v)", s3Base, err)
	}

	// Ambient AWS_* env vars must not override configured profile keys or bleed AWS_SESSION_TOKEN into them.
	lookupAWSAmbient := mapEnvLookup(map[string]string{
		"XDG_CONFIG_HOME":       xdg,
		"AWS_ACCESS_KEY_ID":     "AWS_AK",
		"AWS_SECRET_ACCESS_KEY": "AWS_SK",
		"AWS_SESSION_TOKEN":     "AWS_ST",
	})
	var sFlagsProd s3FlagValues
	sfsProd := pflag.NewFlagSet("s3prod", pflag.ContinueOnError)
	sFlagsProd.bind(sfsProd)
	_ = sfsProd.Parse([]string{"--profile=staging"})
	if s3Prod, err := ResolveS3ClientConfig(sfsProd, &sFlagsProd, lookupAWSAmbient); err != nil ||
		s3Prod.AccessKeyID != "STAGING_AK" || s3Prod.SecretAccessKey != "STAGING_SK" || s3Prod.SessionToken != "" {
		t.Fatalf("ambient AWS_* overrode explicit profile: (%+v, %v)", s3Prod, err)
	}

	// When no flags, SNOWY_* keys, or profile S3 keys exist, AWS_* env vars act as final fallback.
	lookupAWSFallback := mapEnvLookup(map[string]string{
		"XDG_CONFIG_HOME":       filepath.Join(t.TempDir(), "empty-xdg"),
		"SNOWY_ADDR":            "http://127.0.0.1:9000",
		"AWS_ACCESS_KEY_ID":     "AWS_FB_AK",
		"AWS_SECRET_ACCESS_KEY": "AWS_FB_SK",
		"AWS_SESSION_TOKEN":     "AWS_FB_ST",
	})
	if s3FB, err := ResolveS3ClientConfig(nil, nil, lookupAWSFallback); err != nil ||
		s3FB.AccessKeyID != "AWS_FB_AK" || s3FB.SecretAccessKey != "AWS_FB_SK" || s3FB.SessionToken != "AWS_FB_ST" {
		t.Fatalf("AWS_* fallback failed: (%+v, %v)", s3FB, err)
	}

	// 3. Explicit missing profile fails unless allowMissingProfile is true.
	var flags3 clientFlagValues
	fs3 := pflag.NewFlagSet("test3", pflag.ContinueOnError)
	flags3.bind(fs3)
	_ = fs3.Parse([]string{"--profile=nonexistent"})
	if _, err := ResolveClientConfig(fs3, &flags3, lookupBase, false); err == nil {
		t.Fatal("expected error for missing explicit profile")
	}
	if _, err := ResolveClientConfig(fs3, &flags3, lookupBase, true); err != nil {
		t.Fatalf("expected allowMissingProfile=true to succeed, got %v", err)
	}
}

func TestOutputFormattersEmptyListAndConfirmGuard(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   int64
		want string
	}{
		{0, "0 B"}, {512, "512 B"}, {1024, "1.0 KiB"}, {1536, "1.5 KiB"}, {2 << 20, "2.0 MiB"}, {3 << 30, "3.0 GiB"},
	} {
		if got := FormatIECBytes(tc.in); got != tc.want {
			t.Errorf("FormatIECBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := FormatTimestamp("2026-05-01T12:30:00+02:00"); got != "2026-05-01T10:30:00Z" {
		t.Errorf("FormatTimestamp = %q", got)
	}
	if got := FormatTimestamp(""); got != "-" {
		t.Errorf("FormatTimestamp(empty) = %q", got)
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, mapEnvLookup(map[string]string{"NO_COLOR": "1"}), []string{"\x1b[1mNAME\x1b[0m", "SIZE"}, [][]string{{"docs", "1.0 KiB"}}); err != nil || strings.Contains(buf.String(), "\x1b[") || !strings.Contains(buf.String(), "docs") {
		t.Fatalf("WriteTable = (%q, %v)", buf.String(), err)
	}

	for _, tc := range []struct {
		format     OutputFormat
		wantStdout string
		wantStderr string
	}{
		{OutputTable, "", "No buckets found.\n"},
		{OutputJSON, "[]\n", ""},
		{OutputYAML, "[]\n", ""},
	} {
		var out, errOut bytes.Buffer
		cmd := &cobra.Command{Use: "test"}
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		if err := WriteEmptyList(cmd, tc.format, "buckets"); err != nil || out.String() != tc.wantStdout || errOut.String() != tc.wantStderr {
			t.Fatalf("WriteEmptyList(%s) = (out=%q err=%q, %v)", tc.format, out.String(), errOut.String(), err)
		}
	}

	nonTTYCmd := &cobra.Command{Use: "delete"}
	nonTTYCmd.SetIn(strings.NewReader("y\n"))
	nonTTYCmd.SetOut(io.Discard)
	nonTTYCmd.SetErr(io.Discard)
	if err := ConfirmDestructive(nonTTYCmd, false, "Delete bucket?"); err == nil || !strings.Contains(err.Error(), "-y") {
		t.Fatalf("ConfirmDestructive(no) = %v, want -y error", err)
	}
	if err := ConfirmDestructive(nonTTYCmd, true, "Delete bucket?"); err != nil {
		t.Fatalf("ConfirmDestructive(yes) = %v", err)
	}
}

func newMockTLSControlPlaneServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	var scanPollCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/status":
			_ = json.NewEncoder(w).Encode(apiStatusResponse{Status: "ok", Version: "0.9.0", LaravelVersion: "0.2.0", BucketsCount: 1, Scrubber: apiScrubberSummary{State: "healthy"}})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/login":
			_ = json.NewEncoder(w).Encode(authSessionResponse{User: apiUser{ID: 1, Username: "admin", Role: "admin"}, Token: "snowy_tok_1_secret"})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/photos/scan":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(apiScanRunResponse{RunID: "run-42", Bucket: "photos", Status: "running"})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/photos/scan/run-42":
			status := "running"
			var res *apiScanResult
			if scanPollCount.Add(1) >= 2 {
				status = "completed"
				res = &apiScanResult{Bucket: "photos", Added: 3, ObjectCount: 3, LogicalBytes: 2048}
			}
			_ = json.NewEncoder(w).Encode(apiScanRunResponse{RunID: "run-42", Bucket: "photos", Status: status, Result: res})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/backups/snowy-20260101T000000Z.sqlite":
			w.Header().Set("Content-Type", "application/vnd.sqlite3")
			_, _ = w.Write([]byte("SQLite format 3\x00test"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	return srv, caPath
}

func TestControlPlaneClientTLSTrustSaveTLSAndScanDownload(t *testing.T) {
	isolateHome(t)
	srv, caPath := newMockTLSControlPlaneServer(t)

	// 1. status with --ca-cert -o yaml succeeds; without --ca-cert fails.
	if res := execCLI(nil, "status", "--addr", srv.URL); res.Code == 0 {
		t.Fatal("expected status without --ca-cert to fail TLS verify")
	}
	res := execCLI(nil, "status", "--addr", srv.URL, "--ca-cert", caPath, "-o", "yaml")
	var st apiStatusResponse
	if res.Code != 0 || yaml.Unmarshal([]byte(res.Stdout), &st) != nil || st.Status != "ok" {
		t.Fatalf("status --ca-cert yaml = (%+v, parsed=%+v)", res, st)
	}

	// 2. login without --save-tls does NOT persist ca_cert/insecure; --save-tls persists ca_cert & insecure.
	if res := execCLI(nil, "login", "--addr", srv.URL, "--ca-cert", caPath, "--username", "admin", "--password", "secret"); res.Code != 0 {
		t.Fatalf("login without --save-tls: %s", res.Stderr)
	}
	if pf, err := LoadProfiles(os.LookupEnv); err != nil || pf.Profiles["default"].CACert != "" || pf.Profiles["default"].Insecure {
		t.Fatalf("one-off TLS flags leaked into profile: (%+v, %v)", pf.Profiles["default"], err)
	}
	if res := execCLI(nil, "login", "--addr", srv.URL, "--ca-cert", caPath, "--save-tls", "--username", "admin", "--password", "secret"); res.Code != 0 {
		t.Fatalf("login --save-tls: %s", res.Stderr)
	}
	if res := execCLI(nil, "login", "--addr", srv.URL, "--profile", "tls-insecure", "--insecure", "--save-tls", "--username", "admin", "--password", "secret"); res.Code != 0 {
		t.Fatalf("login --insecure --save-tls: %s", res.Stderr)
	}
	if pf, err := LoadProfiles(os.LookupEnv); err != nil || pf.Profiles["default"].CACert != caPath || !pf.Profiles["tls-insecure"].Insecure {
		t.Fatalf("expected persisted TLS settings: (%+v, %v)", pf.Profiles, err)
	}

	// 3. bucket scan run --prune non-TTY guard, live polling, and backup download reuse saved --ca-cert.
	if res := execCLI(nil, "bucket", "scan", "run", "photos", "--prune"); res.Code == 0 || !strings.Contains(res.Stderr, "-y") {
		t.Fatalf("scan run --prune without -y = %+v", res)
	}
	res = execCLI(nil, "bucket", "scan", "run", "photos", "-o", "json")
	var scanRun apiScanRunResponse
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &scanRun) != nil || scanRun.Status != "completed" || scanRun.Result == nil || scanRun.Result.Added != 3 {
		t.Fatalf("bucket scan run = (%+v, parsed=%+v)", res, scanRun)
	}

	dlPath := filepath.Join(t.TempDir(), "downloaded.sqlite")
	if res := execCLI(nil, "backup", "download", "snowy-20260101T000000Z.sqlite", dlPath); res.Code != 0 {
		t.Fatalf("backup download: %s", res.Stderr)
	}
	if raw, err := os.ReadFile(dlPath); err != nil || string(raw) != "SQLite format 3\x00test" {
		t.Fatalf("downloaded backup = (%q, %v)", string(raw), err)
	}
}

func TestProfilesPathIsolatedEnvNeverFallsBackToHost(t *testing.T) {
	t.Parallel()

	unsetLookup := func(string) (string, bool) { return "", false }
	if got, err := ProfilesPath(unsetLookup); err == nil {
		t.Fatalf("ProfilesPath(unset isolated) = %q, want error", got)
	}
	if _, err := LoadProfiles(unsetLookup); err == nil {
		t.Fatal("LoadProfiles(unset isolated) succeeded, want error")
	}
	if err := SaveProfiles(unsetLookup, ProfilesFile{}); err == nil {
		t.Fatal("SaveProfiles(unset isolated) succeeded, want error")
	}

	emptyLookup := mapEnvLookup(map[string]string{"HOME": "", "XDG_CONFIG_HOME": ""})
	if got, err := ProfilesPath(emptyLookup); err == nil {
		t.Fatalf("ProfilesPath(empty isolated) = %q, want error", got)
	}

	hostPath, hostErr := ProfilesPath(nil)
	_, xdgSet := os.LookupEnv("XDG_CONFIG_HOME")
	_, homeSet := os.LookupEnv("HOME")
	_, cfgDirErr := os.UserConfigDir()
	if !xdgSet && !homeSet && cfgDirErr != nil {
		if hostErr == nil {
			t.Fatalf("ProfilesPath(nil) = %q with empty ambient env, want error", hostPath)
		}
	} else if hostErr != nil || hostPath == "" {
		t.Fatalf("ProfilesPath(nil) = (%q, %v), want non-empty host path", hostPath, hostErr)
	}
}

func TestServeServerConfigProductionDefaultsUntouched(t *testing.T) {
	// ADR-mandated production default boundary test; intentionally not parallel.
	var flags serveFlagValues
	fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	flags.bind(fs)
	serveCfg, err := ResolveServeConfig(fs, &flags, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("ResolveServeConfig: %v", err)
	}

	srvCfg := buildServeServerConfig(serveCfg, "/var/lib/snowy", io.Discard, io.Discard)

	testServerDefaultsMu.Lock()
	prev := testServerDefaultsFn
	testServerDefaultsFn = nil
	testServerDefaultsMu.Unlock()
	t.Cleanup(func() {
		SetTestServerDefaults(prev)
	})

	applyTestServerDefaults(&srvCfg)

	if srvCfg.Security.HashingRounds != 0 {
		t.Fatalf("HashingRounds = %d, want 0 (production default bcrypt cost 12)", srvCfg.Security.HashingRounds)
	}
	if len(srvCfg.Storage.TemplateDB) != 0 {
		t.Fatalf("TemplateDB len = %d, want 0", len(srvCfg.Storage.TemplateDB))
	}
	if srvCfg.Storage.SQLiteSyncOff {
		t.Fatal("SQLiteSyncOff = true, want false in production")
	}
	if srvCfg.Maintenance.DisableShutdownBackup {
		t.Fatal("DisableShutdownBackup = true, want false in production")
	}
	if srvCfg.Maintenance.DisableBackgroundWorkers {
		t.Fatal("DisableBackgroundWorkers = true, want false in production")
	}
}

func TestResolveClientConfigWithFormatsHonorsXMLAndExplicitEmptyFlag(t *testing.T) {
	t.Parallel()

	xdg, lookup := isolatedEnv(t)
	if err := SaveProfiles(lookup, ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {Addr: "https://s3.local:9443", Token: "tok", CACert: "/profile/ca.pem"},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	cmd := &cobra.Command{Use: "get"}
	bindClientFlags(cmd, false)
	cmd.SetContext(WithEnvLookup(t.Context(), mapEnvLookup(map[string]string{
		"XDG_CONFIG_HOME": xdg,
		"SNOWY_CA_CERT":   "/env/ca.pem",
	})))
	if err := cmd.Flags().Parse([]string{"-o", "xml", "--ca-cert="}); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	cfg, err := ResolveClientConfigWithFormats(cmd, OutputXML)
	if err != nil || cfg.Output != OutputXML || cfg.CACert != "" {
		t.Fatalf("ResolveClientConfigWithFormats = (%+v, %v), want OutputXML and empty CACert", cfg, err)
	}

	if _, err := ParseOutputFormatWithExtras("bogus", OutputXML); err == nil || !strings.Contains(err.Error(), "table, json, yaml, or xml") {
		t.Fatalf("ParseOutputFormatWithExtras(bogus) = %v", err)
	}
}

func TestWriteTableUnconditionalANSISanitization(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	dirty := "\x1b[31mred\x1b[0m\u009b32mgreen\u009b0m\x1b]0;evil-title\x07line1\nline2\tcol\r\x00"
	if err := WriteTable(&buf, nil, []string{"\x1b[1mCOL\x1b[0m"}, [][]string{{dirty}}); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	out := buf.String()
	for _, bad := range []string{"\x1b", "\u009b", "\x07", "\x00", "\r"} {
		if strings.Contains(out, bad) {
			t.Fatalf("WriteTable leaked control byte %q in %q", bad, out)
		}
	}
	if !strings.Contains(out, "redgreenline1 line2 col") {
		t.Fatalf("unexpected sanitized WriteTable output: %q", out)
	}
}

func TestStructuredYAMLErrorsDeduplicationAndS3Details(t *testing.T) {
	t.Parallel()

	// 1. 422 single-field redundant validation error is clean in both plain text and YAML/JSON.
	apiErr := &APIError{
		StatusCode: http.StatusUnprocessableEntity,
		Message:    "The bucket name is invalid or reserved.",
		Errors:     map[string][]string{"name": {"The bucket name is invalid or reserved."}},
	}
	if got := apiErr.Error(); got != "The bucket name is invalid or reserved." {
		t.Fatalf("redundant 422 APIError.Error() = %q", got)
	}
	var yamlBuf bytes.Buffer
	if code := writeErrorOutput(&yamlBuf, OutputYAML, apiErr); code != ExitUsage {
		t.Fatalf("422 exit code = %d, want %d", code, ExitUsage)
	}
	var yamlEnv jsonErrorEnvelope
	if err := yaml.Unmarshal(yamlBuf.Bytes(), &yamlEnv); err != nil ||
		yamlEnv.Error.Code != "validation_error" ||
		yamlEnv.Error.Message != "The bucket name is invalid or reserved." ||
		len(yamlEnv.Error.Errors["name"]) != 1 {
		t.Fatalf("422 YAML envelope = (%q, %+v, %v)", yamlBuf.String(), yamlEnv, err)
	}

	// 2. Multi-field 422 keeps clean base message in envelope and field details in plain text.
	multiErr := &APIError{
		StatusCode: http.StatusUnprocessableEntity,
		Message:    "Validation failed.",
		Errors:     map[string][]string{"name": {"required"}, "type": {"invalid"}},
		RunID:      "run-99",
	}
	if !strings.Contains(multiErr.Error(), "name: required") || !strings.Contains(multiErr.Error(), "active run_id: run-99") {
		t.Fatalf("multi-field APIError.Error() = %q", multiErr.Error())
	}
	ce := classifyError(multiErr)
	details, _ := ce.Details.(map[string]any)
	if ce.Message != "Validation failed." || details["run_id"] != "run-99" {
		t.Fatalf("classified multiErr = %+v", ce)
	}

	// 3. S3 auth errors map to "unauthorized" (except AccessDenied -> "forbidden") and expose s3_code.
	for _, s3Code := range []string{"InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken", "InvalidToken", "AuthorizationHeaderMalformed"} {
		s3CE := classifyError(&s3CLIError{StatusCode: http.StatusForbidden, Code: s3Code, Message: "bad auth"})
		d, _ := s3CE.Details.(map[string]any)
		if s3CE.ExitCode != ExitAuth || s3CE.Code != "unauthorized" || d["s3_code"] != s3Code {
			t.Fatalf("classifyError(%s) = %+v", s3Code, s3CE)
		}
	}
	deniedCE := classifyError(&s3RawHTTPError{StatusCode: http.StatusForbidden, Code: "AccessDenied", Message: "denied"})
	if deniedDetails, _ := deniedCE.Details.(map[string]any); deniedCE.ExitCode != ExitAuth || deniedCE.Code != "forbidden" || deniedDetails["s3_code"] != "AccessDenied" {
		t.Fatalf("classifyError(AccessDenied) = %+v", deniedCE)
	}
}

func TestProfileQuietDeleteFormattingContracts(t *testing.T) {
	isolateHome(t)

	if res := execCLI(nil, "profile", "create", "alpha", "--addr", "http://127.0.0.1:9000", "--use"); res.Code != 0 {
		t.Fatalf("profile create alpha: %s", res.Stderr)
	}
	if res := execCLI(nil, "profile", "create", "beta", "--token", "tok-1"); res.Code != 0 {
		t.Fatalf("profile create beta: %s", res.Stderr)
	}
	res := execCLI(nil, "profile", "list")
	if res.Code != 0 || !strings.Contains(res.Stdout, "true") || !strings.Contains(res.Stdout, "false") ||
		strings.Contains(res.Stdout, "yes") || strings.Contains(res.Stdout, "none") {
		t.Fatalf("profile list formatting = %+v", res)
	}
	if res := execCLI(nil, "profile", "get", "alpha", "-q"); res.Code != 0 || strings.TrimSpace(res.Stdout) != "alpha" {
		t.Fatalf("profile get -q = %+v", res)
	}
	if res := execCLI(nil, "profile", "update", "alpha", "--insecure", "-q"); res.Code != 0 || res.Stdout != "" {
		t.Fatalf("profile update -q = %+v", res)
	}
	res = execCLI(nil, "profile", "delete", "beta", "-y", "-o", "json")
	var delProfile map[string]any
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &delProfile) != nil || delProfile["deleted"] != true || delProfile["name"] != "beta" {
		t.Fatalf("profile delete -o json = (%+v, %+v)", res, delProfile)
	}
}

func TestUserAndBackupQuietDeleteFormattingContracts(t *testing.T) {
	isolateHome(t)

	disabledAt := "2026-06-01T12:00:00Z"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/users/alice":
			_ = json.NewEncoder(w).Encode(apiUser{ID: 2, Username: "alice", Kind: "human", Role: "member", DisabledAt: &disabledAt, CreatedAt: disabledAt, UpdatedAt: disabledAt})
		case r.Method == http.MethodPatch && r.URL.Path == "/snowy/api/v1/users/alice":
			_ = json.NewEncoder(w).Encode(apiUser{ID: 2, Username: "alice", Kind: "human", Role: "admin", CreatedAt: disabledAt, UpdatedAt: disabledAt})
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/users/alice":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/backups/snap.sqlite":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	base := []string{"--addr", srv.URL, "--token", "tok"}
	if res := execCLI(nil, append([]string{"user", "get", "alice"}, base...)...); res.Code != 0 || !strings.Contains(res.Stdout, "DISABLED_AT") || !strings.Contains(res.Stdout, disabledAt) {
		t.Fatalf("user get missing DISABLED_AT: %+v", res)
	}
	if res := execCLI(nil, append([]string{"user", "get", "alice", "-q"}, base...)...); res.Code != 0 || strings.TrimSpace(res.Stdout) != "alice" {
		t.Fatalf("user get -q = %+v", res)
	}
	if res := execCLI(nil, append([]string{"user", "update", "alice", "--role", "admin", "-q"}, base...)...); res.Code != 0 || res.Stdout != "" {
		t.Fatalf("user update -q should be silent: %+v", res)
	}
	res := execCLI(nil, append([]string{"user", "delete", "alice", "-y", "-o", "json"}, base...)...)
	var delUser map[string]any
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &delUser) != nil || delUser["deleted"] != true || delUser["username"] != "alice" {
		t.Fatalf("user delete -o json = (%+v, %+v)", res, delUser)
	}
	res = execCLI(nil, append([]string{"backup", "delete", "snap.sqlite", "-y", "-o", "json"}, base...)...)
	var delBackup map[string]any
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &delBackup) != nil || delBackup["deleted"] != true || delBackup["backup"] != "snap.sqlite" {
		t.Fatalf("backup delete -o json = (%+v, %+v)", res, delBackup)
	}
}
