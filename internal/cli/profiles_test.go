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

	// 2. Flag > SNOWY_* > AWS_* > profile precedence for both Control Plane and S3 clients.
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
	if s3Cfg, err := ResolveS3ClientConfig(sfs, &sFlags, lookup2); err != nil || s3Cfg.Addr != "https://flag.local:9443" || s3Cfg.AccessKeyID != "SNOWY_AK" || s3Cfg.SecretAccessKey != "AWS_SK" || s3Cfg.SessionToken != "SNOWY_ST" || s3Cfg.CACert != "/env/ca.pem" || !s3Cfg.Insecure {
		t.Fatalf("unexpected S3 profile resolution: (%+v, %v)", s3Cfg, err)
	}
	if s3Base, err := ResolveS3ClientConfig(nil, nil, lookupBase); err != nil || s3Base.AccessKeyID != "PROF_AK" || s3Base.CACert != "/prof/ca.pem" {
		t.Fatalf("unexpected S3 nil-flagset fallback: (%+v, %v)", s3Base, err)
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

	// 3. bucket scan --prune non-TTY guard, live polling, and backup download reuse saved --ca-cert.
	if res := execCLI(nil, "bucket", "scan", "photos", "--prune"); res.Code == 0 || !strings.Contains(res.Stderr, "-y") {
		t.Fatalf("scan --prune without -y = %+v", res)
	}
	res = execCLI(nil, "bucket", "scan", "photos", "-o", "json")
	var scanRun apiScanRunResponse
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &scanRun) != nil || scanRun.Status != "completed" || scanRun.Result == nil || scanRun.Result.Added != 3 {
		t.Fatalf("bucket scan = (%+v, parsed=%+v)", res, scanRun)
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
