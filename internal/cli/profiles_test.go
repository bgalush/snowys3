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
	env := map[string]string{
		"XDG_CONFIG_HOME": xdg,
		"HOME":            home,
	}
	return xdg, func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	}
}

func TestProfilesPathSaveLoadAndPermissions(t *testing.T) {
	t.Parallel()

	xdg, lookup := isolatedEnv(t)

	path, err := ProfilesPath(lookup)
	if err != nil {
		t.Fatalf("ProfilesPath: %v", err)
	}
	wantPath := filepath.Join(xdg, "snowy", "profiles.yaml")
	if path != wantPath {
		t.Fatalf("ProfilesPath = %q, want %q", path, wantPath)
	}

	// Fallback to $HOME/.config/snowy/profiles.yaml when XDG_CONFIG_HOME is unset.
	homeDir := t.TempDir()
	homePath, err := ProfilesPath(func(k string) (string, bool) {
		if k == "HOME" {
			return homeDir, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("ProfilesPath(HOME): %v", err)
	}
	if want := filepath.Join(homeDir, ".config", "snowy", "profiles.yaml"); homePath != want {
		t.Fatalf("ProfilesPath(HOME) = %q, want %q", homePath, want)
	}

	// Missing file returns empty ProfilesFile without error.
	emptyPF, err := LoadProfiles(lookup)
	if err != nil {
		t.Fatalf("LoadProfiles(missing): %v", err)
	}
	if emptyPF.ActiveProfile != "" || len(emptyPF.Profiles) != 0 {
		t.Fatalf("expected empty profiles file, got %+v", emptyPF)
	}

	// Reject invalid profile slug.
	if err := SaveProfiles(lookup, ProfilesFile{
		ActiveProfile: "Bad_Slug",
		Profiles:      map[string]Profile{"Bad_Slug": {Addr: "http://127.0.0.1:9000"}},
	}); err == nil {
		t.Fatal("expected SaveProfiles to reject invalid slug")
	}

	// Save valid profiles and verify 0700 dir / 0600 file and round-trip.
	want := ProfilesFile{
		ActiveProfile: "prod",
		Profiles: map[string]Profile{
			"prod": {
				Addr:            "https://s3.example.test",
				Token:           "snowy_tok_123_secret",
				AccessKeyID:     "SNOWYKEY123",
				SecretAccessKey: "super-secret-key",
				SessionToken:    "sess-tok",
				CACert:          "/etc/ssl/ca.pem",
				Insecure:        true,
			},
		},
	}
	if err := SaveProfiles(lookup, want); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(filepath.Dir(wantPath))
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if got := dirInfo.Mode().Perm(); got != 0o700 {
			t.Fatalf("config dir perms = %04o, want 0700", got)
		}
		fileInfo, err := os.Stat(wantPath)
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if got := fileInfo.Mode().Perm(); got != 0o600 {
			t.Fatalf("profiles.yaml perms = %04o, want 0600", got)
		}
	}

	got, err := LoadProfiles(lookup)
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	if got.ActiveProfile != "prod" || got.Profiles["prod"] != want.Profiles["prod"] {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestClientConfigAndS3ProfilePrecedence(t *testing.T) {
	t.Parallel()

	xdg := filepath.Join(t.TempDir(), "xdg")
	baseEnv := map[string]string{"XDG_CONFIG_HOME": xdg}
	lookupBase := func(k string) (string, bool) { v, ok := baseEnv[k]; return v, ok }

	if err := SaveProfiles(lookupBase, ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {
				Addr:            "http://default.local:9000",
				Token:           "prof-token",
				AccessKeyID:     "PROF_AK",
				SecretAccessKey: "PROF_SK",
				SessionToken:    "PROF_ST",
				CACert:          "/prof/ca.pem",
				Insecure:        false,
			},
			"staging": {
				Addr:            "https://staging.local:9000",
				Token:           "staging-token",
				AccessKeyID:     "STAGING_AK",
				SecretAccessKey: "STAGING_SK",
				Insecure:        true,
			},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	// 1. Active profile fallback when no flags or env vars are set.
	var flags clientFlagValues
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.bind(fs)
	cfg, err := ResolveClientConfig(fs, &flags, lookupBase, false)
	if err != nil {
		t.Fatalf("ResolveClientConfig(active): %v", err)
	}
	if cfg.Addr != "http://default.local:9000" || cfg.Token != "prof-token" || cfg.CACert != "/prof/ca.pem" || cfg.Insecure || cfg.Output != OutputTable {
		t.Fatalf("unexpected active profile config: %+v", cfg)
	}

	// 2. Env overrides active profile; CLI flags override env.
	env2 := map[string]string{
		"XDG_CONFIG_HOME":       xdg,
		"SNOWY_PROFILE":         "staging",
		"SNOWY_ADDR":            "http://env.local:9000/",
		"SNOWY_TOKEN":           "env-token",
		"SNOWY_INSECURE":        "false",
		"SNOWY_OUTPUT":          "yaml",
		"AWS_ACCESS_KEY_ID":     "AWS_AK",
		"SNOWY_ACCESS_KEY_ID":   "SNOWY_AK",
		"AWS_SECRET_ACCESS_KEY": "AWS_SK",
		"SNOWY_SESSION_TOKEN":   "SNOWY_ST",
		"SNOWY_CA_CERT":         "/env/ca.pem",
	}
	lookup2 := func(k string) (string, bool) { v, ok := env2[k]; return v, ok }

	var flags2 clientFlagValues
	fs2 := pflag.NewFlagSet("test2", pflag.ContinueOnError)
	flags2.bind(fs2)
	if err := fs2.Parse([]string{"--addr=https://flag.local:9443/", "--token=flag-token", "-o=json", "--insecure=true"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	cfg2, err := ResolveClientConfig(fs2, &flags2, lookup2, false)
	if err != nil {
		t.Fatalf("ResolveClientConfig(flag>env>profile): %v", err)
	}
	if cfg2.ProfileName != "staging" || cfg2.Addr != "https://flag.local:9443" || cfg2.Token != "flag-token" || cfg2.CACert != "/env/ca.pem" || !cfg2.Insecure || cfg2.Output != OutputJSON {
		t.Fatalf("unexpected precedence config: %+v", cfg2)
	}

	// 3. ResolveS3ClientConfig precedence: flag > SNOWY_* > AWS_* > profile.
	var sFlags s3FlagValues
	sfs := pflag.NewFlagSet("s3test", pflag.ContinueOnError)
	sFlags.bind(sfs)
	if err := sfs.Parse([]string{"--addr=https://flag.local:9443/", "--insecure=true"}); err != nil {
		t.Fatalf("parse s3 flags: %v", err)
	}
	s3Cfg, err := ResolveS3ClientConfig(sfs, &sFlags, lookup2)
	if err != nil {
		t.Fatalf("ResolveS3ClientConfig: %v", err)
	}
	if s3Cfg.Addr != "https://flag.local:9443" || s3Cfg.AccessKeyID != "SNOWY_AK" || s3Cfg.SecretAccessKey != "AWS_SK" || s3Cfg.SessionToken != "SNOWY_ST" || s3Cfg.CACert != "/env/ca.pem" || !s3Cfg.Insecure {
		t.Fatalf("unexpected S3 profile resolution: %+v", s3Cfg)
	}

	// 4. ResolveS3ClientConfig with nil FlagSet falls back to active profile.
	s3CfgBase, err := ResolveS3ClientConfig(nil, nil, lookupBase)
	if err != nil {
		t.Fatalf("ResolveS3ClientConfig(nil): %v", err)
	}
	if s3CfgBase.Addr != "http://default.local:9000" || s3CfgBase.AccessKeyID != "PROF_AK" || s3CfgBase.SecretAccessKey != "PROF_SK" || s3CfgBase.SessionToken != "PROF_ST" || s3CfgBase.CACert != "/prof/ca.pem" || s3CfgBase.Insecure {
		t.Fatalf("unexpected S3 profile fallback: %+v", s3CfgBase)
	}

	// 5. Explicit missing profile fails unless allowMissingProfile is true.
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

	// IEC bytes.
	for _, tc := range []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{2 << 20, "2.0 MiB"},
		{3 << 30, "3.0 GiB"},
	} {
		if got := FormatIECBytes(tc.in); got != tc.want {
			t.Errorf("FormatIECBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// UTC RFC3339 normalization.
	if got := FormatTimestamp("2026-05-01T12:30:00+02:00"); got != "2026-05-01T10:30:00Z" {
		t.Errorf("FormatTimestamp = %q", got)
	}
	if got := FormatTimestamp(""); got != "-" {
		t.Errorf("FormatTimestamp(empty) = %q", got)
	}

	// Table strips ANSI when !isatty or NO_COLOR.
	var buf bytes.Buffer
	err := WriteTable(&buf, func(k string) (string, bool) {
		if k == "NO_COLOR" {
			return "1", true
		}
		return "", false
	}, []string{"\x1b[1mNAME\x1b[0m", "SIZE"}, [][]string{{"docs", "1.0 KiB"}})
	if err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected ANSI stripped, got %q", buf.String())
	}
	if !strings.Contains(buf.String(), "NAME") || !strings.Contains(buf.String(), "docs") {
		t.Fatalf("unexpected table output: %q", buf.String())
	}

	// Empty list behavior across table, json, yaml.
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
		if err := WriteEmptyList(cmd, tc.format, "buckets"); err != nil {
			t.Fatalf("WriteEmptyList(%s): %v", tc.format, err)
		}
		if out.String() != tc.wantStdout || errOut.String() != tc.wantStderr {
			t.Fatalf("WriteEmptyList(%s): stdout=%q stderr=%q, want stdout=%q stderr=%q",
				tc.format, out.String(), errOut.String(), tc.wantStdout, tc.wantStderr)
		}
	}

	// Non-TTY ConfirmDestructive fails immediately naming -y without reading stdin.
	nonTTYCmd := &cobra.Command{Use: "delete"}
	nonTTYCmd.SetIn(strings.NewReader("y\n"))
	nonTTYCmd.SetOut(&bytes.Buffer{})
	nonTTYCmd.SetErr(&bytes.Buffer{})
	if err := ConfirmDestructive(nonTTYCmd, false, "Delete bucket?"); err == nil || !strings.Contains(err.Error(), "-y") {
		t.Fatalf("expected non-TTY ConfirmDestructive error naming -y, got %v", err)
	}
	if err := ConfirmDestructive(nonTTYCmd, true, "Delete bucket?"); err != nil {
		t.Fatalf("ConfirmDestructive(yes=true) unexpected error: %v", err)
	}
}

func TestControlPlaneClientTLSAndCommandsEndToEnd(t *testing.T) {
	xdg := filepath.Join(t.TempDir(), "xdg")
	home := filepath.Join(t.TempDir(), "home")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", home)
	t.Setenv("SNOWY_ADDR", "")
	t.Setenv("SNOWY_TOKEN", "")
	t.Setenv("SNOWY_PROFILE", "")
	t.Setenv("SNOWY_OUTPUT", "")

	var scanPollCount atomic.Int32
	var forceDeleteSeen atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/status":
			_ = json.NewEncoder(w).Encode(apiStatusResponse{
				Status:         "ok",
				Version:        "0.1.0",
				LaravelVersion: "0.2.0",
				BucketsCount:   1,
				Scrubber:       apiScrubberSummary{State: "healthy"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/login":
			_ = json.NewEncoder(w).Encode(authSessionResponse{
				User:      apiUser{ID: 1, Username: "admin", Kind: "human", Role: "admin", CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z"},
				Token:     "snowy_tok_1_secret",
				TokenInfo: apiToken{UserID: 1, TokenID: "tok_1", Name: "cli", CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/whoami":
			if r.Header.Get("Authorization") != "Bearer snowy_tok_1_secret" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "Unauthenticated."})
				return
			}
			_ = json.NewEncoder(w).Encode(apiUser{ID: 1, Username: "admin", Kind: "human", Role: "admin", CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z"})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/keys":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(apiCreateS3KeyResponse{
				Credential: apiS3Credential{
					UserID: 1, Name: "dev-key", AccessKeyID: "SNOWYACCESS123", Grants: "inherit",
					CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
				},
				SecretAccessKey: "SNOWYSECRET456",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/photos/scan":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(apiScanRunResponse{
				RunID: "run-42", Bucket: "photos", Status: "running", CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/buckets/photos/scan/run-42":
			n := scanPollCount.Add(1)
			status := "running"
			var res *apiScanResult
			if n >= 2 {
				status = "completed"
				res = &apiScanResult{Bucket: "photos", Added: 3, ObjectCount: 3, LogicalBytes: 2048}
			}
			_ = json.NewEncoder(w).Encode(apiScanRunResponse{
				RunID: "run-42", Bucket: "photos", Status: status, Result: res, CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/photos":
			if r.URL.Query().Get("force") == "true" {
				forceDeleteSeen.Store(true)
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/snowy/api/v1/backups/snowy-20260101T000000Z.sqlite":
			w.Header().Set("Content-Type", "application/vnd.sqlite3")
			_, _ = w.Write([]byte("SQLite format 3\x00test"))
		case r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "Not found."})
		}
	}))
	defer srv.Close()

	// Write the test server's TLS certificate to a PEM file to test --ca-cert.
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	runClient := func(args ...string) (string, string, error) {
		var out, errOut bytes.Buffer
		root := NewRootCmd(strings.NewReader(""), &out, &errOut)
		root.SetArgs(args)
		err := root.Execute()
		return out.String(), errOut.String(), err
	}

	// 1. status with --ca-cert and -o yaml.
	out, _, err := runClient("status", "--addr", srv.URL, "--ca-cert", caPath, "-o", "yaml")
	if err != nil {
		t.Fatalf("status --ca-cert: %v", err)
	}
	var st apiStatusResponse
	if err := yaml.Unmarshal([]byte(out), &st); err != nil || st.Status != "ok" {
		t.Fatalf("unexpected status yaml: %q (err=%v)", out, err)
	}

	// 2a. login with one-off --ca-cert WITHOUT --save-tls must NOT persist ca_cert/insecure into profiles.yaml.
	if _, _, err := runClient("login", "--addr", srv.URL, "--ca-cert", caPath, "--username", "admin", "--password", "secret"); err != nil {
		t.Fatalf("login without --save-tls: %v", err)
	}
	pfBefore, err := LoadProfiles(os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadProfiles after one-off login: %v", err)
	}
	if pfBefore.Profiles["default"].CACert != "" || pfBefore.Profiles["default"].Insecure {
		t.Fatalf("login without --save-tls must not persist TLS flags, got %+v", pfBefore.Profiles["default"])
	}

	// 2b. login with --save-tls explicitly saves addr, token, and ca_cert.
	if _, _, err := runClient("login", "--addr", srv.URL, "--ca-cert", caPath, "--save-tls", "--username", "admin", "--password", "secret"); err != nil {
		t.Fatalf("login --save-tls: %v", err)
	}

	// 3. whoami works using only the saved active profile (no flags!).
	out, _, err = runClient("whoami")
	if err != nil || !strings.Contains(out, "admin") {
		t.Fatalf("whoami via profile failed: out=%q err=%v", out, err)
	}

	// 4. key create --save stores S3 credentials in active profile.
	if _, _, err := runClient("key", "create", "dev-key", "--save"); err != nil {
		t.Fatalf("key create --save: %v", err)
	}
	pf, err := LoadProfiles(os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadProfiles: %v", err)
	}
	if pf.Profiles["default"].AccessKeyID != "SNOWYACCESS123" || pf.Profiles["default"].SecretAccessKey != "SNOWYSECRET456" {
		t.Fatalf("expected S3 keys saved to default profile, got %+v", pf.Profiles["default"])
	}

	// 5. bucket scan --prune without -y fails non-TTY.
	if _, _, err := runClient("bucket", "scan", "photos", "--prune"); err == nil || !strings.Contains(err.Error(), "-y") {
		t.Fatalf("expected scan --prune without -y to fail naming -y, got %v", err)
	}

	// 6. bucket scan polls until completed.
	out, _, err = runClient("bucket", "scan", "photos", "-o", "json")
	if err != nil {
		t.Fatalf("bucket scan: %v", err)
	}
	var scanRun apiScanRunResponse
	if err := json.Unmarshal([]byte(out), &scanRun); err != nil || scanRun.Status != "completed" || scanRun.Result == nil || scanRun.Result.Added != 3 {
		t.Fatalf("unexpected scan result: %q (err=%v)", out, err)
	}

	// 7. bucket delete --force -y sends ?force=true.
	if _, _, err := runClient("bucket", "delete", "photos", "--force", "-y"); err != nil {
		t.Fatalf("bucket delete --force: %v", err)
	}
	if !forceDeleteSeen.Load() {
		t.Fatal("expected DELETE /buckets/photos?force=true")
	}

	// 8. backup download streams file to destination.
	dlPath := filepath.Join(t.TempDir(), "downloaded.sqlite")
	if _, _, err := runClient("backup", "download", "snowy-20260101T000000Z.sqlite", dlPath); err != nil {
		t.Fatalf("backup download: %v", err)
	}
	raw, err := os.ReadFile(dlPath)
	if err != nil || string(raw) != "SQLite format 3\x00test" {
		t.Fatalf("downloaded backup mismatch: %q (err=%v)", string(raw), err)
	}

	// 9. logout revokes and clears token from active profile.
	if _, _, err := runClient("logout"); err != nil {
		t.Fatalf("logout: %v", err)
	}
	pf, err = LoadProfiles(os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadProfiles after logout: %v", err)
	}
	if pf.Profiles["default"].Token != "" {
		t.Fatalf("expected token cleared after logout, got %q", pf.Profiles["default"].Token)
	}

	// 10. profile create / update (with --clear-*) / list / get / use / delete.
	if _, _, err := runClient("profile", "update", "staging", "--addr", srv.URL); err == nil {
		t.Fatal("expected profile update on missing profile to fail")
	}
	if _, _, err := runClient("profile", "create", "staging", "--addr", srv.URL, "--access-key", "AK1", "--secret-key", "SK1", "--session-token", "ST1", "--insecure=true"); err != nil {
		t.Fatalf("profile create: %v", err)
	}
	if _, _, err := runClient("profile", "create", "staging", "--addr", srv.URL); err == nil {
		t.Fatal("expected duplicate profile create to fail")
	}
	if _, _, err := runClient("profile", "update", "staging", "--clear-session-token", "--insecure=false"); err != nil {
		t.Fatalf("profile update --clear-session-token: %v", err)
	}
	if _, _, err := runClient("profile", "use", "staging"); err != nil {
		t.Fatalf("profile use: %v", err)
	}
	out, _, err = runClient("profile", "list", "-o", "json")
	if err != nil || !strings.Contains(out, `"staging"`) {
		t.Fatalf("profile list: out=%q err=%v", out, err)
	}
	if _, _, err := runClient("profile", "delete", "staging", "-y"); err != nil {
		t.Fatalf("profile delete: %v", err)
	}
}

func TestProfilesPathIsolatedEnvNeverFallsBackToHost(t *testing.T) {
	t.Parallel()

	// 1. Unset HOME and XDG_CONFIG_HOME in an isolated env lookup must fail
	// cleanly rather than falling back to host os.UserConfigDir().
	unsetLookup := func(string) (string, bool) { return "", false }
	if got, err := ProfilesPath(unsetLookup); err == nil {
		t.Fatalf("ProfilesPath(unset isolated) = %q, want error to prevent host ~/.config fallback", got)
	}
	if _, err := LoadProfiles(unsetLookup); err == nil {
		t.Fatal("LoadProfiles(unset isolated) succeeded, want error")
	}
	if err := SaveProfiles(unsetLookup, ProfilesFile{}); err == nil {
		t.Fatal("SaveProfiles(unset isolated) succeeded, want error")
	}

	// 2. Set-but-empty HOME and XDG_CONFIG_HOME in an isolated lookup must also fail.
	emptyLookup := func(k string) (string, bool) {
		if k == "HOME" || k == "XDG_CONFIG_HOME" {
			return "", true
		}
		return "", false
	}
	if got, err := ProfilesPath(emptyLookup); err == nil {
		t.Fatalf("ProfilesPath(empty isolated) = %q, want error", got)
	}

	// 3. Normal host lookup (nil) remains allowed and matches ambient host config resolution.
	hostPath, hostErr := ProfilesPath(nil)
	_, xdgSet := os.LookupEnv("XDG_CONFIG_HOME")
	_, homeSet := os.LookupEnv("HOME")
	_, cfgDirErr := os.UserConfigDir()
	if !xdgSet && !homeSet && cfgDirErr != nil {
		if hostErr == nil {
			t.Fatalf("ProfilesPath(nil) = %q with empty ambient env, want error", hostPath)
		}
	} else {
		if hostErr != nil || hostPath == "" {
			t.Fatalf("ProfilesPath(nil) = (%q, %v), want non-empty host path", hostPath, hostErr)
		}
	}
}

func TestServeServerConfigProductionDefaultsUntouched(t *testing.T) {
	// Mutates package-level testServerDefaultsFn briefly; intentionally not parallel.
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
