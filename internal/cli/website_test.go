package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

func TestResolveServeConfigWebsiteFlags(t *testing.T) {
	t.Parallel()

	t.Run("defaults empty", func(t *testing.T) {
		fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var f serveFlagValues
		f.bind(fs)
		if err := fs.Parse(nil); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		cfg, err := ResolveServeConfig(fs, &f, func(string) (string, bool) { return "", false })
		if err != nil {
			t.Fatalf("ResolveServeConfig: %v", err)
		}
		if cfg.HTTP.WebsiteDomain != "" || len(cfg.HTTP.WebsiteCustomDomains) != 0 {
			t.Fatalf("unexpected defaults: domain=%q custom=%v", cfg.HTTP.WebsiteDomain, cfg.HTTP.WebsiteCustomDomains)
		}
	})

	t.Run("env vars populate website config", func(t *testing.T) {
		fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var f serveFlagValues
		f.bind(fs)
		if err := fs.Parse(nil); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		cfg, err := ResolveServeConfig(fs, &f, func(k string) (string, bool) {
			switch k {
			case "SNOWY_SERVER_WEBSITE_DOMAIN":
				return "sites.example.test", true
			case "SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS":
				return "docs.example.test, www.example.test", true
			default:
				return "", false
			}
		})
		if err != nil {
			t.Fatalf("ResolveServeConfig: %v", err)
		}
		if cfg.HTTP.WebsiteDomain != "sites.example.test" {
			t.Fatalf("WebsiteDomain = %q, want sites.example.test", cfg.HTTP.WebsiteDomain)
		}
		wantCustom := []string{"docs.example.test", "www.example.test"}
		if !reflect.DeepEqual(cfg.HTTP.WebsiteCustomDomains, wantCustom) {
			t.Fatalf("WebsiteCustomDomains = %v, want %v", cfg.HTTP.WebsiteCustomDomains, wantCustom)
		}
	})

	t.Run("explicit flags override env vars", func(t *testing.T) {
		fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var f serveFlagValues
		f.bind(fs)
		if err := fs.Parse([]string{
			"--website-domain=pages.local",
			"--website-custom-domains=blog.local",
		}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		cfg, err := ResolveServeConfig(fs, &f, func(k string) (string, bool) {
			switch k {
			case "SNOWY_SERVER_WEBSITE_DOMAIN":
				return "sites.example.test", true
			case "SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS":
				return "docs.example.test", true
			default:
				return "", false
			}
		})
		if err != nil {
			t.Fatalf("ResolveServeConfig: %v", err)
		}
		if cfg.HTTP.WebsiteDomain != "pages.local" {
			t.Fatalf("WebsiteDomain = %q, want pages.local", cfg.HTTP.WebsiteDomain)
		}
		if !reflect.DeepEqual(cfg.HTTP.WebsiteCustomDomains, []string{"blog.local"}) {
			t.Fatalf("WebsiteCustomDomains = %v, want [blog.local]", cfg.HTTP.WebsiteCustomDomains)
		}
	})

	t.Run("collision with s3-domain is rejected", func(t *testing.T) {
		fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var f serveFlagValues
		f.bind(fs)
		if err := fs.Parse([]string{
			"--s3-domain=s3.example.test",
			"--website-domain=s3.example.test",
		}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		if _, err := ResolveServeConfig(fs, &f, func(string) (string, bool) { return "", false }); err == nil {
			t.Fatal("expected error when website-domain collides with s3-domain")
		}
	})

	t.Run("collision with public-url host is rejected", func(t *testing.T) {
		for _, pubURL := range []string{"https://sites.example.test", "https://control.sites.example.test:8443"} {
			fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
			var f serveFlagValues
			f.bind(fs)
			if err := fs.Parse([]string{
				"--public-url=" + pubURL,
				"--website-domain=sites.example.test",
			}); err != nil {
				t.Fatalf("parse flags (%s): %v", pubURL, err)
			}
			if _, err := ResolveServeConfig(fs, &f, func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("expected error when website-domain conflicts with public-url %q", pubURL)
			}
		}
	})

	t.Run("custom domains colliding with tier-1 or tier-2 hosts are rejected", func(t *testing.T) {
		cases := [][]string{
			{"--s3-domain=s3.example.test", "--website-custom-domains=s3.example.test"},
			{"--s3-domain=s3.example.test", "--website-custom-domains=docs.s3.example.test"},
			{"--public-url=https://control.example.test", "--website-custom-domains=control.example.test"},
			{"--website-custom-domains=localhost"},
			{"--website-custom-domains=127.0.0.1"},
		}
		for _, argv := range cases {
			fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
			var f serveFlagValues
			f.bind(fs)
			if err := fs.Parse(argv); err != nil {
				t.Fatalf("parse flags %v: %v", argv, err)
			}
			if _, err := ResolveServeConfig(fs, &f, func(string) (string, bool) { return "", false }); err == nil {
				t.Fatalf("expected error for conflicting custom domain flags %v", argv)
			}
		}
	})
}

func TestBucketWebsiteCLICommands(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	ms := startManagedServer(t, t.TempDir(), true, "", nil, true)

	run := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Execute(args, strings.NewReader(stdin), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	code, out, errOut := run("", "login", "--addr", ms.baseURL, "--username", "admin", "--password", "admin-pass-12345", "--no-save", "-o", "json")
	if code != 0 {
		t.Fatalf("login failed (%d): %s %s", code, out, errOut)
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(out), &loginResp); err != nil {
		t.Fatalf("unmarshal login: %v", err)
	}
	tok := loginResp.Token

	if code, out, errOut := run("", "bucket", "create", "site-cli-bkt", "--addr", ms.baseURL, "--token", tok); code != 0 {
		t.Fatalf("bucket create failed (%d): %s %s", code, out, errOut)
	}

	// Get when unset -> 404.
	if code, _, errOut := run("", "bucket", "website", "get", "site-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected non-zero exit when website config is unset")
	} else if !strings.Contains(strings.ToLower(errOut), "not found") {
		t.Fatalf("unexpected error for unset website: %q", errOut)
	}

	// Set with no flags -> validation error.
	if code, _, errOut := run("", "bucket", "website", "set", "site-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected error when no flags passed to set")
	} else if !strings.Contains(errOut, "--index") {
		t.Fatalf("unexpected validation error: %q", errOut)
	}

	// Set --index and --error (table output).
	code, out, errOut = run("", "bucket", "website", "set", "site-cli-bkt", "--index", "index.html", "--error", "404.html", "--addr", ms.baseURL, "--token", tok)
	if code != 0 {
		t.Fatalf("set --index failed (%d): %s %s", code, out, errOut)
	}
	for _, want := range []string{"BUCKET", "site-cli-bkt", "INDEX_DOCUMENT", "index.html", "ERROR_DOCUMENT", "404.html"} {
		if !strings.Contains(out, want) {
			t.Fatalf("table output missing %q:\n%s", want, out)
		}
	}

	// Get JSON output.
	code, out, errOut = run("", "bucket", "website", "get", "site-cli-bkt", "--addr", ms.baseURL, "--token", tok, "-o", "json")
	if code != 0 {
		t.Fatalf("get -o json failed (%d): %s %s", code, out, errOut)
	}
	var got apiBucketWebsite
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal get JSON: %v", err)
	}
	if got.Bucket != "site-cli-bkt" || got.IndexDocument == nil || got.IndexDocument.Suffix != "index.html" || got.ErrorDocument == nil || got.ErrorDocument.Key != "404.html" {
		t.Fatalf("unexpected get JSON: %+v", got)
	}

	// Set --redirect-all-host with YAML output.
	code, out, errOut = run("", "bucket", "website", "set", "site-cli-bkt", "--redirect-all-host", "docs.example.test", "--redirect-all-protocol", "https", "--addr", ms.baseURL, "--token", tok, "-o", "yaml")
	if code != 0 {
		t.Fatalf("set --redirect-all-host failed (%d): %s %s", code, out, errOut)
	}
	var gotYAML apiBucketWebsite
	if err := yaml.Unmarshal([]byte(out), &gotYAML); err != nil {
		t.Fatalf("unmarshal YAML: %v", err)
	}
	if gotYAML.RedirectAllRequestsTo == nil || gotYAML.RedirectAllRequestsTo.HostName != "docs.example.test" || gotYAML.RedirectAllRequestsTo.Protocol != "https" {
		t.Fatalf("unexpected redirect-all YAML: %+v", gotYAML)
	}

	// Set --file from disk with routing rules.
	cfgPath := filepath.Join(t.TempDir(), "website.json")
	cfgJSON := `{"index_document":{"suffix":"index.html"},"routing_rules":[{"condition":{"key_prefix_equals":"old/"},"redirect":{"replace_key_prefix_with":"new/","http_redirect_code":"302"}}]}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write website.json: %v", err)
	}
	code, out, errOut = run("", "bucket", "website", "set", "site-cli-bkt", "--file", cfgPath, "--addr", ms.baseURL, "--token", tok)
	if code != 0 {
		t.Fatalf("set --file failed (%d): %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "ROUTING_RULES") || !strings.Contains(out, "1") {
		t.Fatalf("expected ROUTING_RULES 1 in table output:\n%s", out)
	}

	// Set --file - from stdin.
	stdinJSON := `{"index_document":{"suffix":"home.html"}}`
	code, out, errOut = run(stdinJSON, "bucket", "website", "set", "site-cli-bkt", "--file", "-", "--addr", ms.baseURL, "--token", tok, "-o", "json")
	if code != 0 {
		t.Fatalf("set --file - failed (%d): %s %s", code, out, errOut)
	}
	if !strings.Contains(out, `"home.html"`) {
		t.Fatalf("expected home.html in JSON output:\n%s", out)
	}

	// Delete without -y fails in non-interactive mode.
	if code, _, errOut := run("", "bucket", "website", "delete", "site-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected delete without -y to fail")
	} else if !strings.Contains(errOut, "-y") {
		t.Fatalf("expected -y hint, got %q", errOut)
	}

	// Delete with -y and JSON output.
	code, out, errOut = run("", "bucket", "website", "delete", "site-cli-bkt", "-y", "--addr", ms.baseURL, "--token", tok, "-o", "json")
	if code != 0 {
		t.Fatalf("delete -y failed (%d): %s %s", code, out, errOut)
	}
	if !strings.Contains(out, `"deleted": true`) {
		t.Fatalf("delete output = %q, want deleted:true", out)
	}

	// Subsequent get returns 404.
	if code, _, _ := run("", "bucket", "website", "get", "site-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected get after delete to fail")
	}

	// Test `snowy s3 cp --website-redirect` and `snowy s3 stat`.
	code, out, errOut = run("", "key", "create", "site-s3-key", "--grants", "inherit", "--addr", ms.baseURL, "--token", tok, "-o", "json")
	if code != 0 {
		t.Fatalf("key create failed (%d): %s %s", code, out, errOut)
	}
	var keyResp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if err := json.Unmarshal([]byte(out), &keyResp); err != nil {
		t.Fatalf("unmarshal key: %v", err)
	}
	ak := keyResp.Credential.AccessKeyID
	sk := keyResp.SecretAccessKey

	localFile := filepath.Join(t.TempDir(), "redir.txt")
	if err := os.WriteFile(localFile, []byte("redirect body"), 0o600); err != nil {
		t.Fatalf("write local file: %v", err)
	}

	// Invalid --website-redirect rejected before upload.
	if code, _, errOut := run("", "s3", "cp", localFile, "s3://site-cli-bkt/bad.html", "--website-redirect", "ftp://invalid.example", "--addr", ms.baseURL, "--access-key", ak, "--secret-key", sk); code == 0 {
		t.Fatal("expected invalid --website-redirect to fail")
	} else if !strings.Contains(errOut, "invalid --website-redirect") {
		t.Fatalf("unexpected invalid --website-redirect error: %q", errOut)
	}

	// Valid upload with --website-redirect.
	if code, out, errOut := run("", "s3", "cp", localFile, "s3://site-cli-bkt/moved.html", "--website-redirect", "/destination.html", "--addr", ms.baseURL, "--access-key", ak, "--secret-key", sk); code != 0 {
		t.Fatalf("s3 cp --website-redirect failed (%d): %s %s", code, out, errOut)
	}

	// Stat table output displays WebsiteRedirectLocation.
	code, out, errOut = run("", "s3", "stat", "s3://site-cli-bkt/moved.html", "--addr", ms.baseURL, "--access-key", ak, "--secret-key", sk)
	if code != 0 {
		t.Fatalf("s3 stat failed (%d): %s %s", code, out, errOut)
	}
	if !strings.Contains(out, "WEBSITE_REDIRECT_LOCATION") || !strings.Contains(out, "/destination.html") {
		t.Fatalf("s3 stat table missing website redirect location:\n%s", out)
	}

	// Stat JSON output displays website_redirect_location.
	code, out, errOut = run("", "s3", "stat", "s3://site-cli-bkt/moved.html", "--addr", ms.baseURL, "--access-key", ak, "--secret-key", sk, "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat -o json failed (%d): %s %s", code, out, errOut)
	}
	var statResp s3StatResult
	if err := json.Unmarshal([]byte(out), &statResp); err != nil {
		t.Fatalf("unmarshal s3 stat JSON: %v", err)
	}
	if statResp.WebsiteRedirectLocation != "/destination.html" {
		t.Fatalf("WebsiteRedirectLocation = %q, want /destination.html", statResp.WebsiteRedirectLocation)
	}
}
