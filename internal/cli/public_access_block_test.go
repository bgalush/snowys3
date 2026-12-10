package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

func TestResolveServeConfigDefaultBlockPublicAccess(t *testing.T) {
	t.Parallel()

	t.Run("default true", func(t *testing.T) {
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
		if !cfg.Security.DefaultBlockPublicAccess {
			t.Fatal("DefaultBlockPublicAccess = false, want true by default")
		}
	})

	t.Run("env var disables flag", func(t *testing.T) {
		fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var f serveFlagValues
		f.bind(fs)
		if err := fs.Parse(nil); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		cfg, err := ResolveServeConfig(fs, &f, func(k string) (string, bool) {
			if k == "SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS" {
				return "false", true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("ResolveServeConfig: %v", err)
		}
		if cfg.Security.DefaultBlockPublicAccess {
			t.Fatal("DefaultBlockPublicAccess = true, want false from env var")
		}
	})

	t.Run("explicit CLI flag overrides env var", func(t *testing.T) {
		fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
		var f serveFlagValues
		f.bind(fs)
		if err := fs.Parse([]string{"--default-block-public-access=false"}); err != nil {
			t.Fatalf("parse flags: %v", err)
		}
		cfg, err := ResolveServeConfig(fs, &f, func(k string) (string, bool) {
			if k == "SNOWY_SERVER_DEFAULT_BLOCK_PUBLIC_ACCESS" {
				return "true", true
			}
			return "", false
		})
		if err != nil {
			t.Fatalf("ResolveServeConfig: %v", err)
		}
		if cfg.Security.DefaultBlockPublicAccess {
			t.Fatal("DefaultBlockPublicAccess = true, want false from explicit CLI flag override")
		}
	})
}

func TestBucketPublicAccessBlockCLICommands(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	ms := startManagedServer(t, t.TempDir(), true, "", nil, true)

	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Execute(args, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// Login as admin.
	code, out, errOut := run("login", "--addr", ms.baseURL, "--username", "admin", "--password", "admin-pass-12345", "--no-save", "-o", "json")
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

	// Create a bucket.
	if code, out, errOut := run("bucket", "create", "pab-cli-bkt", "--addr", ms.baseURL, "--token", tok); code != 0 {
		t.Fatalf("bucket create failed (%d): %s %s", code, out, errOut)
	}

	// Get when unset -> non-zero (404).
	if code, _, errOut := run("bucket", "public-access-block", "get", "pab-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected non-zero exit when public access block is unset")
	} else if !strings.Contains(errOut, "not found") {
		t.Fatalf("unexpected error for unset PAB: %q", errOut)
	}

	// Set with no flags -> validation error.
	if code, _, errOut := run("bucket", "public-access-block", "set", "pab-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected error when no flags passed to set")
	} else if !strings.Contains(errOut, "at least one") {
		t.Fatalf("unexpected set validation error: %q", errOut)
	}

	// Set --all with table output.
	code, out, errOut = run("bucket", "public-access-block", "set", "pab-cli-bkt", "--all", "--addr", ms.baseURL, "--token", tok)
	if code != 0 {
		t.Fatalf("set --all failed (%d): %s %s", code, out, errOut)
	}
	for _, want := range []string{"BLOCK_PUBLIC_ACLS", "IGNORE_PUBLIC_ACLS", "BLOCK_PUBLIC_POLICY", "RESTRICT_PUBLIC_BUCKETS", "true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("table output missing %q:\n%s", want, out)
		}
	}

	// Get JSON output.
	code, out, errOut = run("bucket", "public-access-block", "get", "pab-cli-bkt", "--addr", ms.baseURL, "--token", tok, "-o", "json")
	if code != 0 {
		t.Fatalf("get -o json failed (%d): %s %s", code, out, errOut)
	}
	var got apiBucketPublicAccessBlock
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal get JSON: %v", err)
	}
	if got.Bucket != "pab-cli-bkt" || !got.BlockPublicAcls || !got.IgnorePublicAcls || !got.BlockPublicPolicy || !got.RestrictPublicBuckets {
		t.Fatalf("get -o json = %+v, want all true", got)
	}

	// Set --all with selective override (--restrict-public-buckets=false) and YAML output.
	code, out, errOut = run(
		"bucket", "public-access-block", "set", "pab-cli-bkt",
		"--all", "--restrict-public-buckets=false",
		"--addr", ms.baseURL, "--token", tok, "-o", "yaml",
	)
	if code != 0 {
		t.Fatalf("set selective override failed (%d): %s %s", code, out, errOut)
	}
	var gotYAML apiBucketPublicAccessBlock
	if err := yaml.Unmarshal([]byte(out), &gotYAML); err != nil {
		t.Fatalf("unmarshal YAML: %v", err)
	}
	if !gotYAML.BlockPublicAcls || !gotYAML.IgnorePublicAcls || !gotYAML.BlockPublicPolicy || gotYAML.RestrictPublicBuckets {
		t.Fatalf("set selective override YAML = %+v, want true/true/true/false", gotYAML)
	}

	// Delete without -y in non-interactive mode must fail.
	if code, _, errOut := run("bucket", "public-access-block", "delete", "pab-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected delete without -y to fail in non-interactive mode")
	} else if !strings.Contains(errOut, "-y") {
		t.Fatalf("expected -y hint, got %q", errOut)
	}

	// Delete with -y and JSON output.
	code, out, errOut = run("bucket", "public-access-block", "delete", "pab-cli-bkt", "-y", "--addr", ms.baseURL, "--token", tok, "-o", "json")
	if code != 0 {
		t.Fatalf("delete -y failed (%d): %s %s", code, out, errOut)
	}
	if !strings.Contains(out, `"deleted": true`) {
		t.Fatalf("delete -o json output = %q, want deleted:true", out)
	}

	// Subsequent get returns 404.
	if code, _, _ := run("bucket", "public-access-block", "get", "pab-cli-bkt", "--addr", ms.baseURL, "--token", tok); code == 0 {
		t.Fatal("expected get after delete to fail with 404")
	}
}
