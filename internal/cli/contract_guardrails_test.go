package cli

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/storage/layout"
)

func TestServeFlagsHaveDocsAndSecretFileSymmetry(t *testing.T) {
	t.Parallel()

	docsPath := filepath.Join("..", "..", "site", "content", "docs", "reference", "configuration.md")
	rawDocs, err := os.ReadFile(docsPath)
	if err != nil {
		t.Fatalf("read %s: %v", docsPath, err)
	}
	docs := string(rawDocs)

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	serveCmd := findSubcommand(t, root, "serve")

	flagCount := 0
	serveCmd.Flags().VisitAll(func(f *pflag.Flag) {
		flagCount++
		envVar := "SNOWY_SERVER_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if !strings.HasSuffix(f.Name, "-file") {
			if !strings.Contains(docs, "`--"+f.Name+"`") {
				t.Errorf("serve flag --%s is missing from %s", f.Name, docsPath)
			}
			if !strings.Contains(docs, "`"+envVar+"`") {
				t.Errorf("serve env var %s is missing from %s", envVar, docsPath)
			}
		} else {
			base := strings.TrimSuffix(f.Name, "-file")
			if serveCmd.Flags().Lookup(base) == nil {
				t.Errorf("secret-file flag --%s has no matching --%s flag", f.Name, base)
			}
		}
	})
	if flagCount < 70 {
		t.Fatalf("expected >=70 serve flags, got %d", flagCount)
	}
}

func TestExtendedHostBoundaryAndRotateFlagPartition(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)

	auditHash, _, err := root.Find([]string{"audit", "hash"})
	if err != nil {
		t.Fatalf("find audit hash: %v", err)
	}
	assertFlagsAbsent(t, auditHash, []string{"data-dir", "db-dir", "addr", "token", "profile", "ca-cert", "insecure"}, nil)

	hc := findSubcommand(t, root, "healthcheck")
	assertFlagsAbsent(t, hc, []string{"data-dir", "db-dir", "addr", "token", "profile"}, nil)

	for _, name := range []string{"init", "login"} {
		cmd := findSubcommand(t, root, name)
		assertFlagsAbsent(t, cmd, []string{"token"}, nil)
	}

	rotCmd, _, err := root.Find([]string{"encryption", "rotate"})
	if err != nil {
		t.Fatalf("find encryption rotate: %v", err)
	}
	allowed := map[string]bool{"offline": true, "dry-run": true, "output": true, "quiet": true}
	for _, f := range onlineRotateOnlyFlags {
		allowed[f] = true
	}
	for _, f := range offlineRotateOnlyFlags {
		allowed[f] = true
	}
	rotCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !allowed[f.Name] {
			t.Errorf("encryption rotate flag --%s is not in onlineRotateOnlyFlags, offlineRotateOnlyFlags, or shared set", f.Name)
		}
	})
}

func TestNonBoolShorthandsMatchScanShortOutputCluster(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	allowedValueShorthands := map[string]bool{"o": true, "f": true}

	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		check := func(f *pflag.Flag) {
			if f.Shorthand == "" || f.Value.Type() == "bool" {
				return
			}
			if !allowedValueShorthands[f.Shorthand] {
				t.Errorf("command %q registers non-bool shorthand -%s (--%s); update scanShortOutputCluster in internal/cli/errors.go",
					cmd.CommandPath(), f.Shorthand, f.Name)
			}
		}
		cmd.Flags().VisitAll(check)
		cmd.PersistentFlags().VisitAll(check)
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func TestStructuredExitCodesS3LockAndYAMLErrorEnvelope(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		err        error
		wantExit   int
		wantCode   string
		wantS3Code string
	}{
		{"S3 SignatureDoesNotMatch", &s3CLIError{StatusCode: http.StatusForbidden, Code: "SignatureDoesNotMatch", Message: "bad sig"}, ExitAuth, "unauthorized", "SignatureDoesNotMatch"},
		{"S3 InvalidAccessKeyId", &s3CLIError{StatusCode: http.StatusForbidden, Code: "InvalidAccessKeyId", Message: "missing key"}, ExitAuth, "unauthorized", "InvalidAccessKeyId"},
		{"S3 AccessDenied", &s3CLIError{StatusCode: http.StatusForbidden, Code: "AccessDenied", Message: "denied"}, ExitAuth, "forbidden", "AccessDenied"},
		{"S3 NoSuchKey", &s3CLIError{StatusCode: http.StatusNotFound, Code: "NoSuchKey", Message: "not found"}, ExitNotFound, "not_found", "NoSuchKey"},
		{"S3 BucketNotEmpty", &s3CLIError{StatusCode: http.StatusConflict, Code: "BucketNotEmpty", Message: "not empty"}, ExitConflict, "conflict", "BucketNotEmpty"},
		{"S3 InvalidArgument", &s3CLIError{StatusCode: http.StatusBadRequest, Code: "InvalidArgument", Message: "bad arg"}, ExitUsage, "invalid_argument", "InvalidArgument"},
		{"layout ErrLocked", layout.ErrLocked, ExitConflict, "lock_held", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ce := classifyError(tc.err)
			if ce.ExitCode != tc.wantExit || ce.Code != tc.wantCode {
				t.Fatalf("classifyError(%v) = (exit=%d, code=%q), want (exit=%d, code=%q)",
					tc.err, ce.ExitCode, ce.Code, tc.wantExit, tc.wantCode)
			}
			if tc.wantS3Code != "" {
				details, ok := ce.Details.(map[string]any)
				if !ok || details["s3_code"] != tc.wantS3Code {
					t.Fatalf("expected s3_code=%q in details, got %#v", tc.wantS3Code, ce.Details)
				}
			}
		})
	}

	// Verify 409 APIError.RunID appears in error.details and -o yaml renders valid YAML error envelope.
	scanConflict := &APIError{StatusCode: http.StatusConflict, Message: "scan already active", RunID: "scan-123"}
	ce := classifyError(scanConflict)
	if ce.ExitCode != ExitConflict {
		t.Fatalf("scan conflict exit = %d, want %d", ce.ExitCode, ExitConflict)
	}
	details, ok := ce.Details.(map[string]any)
	if !ok || details["run_id"] != "scan-123" {
		t.Fatalf("expected run_id in details, got %#v", ce.Details)
	}

	var stderr strings.Builder
	if code := writeErrorOutput(&stderr, OutputYAML, scanConflict); code != ExitConflict {
		t.Fatalf("writeErrorOutput exit = %d, want %d", code, ExitConflict)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(stderr.String()), &parsed); err != nil {
		t.Fatalf("invalid YAML error output: %v\n%s", err, stderr.String())
	}
	errObj, ok := parsed["error"].(map[string]any)
	if !ok || errObj["code"] != "conflict" {
		t.Fatalf("unexpected YAML error envelope: %#v", parsed)
	}
}

func TestBucketLifecycleGetHonorsExplicitEmptyOverrides(t *testing.T) {
	isolateHome(t)

	// Save a profile with a bogus ca-cert and token.
	pf := ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {
				Addr:   "http://127.0.0.1:9999",
				Token:  "profile-tok",
				CACert: "/nonexistent/profile-ca.pem",
			},
		},
	}
	if err := SaveProfiles(os.LookupEnv, pf); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	// Explicit --token="" must override profile token and fail with ExitAuth (3), not try the bogus CA or profile token.
	res := execCLI(nil, "bucket", "lifecycle", "get", "mybkt", "--token=", "--ca-cert=")
	if res.Code != ExitAuth {
		t.Fatalf("bucket lifecycle get --token='' --ca-cert='' = %+v, want exit %d", res, ExitAuth)
	}
	if !strings.Contains(res.Stderr, "authentication token is required") {
		t.Fatalf("unexpected stderr: %s", res.Stderr)
	}
}

func TestPR85ReviewRegressions(t *testing.T) {
	// 1. overlayAWSS3EnvFallback must not mix a SNOWY/profile access key with an ambient AWS secret key.
	cfg := S3ClientConfig{AccessKeyID: "SNOWY_PARTIAL"}
	lookup := mapEnvLookup(map[string]string{
		"AWS_ACCESS_KEY_ID":     "AWS_AK",
		"AWS_SECRET_ACCESS_KEY": "AWS_SK",
		"AWS_SESSION_TOKEN":     "AWS_ST",
	})
	overlayAWSS3EnvFallback(&cfg, nil, lookup)
	if cfg.AccessKeyID != "SNOWY_PARTIAL" || cfg.SecretAccessKey != "" || cfg.SessionToken != "" {
		t.Fatalf("AWS fallback mixed credential halves: %+v", cfg)
	}

	// 2. s3 cp/mv to stdout ('-') rejects -o json and -o yaml with ExitUsage (2).
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "stream-bkt", "cas")
	if res := execCLI(strings.NewReader("payload"), "s3", "cp", "-", "s3://stream-bkt/doc.txt"); res.Code != 0 {
		t.Fatalf("seed upload failed: %+v", res)
	}
	for _, fmtName := range []string{"json", "yaml"} {
		if res := execCLI(nil, "s3", "cp", "s3://stream-bkt/doc.txt", "-", "-o", fmtName); res.Code != ExitUsage || res.Stdout != "" {
			t.Fatalf("s3 cp to '-' with -o %s = %+v, want ExitUsage and empty stdout", fmtName, res)
		}
	}

	// 3. s3 mv to stdout ('-') is rejected cleanly with ExitUsage (2) without deleting the source object.
	mvRes := execCLI(nil, "s3", "mv", "s3://stream-bkt/doc.txt", "-")
	if mvRes.Code != ExitUsage || mvRes.Stdout != "" {
		t.Fatalf("s3 mv to '-' = %+v, want ExitUsage and empty stdout", mvRes)
	}
	if statRes := execCLI(nil, "s3", "stat", "s3://stream-bkt/doc.txt"); statRes.Code != 0 {
		t.Fatalf("source object must remain intact after rejected s3 mv to '-': %+v", statRes)
	}
}
