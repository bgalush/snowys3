package docgen_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/docgen"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/s3"
)

func TestReplaceBlockAndHeadingValidation(t *testing.T) {
	t.Parallel()

	src := "# Intro\n\nKeep me.\n\n<!-- BEGIN GENERATED: demo -->\nold\n<!-- END GENERATED: demo -->\n\nFooter.\n"
	got, err := docgen.ReplaceBlock(src, "demo", "### Clean heading\n\n| A | B |\n| :--- | :--- |\n| 1 | 2 |\n")
	if err != nil {
		t.Fatalf("ReplaceBlock: %v", err)
	}
	want := "# Intro\n\nKeep me.\n\n<!-- BEGIN GENERATED: demo -->\n### Clean heading\n\n| A | B |\n| :--- | :--- |\n| 1 | 2 |\n<!-- END GENERATED: demo -->\n\nFooter.\n"
	if got != want {
		t.Fatalf("ReplaceBlock mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// Idempotent second pass.
	got2, err := docgen.ReplaceBlock(got, "demo", "### Clean heading\n\n| A | B |\n| :--- | :--- |\n| 1 | 2 |\n")
	if err != nil || got2 != got {
		t.Fatalf("second ReplaceBlock failed or changed output: err=%v", err)
	}

	// Disallowed headings fail.
	for _, bad := range []string{"### Flags (`serve`)\n", "### Serve (flags)\n"} {
		if _, err := docgen.ReplaceBlock(src, "demo", bad); err == nil {
			t.Errorf("ReplaceBlock accepted disallowed heading %q", bad)
		}
	}

	// Hash lines inside fenced code blocks with parens/backticks are allowed.
	fenced := "```sh\n# comment with (parens) and `backticks`\n```\n"
	if err := docgen.ValidateHeadings(fenced); err != nil {
		t.Errorf("ValidateHeadings rejected comment inside fenced code block: %v", err)
	}

	// Marker errors.
	if _, err := docgen.ReplaceBlock("no markers here", "demo", "ok"); err == nil {
		t.Error("expected error for missing begin marker")
	}
	if _, err := docgen.ReplaceBlock("<!-- BEGIN GENERATED: demo -->\nonly begin", "demo", "ok"); err == nil {
		t.Error("expected error for missing end marker")
	}
	if _, err := docgen.ReplaceBlock("<!-- END GENERATED: demo -->\n<!-- BEGIN GENERATED: demo -->", "demo", "ok"); err == nil {
		t.Error("expected error for reversed markers")
	}
	if _, err := docgen.ReplaceBlock("<!-- BEGIN GENERATED: demo -->\n<!-- BEGIN GENERATED: demo -->\n<!-- END GENERATED: demo -->", "demo", "ok"); err == nil {
		t.Error("expected error for duplicate begin marker")
	}
}

func TestRenderCLICommandsDeterministicAndComplete(t *testing.T) {
	t.Parallel()

	first := docgen.RenderCLICommands()
	second := docgen.RenderCLICommands()
	if first != second {
		t.Fatal("RenderCLICommands() is not deterministic")
	}
	if err := docgen.ValidateHeadings(first); err != nil {
		t.Fatalf("RenderCLICommands() produced invalid heading: %v", err)
	}
	if strings.Contains(first, "### Additional commands") {
		t.Error("RenderCLICommands() fell back to Additional commands; map new top-level commands explicitly in cliSectionSpecs")
	}
	for _, needle := range []string{
		"### Server and host commands",
		"### Auth, status, and profiles",
		"### Buckets and storage",
		"### Access control and credentials",
		"### Webhooks",
		"### S3 object client",
		"### Utilities and shell completions",
		"`snowy serve`",
		"`snowy restore <snapshot-file>`",
		"`snowy s3 cp <src> <dst>`",
		"<details>",
		"<summary>Flags for snowy s3 cp</summary>",
		"<summary>Flags for snowy completion</summary>",
		"`--no-descriptions`",
	} {
		if !strings.Contains(first, needle) {
			t.Errorf("RenderCLICommands() missing %q", needle)
		}
	}
}

func TestRenderServeConfigDeterministic(t *testing.T) {
	t.Parallel()

	first, err := docgen.RenderServeConfig()
	if err != nil {
		t.Fatalf("RenderServeConfig() error: %v", err)
	}
	second, err := docgen.RenderServeConfig()
	if err != nil {
		t.Fatalf("second RenderServeConfig() error: %v", err)
	}
	if first != second {
		t.Fatal("RenderServeConfig() is not deterministic")
	}
	if err := docgen.ValidateHeadings(first); err != nil {
		t.Fatalf("RenderServeConfig() produced invalid heading: %v", err)
	}
	for _, needle := range []string{
		"### Core and storage layout",
		"### Security and bootstrap",
		"### Quotas and limits",
		"### Maintenance and backups",
		"### Logging and audit",
		"### Networking and TLS",
		"### Webhooks and notifications",
		"`--listen`",
		"`SNOWY_SERVER_LISTEN`",
		"`--master-key` / `--master-key-file`",
		"`SNOWY_SERVER_MASTER_KEY` / `SNOWY_SERVER_MASTER_KEY_FILE`",
	} {
		if !strings.Contains(first, needle) {
			t.Errorf("RenderServeConfig() missing %q", needle)
		}
	}
}

func TestRenderS3SubresourcesAndManifestParsers(t *testing.T) {
	t.Parallel()

	sub := docgen.RenderS3Subresources()
	for _, name := range s3.AllowedSubresources() {
		if !strings.Contains(sub, name) {
			t.Errorf("RenderS3Subresources() missing %q", name)
		}
	}

	tmp := t.TempDir()
	passlist := filepath.Join(tmp, "tigris.txt")
	if err := os.WriteFile(passlist, []byte("# header comment\n\nPutObject\nCreateBucket\nPresignGetObject\nCustomOp\n"), 0o600); err != nil {
		t.Fatalf("write passlist: %v", err)
	}
	matrix, err := docgen.RenderS3TigrisMatrix(passlist)
	if err != nil {
		t.Fatalf("RenderS3TigrisMatrix: %v", err)
	}
	for _, needle := range []string{"**4**", "`PutObject`", "`CreateBucket`", "`PresignGetObject`", "`CustomOp`", "**Other operations**"} {
		if !strings.Contains(matrix, needle) {
			t.Errorf("RenderS3TigrisMatrix missing %q\n%s", needle, matrix)
		}
	}

	exclusions := filepath.Join(tmp, "ceph.txt")
	exContent := strings.Join([]string{
		"# Pinned commit:  abcdef1234567890",
		"# -----------------------------------------------------------------------------",
		"# 1. Supported Feature",
		"# Already supported; zero exclusions.",
		"# -----------------------------------------------------------------------------",
		"",
		"# -----------------------------------------------------------------------------",
		"# 2. Out of Scope Feature",
		"# Core CRUD is supported.",
		"# Excluded here:",
		"# - transition: storage-class transitions (501).",
		"# - legacy_v1: legacy XML format.",
		"# -----------------------------------------------------------------------------",
		"foo_pattern",
		"bar_pattern",
		"",
		"# -----------------------------------------------------------------------------",
		"# 3. Bullet-Only Section",
		"# - first_diff: wrapped explanation",
		"#   continued on next line.",
		"# - second_diff: another note.",
		"# -----------------------------------------------------------------------------",
		"baz_pattern",
	}, "\n") + "\n"
	if err := os.WriteFile(exclusions, []byte(exContent), 0o600); err != nil {
		t.Fatalf("write exclusions: %v", err)
	}
	nonGoals, err := docgen.RenderS3NonGoals(exclusions)
	if err != nil {
		t.Fatalf("RenderS3NonGoals: %v", err)
	}
	if strings.Contains(nonGoals, "Supported Feature") {
		t.Errorf("RenderS3NonGoals should skip 0-pattern sections:\n%s", nonGoals)
	}
	if strings.Contains(nonGoals, "continued on next line") {
		t.Errorf("RenderS3NonGoals leaked wrapped bullet continuation:\n%s", nonGoals)
	}
	for _, needle := range []string{"`abcdef123456`", "**3** active exclusion patterns", "**Out of Scope Feature**", "Core CRUD is supported.", "Excluded: transition: storage-class transitions (501).", "legacy_v1: legacy XML format.", "**Bullet-Only Section**", "Covers 2 itemized"} {
		if !strings.Contains(nonGoals, needle) {
			t.Errorf("RenderS3NonGoals missing %q\n%s", needle, nonGoals)
		}
	}
}

func TestRenderPrometheusMetricsMatchesCatalog(t *testing.T) {
	t.Parallel()

	out := docgen.RenderPrometheusMetrics()
	if err := docgen.ValidateHeadings(out); err != nil {
		t.Fatalf("RenderPrometheusMetrics() invalid heading: %v", err)
	}
	for _, m := range metrics.Catalog() {
		if !strings.Contains(out, "`"+m.Name+"`") {
			t.Errorf("RenderPrometheusMetrics() missing metric %q", m.Name)
		}
	}
	if !strings.Contains(out, "| — |") {
		t.Error("RenderPrometheusMetrics() missing em-dash for label-free metrics")
	}
}

func TestRunGenerateCheckDriftAndMissingTarget(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	writeFile("tests/conformance/tigris_passlist.txt", "# comment\nPutObject\n")
	writeFile("tests/conformance/ceph_s3_tests_exclusions.txt", "# Pinned commit: 112233445566\n# ------------\n# 1. Sample\n# Out of scope.\n# ------------\nsample_pat\n")
	writeFile("site/content/docs/reference/cli.md", "# CLI\n\n<!-- BEGIN GENERATED: cli-commands -->\n<!-- END GENERATED: cli-commands -->\n")
	writeFile("site/content/docs/reference/configuration.md", "# Config\n\n<!-- BEGIN GENERATED: serve-config -->\n<!-- END GENERATED: serve-config -->\n")
	writeFile("site/content/docs/reference/s3-compatibility.md", "# S3\n\n<!-- BEGIN GENERATED: s3-subresources -->\n<!-- END GENERATED: s3-subresources -->\n\n<!-- BEGIN GENERATED: s3-tigris-matrix -->\n<!-- END GENERATED: s3-tigris-matrix -->\n\n<!-- BEGIN GENERATED: s3-non-goals -->\n<!-- END GENERATED: s3-non-goals -->\n")
	writeFile("site/content/docs/operations/metrics.md", "# Metrics\n\n<!-- BEGIN GENERATED: prometheus-metrics -->\n<!-- END GENERATED: prometheus-metrics -->\n")

	// Check must fail before generating.
	var stderr bytes.Buffer
	if err := docgen.Run(docgen.Options{RepoRoot: tmp, Check: true, Stderr: &stderr}); err == nil {
		t.Fatal("expected --check to fail before generation")
	}
	if !strings.Contains(stderr.String(), "DRIFT:") {
		t.Errorf("expected DRIFT diff output, got:\n%s", stderr.String())
	}

	// Default mode generates all 4 targets cleanly.
	var stdout bytes.Buffer
	if err := docgen.Run(docgen.Options{RepoRoot: tmp, Stdout: &stdout}); err != nil {
		t.Fatalf("Run generate: %v", err)
	}

	// Check now passes with zero drift.
	stderr.Reset()
	if err := docgen.Run(docgen.Options{RepoRoot: tmp, Check: true, Stderr: &stderr}); err != nil {
		t.Fatalf("Run --check after generate: %v\nstderr:\n%s", err, stderr.String())
	}

	// Failing on a later target must not partially write earlier drifted targets.
	staleCLI := "# CLI\n\n<!-- BEGIN GENERATED: cli-commands -->\nstale\n<!-- END GENERATED: cli-commands -->\n"
	writeFile("site/content/docs/reference/cli.md", staleCLI)
	if err := os.Remove(filepath.Join(tmp, "site/content/docs/operations/metrics.md")); err != nil {
		t.Fatalf("remove metrics.md: %v", err)
	}
	if err := docgen.Run(docgen.Options{RepoRoot: tmp}); err == nil {
		t.Fatal("expected generate to fail when target file is missing")
	}
	afterFail, err := os.ReadFile(filepath.Join(tmp, "site/content/docs/reference/cli.md"))
	if err != nil {
		t.Fatalf("read cli.md after failed run: %v", err)
	}
	if string(afterFail) != staleCLI {
		t.Error("failed docgen.Run partially overwrote earlier target cli.md")
	}
	if err := docgen.Run(docgen.Options{RepoRoot: tmp, Check: true}); err == nil {
		t.Fatal("expected --check to fail when target file is missing")
	}
}

func TestHugoVersionMatchesReleaseManifest(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")
	manifestRaw, err := os.ReadFile(filepath.Join(repoRoot, ".release-please-manifest.json"))
	if err != nil {
		t.Fatalf("read release-please manifest: %v", err)
	}
	var manifest map[string]string
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("parse release-please manifest: %v", err)
	}
	wantVersion := manifest["."]
	if wantVersion == "" {
		t.Fatal("release-please manifest missing root '.' version")
	}

	hugoRaw, err := os.ReadFile(filepath.Join(repoRoot, "site", "hugo.yaml"))
	if err != nil {
		t.Fatalf("read site/hugo.yaml: %v", err)
	}
	re := regexp.MustCompile(`(?m)^\s*version:\s*"([^"]+)"`)
	match := re.FindSubmatch(hugoRaw)
	if len(match) < 2 {
		t.Fatal("site/hugo.yaml missing params.version")
	}
	if got := string(match[1]); got != wantVersion {
		t.Errorf("site/hugo.yaml params.version = %q, want %q (from .release-please-manifest.json)", got, wantVersion)
	}
}

func TestRepoGeneratedDocsAreUpToDate(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")
	var stderr bytes.Buffer
	if err := docgen.Run(docgen.Options{RepoRoot: repoRoot, Check: true, Stderr: &stderr}); err != nil {
		t.Fatalf("repo generated docs out of date: %v\n%s", err, stderr.String())
	}
}
