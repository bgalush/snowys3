package docgen

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Options controls docgen execution.
type Options struct {
	RepoRoot string
	Check    bool
	Stdout   io.Writer
	Stderr   io.Writer
}

type blockSpec struct {
	name   string
	render func() (string, error)
}

type targetSpec struct {
	relPath string
	blocks  []blockSpec
}

// Run executes documentation generation or drift verification across all targets.
func Run(opts Options) error {
	if opts.RepoRoot == "" {
		opts.RepoRoot = "."
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}

	targets := buildTargets(opts.RepoRoot)
	prepared := make([]preparedTarget, 0, len(targets))
	var drifted []string

	for _, target := range targets {
		plan, err := prepareTarget(opts.RepoRoot, target)
		if err != nil {
			return err
		}
		if plan.changed {
			drifted = append(drifted, target.relPath)
			prepared = append(prepared, plan)
		}
	}

	if opts.Check {
		for _, plan := range prepared {
			_, _ = fmt.Fprintf(opts.Stderr, "DRIFT: %s\n%s\n", plan.relPath, formatLineDiff(plan.original, plan.updated, 20))
		}
		if len(drifted) > 0 {
			return fmt.Errorf("generated documentation is out of date in %d file(s): %s (run `mise run docs:gen`)",
				len(drifted), strings.Join(drifted, ", "))
		}
		return nil
	}

	for _, plan := range prepared {
		if err := writeFileAtomic(plan.fullPath, []byte(plan.updated)); err != nil {
			return fmt.Errorf("write target %s: %w", plan.relPath, err)
		}
		_, _ = fmt.Fprintf(opts.Stdout, "updated %s\n", plan.relPath)
	}
	return nil
}

func buildTargets(repoRoot string) []targetSpec {
	passlistPath := filepath.Join(repoRoot, "tests", "conformance", "tigris_passlist.txt")
	exclusionsPath := filepath.Join(repoRoot, "tests", "conformance", "ceph_s3_tests_exclusions.txt")

	return []targetSpec{
		{
			relPath: filepath.Join("site", "content", "docs", "reference", "cli.md"),
			blocks: []blockSpec{
				{
					name:   "cli-commands",
					render: func() (string, error) { return RenderCLICommands(), nil },
				},
			},
		},
		{
			relPath: filepath.Join("site", "content", "docs", "reference", "configuration.md"),
			blocks: []blockSpec{
				{
					name:   "serve-config",
					render: RenderServeConfig,
				},
			},
		},
		{
			relPath: filepath.Join("site", "content", "docs", "reference", "s3-compatibility.md"),
			blocks: []blockSpec{
				{
					name:   "s3-subresources",
					render: func() (string, error) { return RenderS3Subresources(), nil },
				},
				{
					name:   "s3-tigris-matrix",
					render: func() (string, error) { return RenderS3TigrisMatrix(passlistPath) },
				},
				{
					name:   "s3-non-goals",
					render: func() (string, error) { return RenderS3NonGoals(exclusionsPath) },
				},
			},
		},
		{
			relPath: filepath.Join("site", "content", "docs", "operations", "metrics.md"),
			blocks: []blockSpec{
				{
					name:   "prometheus-metrics",
					render: func() (string, error) { return RenderPrometheusMetrics(), nil },
				},
			},
		},
	}
}

type preparedTarget struct {
	relPath  string
	fullPath string
	original string
	updated  string
	changed  bool
}

func prepareTarget(repoRoot string, target targetSpec) (preparedTarget, error) {
	fullPath := filepath.Join(repoRoot, target.relPath)
	raw, err := os.ReadFile(filepath.Clean(fullPath))
	if err != nil {
		return preparedTarget{}, fmt.Errorf("read target %s: %w", target.relPath, err)
	}

	original := string(raw)
	updated := original
	for _, block := range target.blocks {
		body, err := block.render()
		if err != nil {
			return preparedTarget{}, fmt.Errorf("render block %q for %s: %w", block.name, target.relPath, err)
		}
		updated, err = ReplaceBlock(updated, block.name, body)
		if err != nil {
			return preparedTarget{}, fmt.Errorf("update block %q in %s: %w", block.name, target.relPath, err)
		}
	}

	return preparedTarget{
		relPath:  target.relPath,
		fullPath: fullPath,
		original: original,
		updated:  updated,
		changed:  updated != original,
	}, nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".docgen-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	//nolint:gosec // G302: documentation Markdown files are intentionally world-readable (0644)
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func formatLineDiff(actual, expected string, maxChanges int) string {
	actLines := strings.Split(actual, "\n")
	expLines := strings.Split(expected, "\n")
	maxLen := max(len(actLines), len(expLines))

	var b strings.Builder
	shown := 0
	for i := range maxLen {
		var a, e string
		hasA := i < len(actLines)
		hasE := i < len(expLines)
		if hasA {
			a = actLines[i]
		}
		if hasE {
			e = expLines[i]
		}
		if hasA && hasE && a == e {
			continue
		}
		if shown >= maxChanges {
			b.WriteString("  ... (additional differing lines omitted)\n")
			break
		}
		fmt.Fprintf(&b, "  line %d:\n", i+1)
		if hasA {
			fmt.Fprintf(&b, "  - %s\n", a)
		}
		if hasE {
			fmt.Fprintf(&b, "  + %s\n", e)
		}
		shown++
	}
	if b.Len() == 0 {
		return errors.New("content differs").Error()
	}
	return strings.TrimRight(b.String(), "\n")
}
