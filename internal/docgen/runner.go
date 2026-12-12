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
	var drifted []string

	for _, target := range targets {
		changed, err := processTarget(opts, target)
		if err != nil {
			return err
		}
		if changed {
			drifted = append(drifted, target.relPath)
		}
	}

	if opts.Check && len(drifted) > 0 {
		return fmt.Errorf("generated documentation is out of date in %d file(s): %s (run `mise run docs:gen`)",
			len(drifted), strings.Join(drifted, ", "))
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
					render: func() (string, error) { return RenderServeConfig(), nil },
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

func processTarget(opts Options, target targetSpec) (bool, error) {
	fullPath := filepath.Join(opts.RepoRoot, target.relPath)
	raw, err := os.ReadFile(filepath.Clean(fullPath))
	if err != nil {
		return false, fmt.Errorf("read target %s: %w", target.relPath, err)
	}

	original := string(raw)
	updated := original
	for _, block := range target.blocks {
		body, err := block.render()
		if err != nil {
			return false, fmt.Errorf("render block %q for %s: %w", block.name, target.relPath, err)
		}
		updated, err = ReplaceBlock(updated, block.name, body)
		if err != nil {
			return false, fmt.Errorf("update block %q in %s: %w", block.name, target.relPath, err)
		}
	}

	if updated == original {
		return false, nil
	}

	if opts.Check {
		_, _ = fmt.Fprintf(opts.Stderr, "DRIFT: %s\n%s\n", target.relPath, formatLineDiff(original, updated, 20))
		return true, nil
	}

	//nolint:gosec // G306: documentation Markdown files are intentionally world-readable (0644)
	if err := os.WriteFile(fullPath, []byte(updated), 0o644); err != nil {
		return false, fmt.Errorf("write target %s: %w", target.relPath, err)
	}
	_, _ = fmt.Fprintf(opts.Stdout, "updated %s\n", target.relPath)
	return true, nil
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
