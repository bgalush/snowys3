package naming_test

import (
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/naming"
)

func TestValidBucketName(t *testing.T) {
	t.Parallel()
	valid := []string{
		"abc",
		"metrics",
		"healthz",
		"my.dotted.bucket",
		"xet-xorbs-2026",
		strings.Repeat("a", 63),
	}
	for _, name := range valid {
		if !naming.ValidBucketName(name) {
			t.Errorf("ValidBucketName(%q) = false, want true", name)
		}
	}

	invalid := []string{
		"",
		"ab",
		"snowy",
		strings.Repeat("a", 64),
		"-leading",
		"trailing-",
		".leading",
		"trailing.",
		"double..dot",
		"dot.-hyphen",
		"hyphen-.dot",
		"UpperCase",
		"under_score",
		"192.168.1.1",
		"xn--punycode",
		"sthree-reserved",
		"amzn-s3-demo-bucket",
		"my-bucket-s3alias",
		"my-bucket--ol-s3",
		"my-bucket.mrap",
		"my-bucket--x-s3",
		"my-bucket--table-s3",
	}
	for _, name := range invalid {
		if naming.ValidBucketName(name) {
			t.Errorf("ValidBucketName(%q) = true, want false", name)
		}
	}
}

func TestValidResourceSlug(t *testing.T) {
	t.Parallel()
	valid := []string{"ro", "alice", "ci-runner-01", strings.Repeat("z", 63)}
	for _, s := range valid {
		if !naming.ValidResourceSlug(s) {
			t.Errorf("ValidResourceSlug(%q) = false, want true", s)
		}
	}

	invalid := []string{"", "a", "-ab", "ab-", "a.b", "a_b", "@alice", "Alice", strings.Repeat("z", 64)}
	for _, s := range invalid {
		if naming.ValidResourceSlug(s) {
			t.Errorf("ValidResourceSlug(%q) = true, want false", s)
		}
	}
}

func FuzzValidBucketName(f *testing.F) {
	for _, seed := range []string{"", "snowy", "metrics", "my.bucket", "192.168.0.1", "a..b", "xn--test"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := naming.ValidBucketName(s)
		if got {
			if len(s) < 3 || len(s) > 63 || s == "snowy" || strings.Contains(s, "..") {
				t.Fatalf("ValidBucketName(%q) accepted invalid input", s)
			}
		}
	})
}

func FuzzValidResourceSlug(f *testing.F) {
	for _, seed := range []string{"", "a", "ro", "alice-1", "bad.dot", "@user"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := naming.ValidResourceSlug(s)
		if got {
			if len(s) < 2 || len(s) > 63 || strings.ContainsAny(s, "._@$/ ") {
				t.Fatalf("ValidResourceSlug(%q) accepted invalid input", s)
			}
		}
	})
}
