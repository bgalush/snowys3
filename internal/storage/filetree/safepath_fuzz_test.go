package filetree

import (
	"errors"
	"path"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestSafePathValidAndInvalid(t *testing.T) {
	valid := []string{
		"a",
		"a.txt",
		"a/b/c.txt",
		"2026-12-06T03:00:00Z/event.json",
		"dir:with:colon/file:1.bin",
		"unicode-雪/データ.parquet",
		".hidden/file",
		".snow/file",
		".snowx/file",
		"foo..bar/baz..qux",
		"a/..hidden/b",
		"space name/sub dir/item.tar.gz",
	}
	for _, key := range valid {
		got, err := SafePath(key)
		if err != nil {
			t.Errorf("SafePath(%q) unexpected error: %v", key, err)
			continue
		}
		if got != key {
			t.Errorf("SafePath(%q) = %q, want %q", key, got, key)
		}
	}

	invalid := []string{
		"",
		"/",
		"//",
		"/leading.txt",
		"trailing/",
		"a//b",
		".",
		"..",
		"./a",
		"a/.",
		"a/./b",
		"../a",
		"a/..",
		"a/../b",
		"a\\b",
		"\\",
		"a\x00b",
		"\x00",
		"invalid/\xff\xfe/utf8",
		"\x80",
		".snowy",
		".snowy-staging",
		".snowy-staging/put-123.tmp",
		".snowy.tmp",
		"dir/.snowy",
		"dir/.snowy-staging/file",
		"dir/.snowyfoo/bar",
	}
	for _, key := range invalid {
		got, err := SafePath(key)
		if !errors.Is(err, storage.ErrInvalidKey) {
			t.Errorf("SafePath(%q) = (%q, %v), want ErrInvalidKey", key, got, err)
		}
	}
}

func FuzzSafePath(f *testing.F) {
	seeds := []string{
		"",
		"a.txt",
		"a/b/c.txt",
		"2026-12-06T03:43:46Z/snapshot:1.json",
		"/",
		"/abs/path",
		"trailing/",
		"a//b",
		".",
		"..",
		"a/./b",
		"a/../b",
		"a\\b",
		"a\x00b",
		"\xff\xfe",
		"dir/\x80/bad",
		".snowy",
		".snowy-staging",
		".snowy-staging/put-1.tmp",
		"sub/.snowy.tmp",
		"unicode/雪.bin",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, key string) {
		got, err := SafePath(key)
		if err != nil {
			if !errors.Is(err, storage.ErrInvalidKey) {
				t.Fatalf("SafePath(%q) err = %v, want ErrInvalidKey", key, err)
			}
			return
		}

		if got != key {
			t.Fatalf("SafePath(%q) = %q, want exact match", key, got)
		}
		if got == "" || !utf8.ValidString(got) {
			t.Fatalf("accepted empty or invalid UTF-8 key: %q", got)
		}
		if strings.ContainsRune(got, 0) || strings.ContainsRune(got, '\\') {
			t.Fatalf("accepted null byte or backslash: %q", got)
		}
		if strings.HasPrefix(got, "/") || strings.HasSuffix(got, "/") {
			t.Fatalf("accepted leading/trailing slash: %q", got)
		}
		if path.Clean(got) != got {
			t.Fatalf("accepted non-clean path: %q (clean=%q)", got, path.Clean(got))
		}
		for seg := range strings.SplitSeq(got, "/") {
			if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".snowy") {
				t.Fatalf("accepted forbidden segment %q in %q", seg, got)
			}
		}
	})
}
