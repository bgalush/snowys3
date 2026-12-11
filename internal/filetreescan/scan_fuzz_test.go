package filetreescan

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/storage/filetree"
)

func setupFuzzScanRoot(f *testing.F) *os.Root {
	f.Helper()
	baseDir := f.TempDir()
	bucketDir := filepath.Join(baseDir, "fuzz-bucket")
	if err := os.MkdirAll(filepath.Join(bucketDir, "dir", "sub"), 0o700); err != nil {
		f.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bucketDir, "dir", "sub", "ok.txt"), []byte("ok"), 0o600); err != nil {
		f.Fatalf("WriteFile ok.txt: %v", err)
	}
	outsideFile := filepath.Join(baseDir, "outside-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		f.Fatalf("WriteFile outside: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Symlink(outsideFile, filepath.Join(bucketDir, "symlink-escape.txt"))
		_ = os.Symlink(baseDir, filepath.Join(bucketDir, "symlink-dir"))
	}

	root, err := os.OpenRoot(bucketDir)
	if err != nil {
		f.Fatalf("os.OpenRoot: %v", err)
	}
	f.Cleanup(func() { _ = root.Close() })
	return root
}

func assertSanitizedScanKey(t *testing.T, root *os.Root, k string) {
	t.Helper()
	safe, err := filetree.SafePath(k)
	if err != nil || safe != k {
		t.Fatalf("sanitized key %q failed SafePath: safe=%q err=%v", k, safe, err)
	}
	for seg := range strings.SplitSeq(k, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".snowy") {
			t.Fatalf("sanitized key %q contains forbidden segment %q", k, seg)
		}
	}

	info, isSym, lstatErr := lstatNoSymlinkPath(root, k)
	isKnownSymlink := k == "symlink-escape.txt" || k == "symlink-dir" || strings.HasPrefix(k, "symlink-dir/")
	if runtime.GOOS != "windows" && isKnownSymlink && lstatErr == nil && !isSym && info != nil {
		t.Fatalf("symlink path %q resolved without symlink detection", k)
	}
	_, _ = isTrackedObjectMissingOnDisk(root, k)
}

func assertUnsanitizedKeySafety(t *testing.T, root *os.Root, rawKey1, afterKey string) {
	t.Helper()
	_ = inferContentType(rawKey1)
	_ = shouldDescendDir(rawKey1, afterKey)
	missing, missErr := isTrackedObjectMissingOnDisk(root, rawKey1)
	isEscape := rawKey1 == "symlink-escape.txt" || rawKey1 == "symlink-dir/outside-secret.txt"
	if runtime.GOOS != "windows" && isEscape && missErr == nil && !missing {
		t.Fatalf("symlink escape %q reported as present regular file", rawKey1)
	}
}

func FuzzSanitizeAndScanPaths(f *testing.F) {
	root := setupFuzzScanRoot(f)

	seeds := []struct {
		k1, k2, after string
	}{
		{"", "", ""},
		{".", "..", ""},
		{"../outside-secret.txt", "dir/../../outside-secret.txt", "dir/"},
		{"dir/sub/ok.txt", "dir/sub/ok.txt", "dir/"},
		{".snowy-staging/tmp.part", "dir/.snowy-hidden/x", ""},
		{"symlink-escape.txt", "symlink-dir/outside-secret.txt", "s"},
		{"foo\x00bar", "a\\b\\c", "a/"},
		{"a//b", "/leading/slash", ""},
		{"2026-12-10/event:1.json", "nested/file.PNG", "2026"},
	}
	for _, s := range seeds {
		f.Add(s.k1, s.k2, s.after)
	}

	f.Fuzz(func(t *testing.T, rawKey1, rawKey2, afterKey string) {
		keys, skipped := sanitizeAndDedupKeys([]string{rawKey1, rawKey2, rawKey1})
		if len(keys) > 2 {
			t.Fatalf("sanitizeAndDedupKeys returned %d keys for 2 distinct inputs", len(keys))
		}
		if skipped < 0 {
			t.Fatalf("negative skipped count: %d", skipped)
		}
		for _, k := range keys {
			assertSanitizedScanKey(t, root, k)
		}
		assertUnsanitizedKeySafety(t, root, rawKey1, afterKey)
	})
}
