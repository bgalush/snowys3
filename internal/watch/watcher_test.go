package watch

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

type watchTestEnv struct {
	ctx   context.Context
	dirs  layout.Dirs
	gate  *sqlitex.WriterGate
	store *storage.Store
	act   storagetest.Actions
}

func newWatchTestEnv(t *testing.T) *watchTestEnv {
	t.Helper()
	env := storagetest.NewDBEnv(t)
	casB, err := cas.New(cas.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{Dirs: env.Dirs, Gate: env.Gate, Quota: env.Quota, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	memB := memory.New(env.Gate, env.Quota)
	store := storage.NewStore(casB, ftB, memB)
	return &watchTestEnv{
		ctx:   env.Ctx,
		dirs:  env.Dirs,
		gate:  env.Gate,
		store: store,
		act:   storagetest.NewActions(t, env.Ctx, store),
	}
}

func (e *watchTestEnv) createBucket(t *testing.T, name string, kind storage.StorageType) storage.Bucket {
	t.Helper()
	return e.act.MustCreateBucket(name, kind)
}

func (e *watchTestEnv) bucketDir(name string) string {
	return filepath.Join(e.dirs.BucketsDir, name)
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

func mustMkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", path, err)
	}
}

func mustSymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Fatalf("Symlink(%s -> %s): %v", newname, oldname, err)
	}
}

func mustRename(t *testing.T, oldpath, newpath string) {
	t.Helper()
	if err := os.Rename(oldpath, newpath); err != nil {
		t.Fatalf("Rename(%s -> %s): %v", oldpath, newpath, err)
	}
}

type recordedEvent struct {
	op     string // "catchup", "sync", "prune", "overflow"
	bucket string
	key    string
}

type recordingReconciler struct {
	mu           sync.Mutex
	events       []recordedEvent
	catchUpErr   error
	syncErr      error
	pruneErr     error
	overflowErr  error
	notifyCh     chan recordedEvent
	onCatchUp    func(ctx context.Context, b storage.Bucket) error
	onSync       func(ctx context.Context, b storage.Bucket, key string) error
	onPrune      func(ctx context.Context, b storage.Bucket, key string) error
	onMarkAndRun func(ctx context.Context, b storage.Bucket) error
}

func newRecordingReconciler() *recordingReconciler {
	return &recordingReconciler{notifyCh: make(chan recordedEvent, 256)}
}

func (r *recordingReconciler) record(ev recordedEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	select {
	case r.notifyCh <- ev:
	default:
	}
}

func (r *recordingReconciler) CatchUpScan(ctx context.Context, bucket storage.Bucket) error {
	r.record(recordedEvent{op: "catchup", bucket: bucket.Name})
	if r.onCatchUp != nil {
		return r.onCatchUp(ctx, bucket)
	}
	return r.catchUpErr
}

func (r *recordingReconciler) SyncFile(ctx context.Context, bucket storage.Bucket, relKey string) error {
	r.record(recordedEvent{op: "sync", bucket: bucket.Name, key: relKey})
	if r.onSync != nil {
		return r.onSync(ctx, bucket, relKey)
	}
	return r.syncErr
}

func (r *recordingReconciler) PrunePath(ctx context.Context, bucket storage.Bucket, relKey string) error {
	r.record(recordedEvent{op: "prune", bucket: bucket.Name, key: relKey})
	if r.onPrune != nil {
		return r.onPrune(ctx, bucket, relKey)
	}
	return r.pruneErr
}

func (r *recordingReconciler) MarkDirtyAndCatchUp(ctx context.Context, bucket storage.Bucket) error {
	r.record(recordedEvent{op: "overflow", bucket: bucket.Name})
	if r.onMarkAndRun != nil {
		return r.onMarkAndRun(ctx, bucket)
	}
	return r.overflowErr
}

func (r *recordingReconciler) snapshot() []recordedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]recordedEvent, len(r.events))
	copy(out, r.events)
	return out
}

func (r *recordingReconciler) count(op, bucket, key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ev := range r.events {
		if ev.op == op && ev.bucket == bucket && ev.key == key {
			n++
		}
	}
	return n
}

func (r *recordingReconciler) waitFor(t *testing.T, timeout time.Duration, pred func([]recordedEvent) bool, desc string) {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		if pred(r.snapshot()) {
			return
		}
		select {
		case <-r.notifyCh:
		case <-deadline.C:
			t.Fatalf("timed out after %v waiting for %s; recorded events: %+v", timeout, desc, r.snapshot())
		}
	}
}

func (r *recordingReconciler) waitCountAtLeast(t *testing.T, op, bucket, key string, minCount int, desc string) {
	t.Helper()
	r.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return r.count(op, bucket, key) >= minCount
	}, desc)
}

func (r *recordingReconciler) waitSync(t *testing.T, bucket, key string) {
	t.Helper()
	r.waitCountAtLeast(t, "sync", bucket, key, 1, "sync of "+bucket+"/"+key)
}

func (r *recordingReconciler) waitPrune(t *testing.T, bucket, key string) {
	t.Helper()
	r.waitCountAtLeast(t, "prune", bucket, key, 1, "prune of "+bucket+"/"+key)
}

func (r *recordingReconciler) waitOverflow(t *testing.T, bucket string, minCount int) {
	t.Helper()
	r.waitCountAtLeast(t, "overflow", bucket, "", minCount, "overflow recovery for "+bucket)
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestWatcher(t *testing.T, env *watchTestEnv, specStr string, debounce time.Duration) (*Watcher, *recordingReconciler) {
	t.Helper()
	spec, err := ParseSpec(specStr)
	if err != nil {
		t.Fatalf("ParseSpec(%q): %v", specStr, err)
	}
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   debounce,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	return w, rec
}

func startTestWatcher(t *testing.T, env *watchTestEnv, specStr string, debounce time.Duration) (*Watcher, *recordingReconciler) {
	t.Helper()
	w, rec := newTestWatcher(t, env, specStr, debounce)
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Watcher.Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, rec
}

func leakedWatchStacks() []string {
	buf := make([]byte, 64<<10)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	var leaked []string
	for block := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(block, "internal/watch.(*Watcher).") ||
			strings.Contains(block, "github.com/fsnotify/fsnotify.") {
			leaked = append(leaked, block)
		}
	}
	return leaked
}

func assertNoWatchGoroutines(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		leaked := leakedWatchStacks()
		if len(leaked) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("leaked watch/fsnotify goroutines (%d):\n%s", len(leaked), strings.Join(leaked, "\n---\n"))
		}
		runtime.Gosched()
	}
}

func waitTimerScheduled(t *testing.T, ch <-chan debounceKey, bucket, key string) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case dk := <-ch:
			if dk.bucket == bucket && dk.key == key {
				return
			}
		case <-deadline.C:
			t.Fatalf("timed out waiting for debounce timer %s/%s to schedule", bucket, key)
		}
	}
}

func waitDirWatched(t *testing.T, w *Watcher, ch <-chan string, bucket, absDir string) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for !w.isDirWatched(bucket, absDir) {
		select {
		case <-ch:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s to be watched", absDir)
		}
	}
}

func TestParseSpec(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		raw       string
		enabled   bool
		all       bool
		buckets   []string
		wantStr   string
		matchHit  string
		matchMiss string
	}{
		{"", false, false, nil, "", "", "photos"},
		{"   ", false, false, nil, "", "", "photos"},
		{"\t\n", false, false, nil, "", "", "photos"},
		{"*", true, true, nil, "*", "photos", ""},
		{" * ", true, true, nil, "*", "media", ""},
		{"photos", true, false, []string{"photos"}, "photos", "photos", "other"},
		{" photos , media , photos , archive.2026 ", true, false, []string{"photos", "media", "archive.2026"}, "photos,media,archive.2026", "media", "other"},
	}
	for _, tc := range validCases {
		spec, err := ParseSpec(tc.raw)
		if err != nil {
			t.Fatalf("ParseSpec(%q) err = %v", tc.raw, err)
		}
		if spec.Enabled != tc.enabled || spec.All != tc.all || !slices.Equal(spec.Buckets, tc.buckets) || spec.String() != tc.wantStr {
			t.Fatalf("ParseSpec(%q) = %+v (str=%q)", tc.raw, spec, spec.String())
		}
		if tc.matchHit != "" && !spec.Matches(tc.matchHit) {
			t.Fatalf("ParseSpec(%q) did not match %q", tc.raw, tc.matchHit)
		}
		if tc.matchMiss != "" && spec.Matches(tc.matchMiss) {
			t.Fatalf("ParseSpec(%q) unexpectedly matched %q", tc.raw, tc.matchMiss)
		}
	}

	invalid := []string{
		",", "photos,", ",photos", "photos,,media", "photos, ,media",
		"*,photos", "photos,*", "*,*", "INVALID", "ab", "snowy",
		"../etc", "photos/sub", "a..b", "192.168.1.1", "xn--bad",
	}
	for _, raw := range invalid {
		spec, err := ParseSpec(raw)
		if !errors.Is(err, ErrInvalidWatchSpec) {
			t.Errorf("ParseSpec(%q) = (%+v, %v), want ErrInvalidWatchSpec", raw, spec, err)
		}
	}
}

func TestValidateTargets(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	env.createBucket(t, "media", storage.StorageFiletree)
	env.createBucket(t, "blobs", storage.StorageCAS)
	env.createBucket(t, "ephemeral", storage.StorageMemory)

	if targets, err := ValidateTargets(env.ctx, nil, Spec{}); err != nil || targets != nil {
		t.Fatalf("ValidateTargets(disabled) = (%v, %v), want (nil, nil)", targets, err)
	}
	var typedNil *storage.Store
	if _, err := ValidateTargets(env.ctx, typedNil, Spec{Enabled: true, All: true}); err == nil {
		t.Fatal("expected error for typed-nil *storage.Store")
	}
	if _, err := ValidateTargets(env.ctx, nil, Spec{Enabled: true, All: true}); err == nil {
		t.Fatal("expected error for untyped nil store")
	}

	cases := []struct {
		name      string
		rawSpec   string
		wantNames []string
		wantErr   error
	}{
		{"wildcard_only_filetree", "*", []string{"media", "photos"}, nil},
		{"explicit_preserves_order", "photos,media", []string{"photos", "media"}, nil},
		{"missing_bucket", "photos,nonexistent", nil, ErrWatchTargetNotFound},
		{"cas_bucket", "blobs", nil, ErrWatchTargetNotFiletree},
		{"memory_bucket", "photos,ephemeral", nil, ErrWatchTargetNotFiletree},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, _ := ParseSpec(tc.rawSpec)
			targets, err := ValidateTargets(env.ctx, env.store, spec)
			if tc.wantErr != nil {
				storagetest.AssertErrIs(t, err, tc.wantErr, "ValidateTargets("+tc.rawSpec+")")
				return
			}
			if err != nil {
				t.Fatalf("ValidateTargets(%q): %v", tc.rawSpec, err)
			}
			gotNames := make([]string, len(targets))
			for i, b := range targets {
				gotNames[i] = b.Name
			}
			if !slices.Equal(gotNames, tc.wantNames) {
				t.Fatalf("targets = %v, want %v", gotNames, tc.wantNames)
			}
		})
	}
}

func TestWatcherInitialCatchUpAndCRUD(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	env.createBucket(t, "other", storage.StorageFiletree)
	env.createBucket(t, "blobs", storage.StorageCAS)

	nestedDir := filepath.Join(env.bucketDir("photos"), "albums", "2026")
	mustMkdirAll(t, nestedDir)

	w, rec := startTestWatcher(t, env, "photos", 50*time.Millisecond)
	if rec.count("catchup", "photos", "") != 1 || rec.count("catchup", "other", "") != 0 {
		t.Fatalf("unexpected initial catchup counts: photos=%d other=%d", rec.count("catchup", "photos", ""), rec.count("catchup", "other", ""))
	}

	// Create, modify, rename, delete in bucket root.
	rootFile := filepath.Join(env.bucketDir("photos"), "vacation.jpg")
	mustWriteFile(t, rootFile, "v1")
	rec.waitSync(t, "photos", "vacation.jpg")

	beforeMod := rec.count("sync", "photos", "vacation.jpg")
	mustWriteFile(t, rootFile, "v2-modified")
	rec.waitCountAtLeast(t, "sync", "photos", "vacation.jpg", beforeMod+1, "resync modified vacation.jpg")

	renamedFile := filepath.Join(env.bucketDir("photos"), "trip.jpg")
	mustRename(t, rootFile, renamedFile)
	rec.waitPrune(t, "photos", "vacation.jpg")
	rec.waitSync(t, "photos", "trip.jpg")

	if err := os.Remove(renamedFile); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	rec.waitPrune(t, "photos", "trip.jpg")

	// Nested pre-existing directory create + delete.
	nestedFile := filepath.Join(nestedDir, "beach.png")
	mustWriteFile(t, nestedFile, "png-data")
	rec.waitSync(t, "photos", "albums/2026/beach.png")
	if err := os.Remove(nestedFile); err != nil {
		t.Fatalf("Remove nested: %v", err)
	}
	rec.waitPrune(t, "photos", "albums/2026/beach.png")

	// Unwatched filetree bucket is completely ignored.
	if w.isDirWatched("other", env.bucketDir("other")) {
		t.Fatal("unwatched bucket 'other' should not have an active dir watch")
	}
	mustWriteFile(t, filepath.Join(env.bucketDir("other"), "ignored.txt"), "x")
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "barrier.txt"), "ok")
	rec.waitSync(t, "photos", "barrier.txt")
	if got := rec.count("sync", "other", "ignored.txt"); got != 0 {
		t.Fatalf("unwatched bucket 'other' triggered %d syncs, want 0", got)
	}
}

func TestWatcherBurstWritesCoalesce(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	_, rec := startTestWatcher(t, env, "photos", 120*time.Millisecond)

	target := filepath.Join(env.bucketDir("photos"), "burst.bin")
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	for range 30 {
		if _, err := f.Write([]byte("chunk-data\n")); err != nil {
			_ = f.Close()
			t.Fatalf("Write: %v", err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rec.waitSync(t, "photos", "burst.bin")
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "after-burst.txt"), "done")
	rec.waitSync(t, "photos", "after-burst.txt")
	if got := rec.count("sync", "photos", "burst.bin"); got != 1 {
		t.Fatalf("burst writes triggered %d SyncFile calls, want 1", got)
	}
}

func TestWatcherNewlyCreatedNestedSubdirRaceFree(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	_, rec := startTestWatcher(t, env, "photos", 50*time.Millisecond)

	// Back-to-back mkdir -p a/b && write a/b/file.txt with zero delay.
	deepDir := filepath.Join(env.bucketDir("photos"), "a", "b")
	mustWriteFile(t, filepath.Join(deepDir, "file.txt"), "hello")
	rec.waitSync(t, "photos", "a/b/file.txt")

	mustWriteFile(t, filepath.Join(deepDir, "later.txt"), "later")
	rec.waitSync(t, "photos", "a/b/later.txt")

	// Moving a pre-populated directory tree into the bucket discovers nested files too.
	srcTree := filepath.Join(t.TempDir(), "imported")
	mustWriteFile(t, filepath.Join(srcTree, "sub", "moved.txt"), "moved")
	mustRename(t, srcTree, filepath.Join(env.bucketDir("photos"), "imported"))
	rec.waitSync(t, "photos", "imported/sub/moved.txt")
}

func TestWatcherIgnoresStagingAndSymlinks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	mustWriteFile(t, outsideFile, "secret")
	mustSymlink(t, outsideDir, filepath.Join(env.bucketDir("photos"), "prelink-dir"))

	_, rec := startTestWatcher(t, env, "photos", 50*time.Millisecond)

	// Writes inside .snowy-staging/ and any .snowy* directory must be ignored.
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), ".snowy-staging", "put-1.tmp"), "tmp")
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), ".snowy-staging", "mp-123", "1.part"), "part")
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "sub", ".snowy-internal", "hidden.txt"), "hidden")

	// Runtime file symlink and dir symlink must be ignored.
	mustSymlink(t, outsideFile, filepath.Join(env.bucketDir("photos"), "link.txt"))
	mustSymlink(t, outsideDir, filepath.Join(env.bucketDir("photos"), "link-dir"))
	mustWriteFile(t, filepath.Join(outsideDir, "after.txt"), "escape")

	// Two sequential sentinel files flush all earlier fsnotify events and debounce windows.
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "sentinel.txt"), "ok")
	rec.waitSync(t, "photos", "sentinel.txt")
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "sentinel2.txt"), "ok2")
	rec.waitSync(t, "photos", "sentinel2.txt")

	for _, ev := range rec.snapshot() {
		if isAllowedIgnoredPathEvent(ev) {
			continue
		}
		t.Fatalf("unexpected watcher event for ignored path: %+v", ev)
	}
}

func isAllowedIgnoredPathEvent(ev recordedEvent) bool {
	if ev.op == "catchup" || ev.key == "sentinel.txt" || ev.key == "sentinel2.txt" {
		return true
	}
	return ev.op == "prune" && (ev.key == "link.txt" || ev.key == "link-dir" || ev.key == "prelink-dir")
}

func TestWatcherPrunesIndexedPathsReplacedBySymlinks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	mustWriteFile(t, outsideFile, "secret")

	subDir := filepath.Join(env.bucketDir("photos"), "album")
	mustMkdirAll(t, subDir)
	indexedFile := filepath.Join(env.bucketDir("photos"), "pic.txt")
	mustWriteFile(t, indexedFile, "v1")

	w, rec := startTestWatcher(t, env, "photos", 50*time.Millisecond)

	// 1. Atomically replace pic.txt with a symlink via rename.
	tmpLink := filepath.Join(t.TempDir(), "swap-link")
	mustSymlink(t, outsideFile, tmpLink)
	mustRename(t, tmpLink, indexedFile)
	rec.waitPrune(t, "photos", "pic.txt")
	if got := rec.count("sync", "photos", "pic.txt"); got != 0 {
		t.Fatalf("pic.txt replaced by symlink triggered %d syncs, want 0", got)
	}

	// 2. Replace watched subdirectory "album" with a symlink -> prunes "album" and stops watching.
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatalf("RemoveAll album: %v", err)
	}
	mustSymlink(t, outsideDir, subDir)
	rec.waitPrune(t, "photos", "album")

	if w.isDirWatched("photos", subDir) {
		t.Fatal("symlinked album directory must not remain watched")
	}
	mustWriteFile(t, filepath.Join(outsideDir, "escaped.txt"), "nope")
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "post-symlink-sentinel.txt"), "ok")
	rec.waitSync(t, "photos", "post-symlink-sentinel.txt")
	if got := rec.count("sync", "photos", "album/escaped.txt"); got != 0 {
		t.Fatalf("symlinked dir leaked sync for album/escaped.txt (%d)", got)
	}
}

func TestWatcherRecoversBucketRootRemovalAndRecreation(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	_, rec := startTestWatcher(t, env, "photos", 50*time.Millisecond)

	// Creating/removing an untracked sibling directory must be ignored.
	untracked := filepath.Join(env.dirs.BucketsDir, "untracked-dir")
	mustMkdirAll(t, untracked)
	if err := os.RemoveAll(untracked); err != nil {
		t.Fatalf("RemoveAll untracked: %v", err)
	}

	bucketRoot := env.bucketDir("photos")
	if err := os.RemoveAll(bucketRoot); err != nil {
		t.Fatalf("RemoveAll bucketRoot: %v", err)
	}
	rec.waitOverflow(t, "photos", 1)

	beforeRecreate := rec.count("overflow", "photos", "")
	mustMkdirAll(t, bucketRoot)
	rec.waitOverflow(t, "photos", beforeRecreate+1)

	mustWriteFile(t, filepath.Join(bucketRoot, "reborn.txt"), "live-again")
	rec.waitSync(t, "photos", "reborn.txt")
	if got := rec.count("overflow", "untracked-dir", ""); got != 0 {
		t.Fatalf("untracked-dir triggered %d recoveries, want 0", got)
	}
}

func TestWatcherDynamicBucketLifecycle(t *testing.T) {
	t.Run("wildcard_attach_cancel_and_delete", testWatcherWildcardDynamicLifecycle)
	t.Run("explicit_spec_ignores_out_of_scope", testWatcherExplicitSpecIgnoresOutOfScope)
}

func testWatcherWildcardDynamicLifecycle(t *testing.T) {
	env := newWatchTestEnv(t)
	w, rec := startTestWatcher(t, env, "*", 80*time.Millisecond)

	if len(w.WatchedBuckets()) != 0 {
		t.Fatalf("initial WatchedBuckets = %v, want empty", w.WatchedBuckets())
	}

	casBkt := env.createBucket(t, "cas-bkt", storage.StorageCAS)
	if err := w.OnBucketCreated(env.ctx, casBkt); err != nil || len(w.WatchedBuckets()) != 0 {
		t.Fatalf("OnBucketCreated(cas) err=%v watched=%v", err, w.WatchedBuckets())
	}

	dynBkt := env.createBucket(t, "dynamic", storage.StorageFiletree)
	if err := w.OnBucketCreated(env.ctx, dynBkt); err != nil {
		t.Fatalf("OnBucketCreated(dynamic): %v", err)
	}
	if !slices.Equal(w.WatchedBuckets(), []string{"dynamic"}) || rec.count("catchup", "dynamic", "") != 1 {
		t.Fatalf("after dynamic create: watched=%v catchup=%d", w.WatchedBuckets(), rec.count("catchup", "dynamic", ""))
	}

	mustWriteFile(t, filepath.Join(env.bucketDir("dynamic"), "hello.txt"), "hi")
	rec.waitSync(t, "dynamic", "hello.txt")
	if got := rec.count("overflow", "dynamic", ""); got != 0 {
		t.Fatalf("unexpected overflow recovery count for dynamic = %d", got)
	}

	controlBkt := env.createBucket(t, "control", storage.StorageFiletree)
	if err := w.OnBucketCreated(env.ctx, controlBkt); err != nil {
		t.Fatalf("OnBucketCreated(control): %v", err)
	}

	scheduledCh := make(chan debounceKey, 16)
	w.mu.Lock()
	w.onTimerScheduled = func(dk debounceKey) {
		select {
		case scheduledCh <- dk:
		default:
		}
	}
	w.mu.Unlock()

	mustWriteFile(t, filepath.Join(env.bucketDir("dynamic"), "canceled.txt"), "bye")
	waitTimerScheduled(t, scheduledCh, "dynamic", "canceled.txt")
	w.OnBucketDeleted("dynamic")

	if !slices.Equal(w.WatchedBuckets(), []string{"control"}) || w.pendingTimerCount() != 0 {
		t.Fatalf("after OnBucketDeleted: watched=%v pendingTimers=%d", w.WatchedBuckets(), w.pendingTimerCount())
	}

	mustWriteFile(t, filepath.Join(env.bucketDir("dynamic"), "after-delete.txt"), "nope")
	mustWriteFile(t, filepath.Join(env.bucketDir("control"), "barrier.txt"), "ok")
	rec.waitSync(t, "control", "barrier.txt")

	if rec.count("sync", "dynamic", "canceled.txt") != 0 || rec.count("sync", "dynamic", "after-delete.txt") != 0 {
		t.Fatalf("deleted bucket still synced: canceled=%d after=%d",
			rec.count("sync", "dynamic", "canceled.txt"), rec.count("sync", "dynamic", "after-delete.txt"))
	}
}

func testWatcherExplicitSpecIgnoresOutOfScope(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "scoped", storage.StorageFiletree)
	sw, _ := startTestWatcher(t, env, "scoped", 50*time.Millisecond)

	extraBkt := env.createBucket(t, "extra-ft", storage.StorageFiletree)
	if err := sw.OnBucketCreated(env.ctx, extraBkt); err != nil {
		t.Fatalf("scoped OnBucketCreated(extra-ft): %v", err)
	}
	if got := sw.WatchedBuckets(); !slices.Equal(got, []string{"scoped"}) {
		t.Fatalf("scoped WatchedBuckets = %v, want [scoped]", got)
	}
}

func TestWatcherOverflowRecovery(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	env.createBucket(t, "media", storage.StorageFiletree)

	w, rec := startTestWatcher(t, env, "*", 50*time.Millisecond)
	w.state.fsw.Errors <- fsnotify.ErrEventOverflow
	rec.waitOverflow(t, "photos", 1)
	rec.waitOverflow(t, "media", 1)

	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "post-overflow.txt"), "ok")
	rec.waitSync(t, "photos", "post-overflow.txt")

	// Regression check: overflow recovery clears stale watchedDirs entries before rebuilding.
	dirWatchedCh := make(chan string, 16)
	w.mu.Lock()
	w.onDirWatched = func(bucket, absDir string) {
		if bucket == "photos" {
			select {
			case dirWatchedCh <- absDir:
			default:
			}
		}
	}
	w.mu.Unlock()

	subDir := filepath.Join(env.bucketDir("photos"), "replaced-sub")
	mustMkdirAll(t, subDir)
	waitDirWatched(t, w, dirWatchedCh, "photos", subDir)

	mustRename(t, subDir, filepath.Join(t.TempDir(), "old-sub"))
	mustMkdirAll(t, subDir)
	w.mu.Lock()
	if bs, ok := w.state.buckets["photos"]; ok {
		_ = w.state.fsw.Remove(subDir)
		bs.watchedDirs[subDir] = struct{}{}
	}
	w.mu.Unlock()

	beforeOverflow := rec.count("overflow", "photos", "")
	w.state.fsw.Errors <- fsnotify.ErrEventOverflow
	rec.waitOverflow(t, "photos", beforeOverflow+1)

	mustWriteFile(t, filepath.Join(subDir, "fresh.txt"), "fresh")
	rec.waitSync(t, "photos", "replaced-sub/fresh.txt")
}

func TestWatcherCleanShutdownNoGoroutineLeaks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	t.Run("shutdown via Close with pending timers", func(t *testing.T) { testWatcherCloseWithPendingTimers(t, env) })
	t.Run("shutdown via context cancellation and Wait", func(t *testing.T) { testWatcherCancelAndWait(t, env) })
	t.Run("Start failure cleans up goroutines", func(t *testing.T) { testWatcherStartFailureCleansUp(t, env) })
	assertNoWatchGoroutines(t)
}

func testWatcherCloseWithPendingTimers(t *testing.T, env *watchTestEnv) {
	w, _ := newTestWatcher(t, env, "photos", 2*time.Second)
	scheduledCh := make(chan debounceKey, 32)
	w.onTimerScheduled = func(dk debounceKey) {
		select {
		case scheduledCh <- dk:
		default:
		}
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := w.Start(env.ctx); err == nil {
		t.Fatal("expected error calling Start twice")
	}

	for i := range 5 {
		mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "pending-"+string(rune('a'+i))+".txt"), "pending")
	}
	deadline := time.NewTimer(10 * time.Second)
	for w.pendingTimerCount() < 5 {
		select {
		case <-scheduledCh:
		case <-deadline.C:
			t.Fatalf("timed out waiting for 5 pending timers (got %d)", w.pendingTimerCount())
		}
	}
	deadline.Stop()

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := w.pendingTimerCount(); got != 0 {
		t.Fatalf("pending timers after Close = %d, want 0", got)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := w.Start(env.ctx); err == nil {
		t.Fatal("expected error calling Start after Close")
	}
}

func testWatcherCancelAndWait(t *testing.T, env *watchTestEnv) {
	w, _ := newTestWatcher(t, env, "photos", 50*time.Millisecond)
	runCtx, cancel := context.WithCancel(env.ctx)
	if err := w.Start(runCtx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	cancel()
	w.Wait()
}

func testWatcherStartFailureCleansUp(t *testing.T, env *watchTestEnv) {
	w, rec := newTestWatcher(t, env, "photos", 50*time.Millisecond)
	rec.catchUpErr = errors.New("boom")
	if err := w.Start(env.ctx); err == nil {
		t.Fatal("expected Start error when CatchUpScan fails")
	}
}

func TestWatcherDisabledNoOp(t *testing.T) {
	w, err := New(Config{})
	if err != nil {
		t.Fatalf("New disabled: %v", err)
	}
	if w.Spec().Enabled {
		t.Fatal("expected disabled spec")
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start disabled: %v", err)
	}
	if err := w.OnBucketCreated(context.Background(), storage.Bucket{Name: "photos", StorageType: storage.StorageFiletree}); err != nil {
		t.Fatalf("OnBucketCreated disabled: %v", err)
	}
	w.OnBucketDeleted("photos")
	w.Wait()
	if err := w.Close(); err != nil {
		t.Fatalf("Close disabled: %v", err)
	}
}

func TestWatcherDynamicBucketIgnoresStaleCreateEvent(t *testing.T) {
	env := newWatchTestEnv(t)
	w, rec := startTestWatcher(t, env, "*", 50*time.Millisecond)

	dynBkt := env.createBucket(t, "dynamic", storage.StorageFiletree)
	if err := w.OnBucketCreated(env.ctx, dynBkt); err != nil {
		t.Fatalf("OnBucketCreated(dynamic): %v", err)
	}

	w.handleEvent(fsnotify.Event{Name: env.bucketDir("dynamic"), Op: fsnotify.Create})
	mustWriteFile(t, filepath.Join(env.bucketDir("dynamic"), "immediate.txt"), "ok")
	rec.waitSync(t, "dynamic", "immediate.txt")
	if got := rec.count("overflow", "dynamic", ""); got != 0 {
		t.Fatalf("stale CREATE triggered %d overflow recoveries, want 0", got)
	}
}

func TestWatcherBucketRootInodeReplacementTriggersRecovery(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	w, rec := startTestWatcher(t, env, "photos", 50*time.Millisecond)

	bucketRoot := env.bucketDir("photos")
	w.mu.Lock()
	_ = w.state.fsw.Remove(w.bucketsDir)
	w.state.bucketsDirWatched = false
	_ = w.state.fsw.Remove(bucketRoot)
	w.mu.Unlock()

	mustRename(t, bucketRoot, filepath.Join(t.TempDir(), "old-photos"))
	mustMkdirAll(t, bucketRoot)
	if w.isBucketRootWatchCurrent("photos") {
		t.Fatal("isBucketRootWatchCurrent = true after inode replacement, want false")
	}

	before := rec.count("overflow", "photos", "")
	w.handleBucketRootEvent("photos", fsnotify.Create)
	rec.waitOverflow(t, "photos", before+1)
	if !w.isBucketRootWatchCurrent("photos") {
		t.Fatal("isBucketRootWatchCurrent = false after recovery reattach, want true")
	}

	mustWriteFile(t, filepath.Join(bucketRoot, "after-replace.txt"), "synced")
	rec.waitSync(t, "photos", "after-replace.txt")
	if got := rec.count("overflow", "photos", ""); got != before+1 {
		t.Fatalf("overflow recovery count = %d, want %d", got, before+1)
	}
}

func TestWatcherRootReplacedMidAttachTriggersRecovery(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	w, rec := newTestWatcher(t, env, "photos", 50*time.Millisecond)

	var swapped atomic.Bool
	w.onAfterAddRootWatch = func(bucket, absDir string) {
		if bucket == "photos" && swapped.CompareAndSwap(false, true) {
			_ = w.state.fsw.Remove(w.bucketsDir)
			w.state.bucketsDirWatched = false
			_ = w.state.fsw.Remove(absDir)
			if err := os.Rename(absDir, filepath.Join(t.TempDir(), "old-mid-attach")); err != nil {
				t.Errorf("Rename mid-attach: %v", err)
				return
			}
			if err := os.MkdirAll(absDir, 0o700); err != nil {
				t.Errorf("MkdirAll mid-attach: %v", err)
			}
		}
	}

	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if !swapped.Load() {
		t.Fatal("expected mid-attach root swap hook to fire")
	}

	rec.waitOverflow(t, "photos", 1)
	if !w.isBucketRootWatchCurrent("photos") {
		t.Fatal("isBucketRootWatchCurrent = false after mid-attach recovery")
	}
	mustWriteFile(t, filepath.Join(env.bucketDir("photos"), "post-mid-attach.txt"), "ok")
	rec.waitSync(t, "photos", "post-mid-attach.txt")
}

func TestWatcherRootReplacedDuringDynamicAttachTriggersRecovery(t *testing.T) {
	env := newWatchTestEnv(t)
	w, rec := startTestWatcher(t, env, "*", 50*time.Millisecond)

	bkt := env.createBucket(t, "dyn-replace", storage.StorageFiletree)
	bucketRoot := env.bucketDir("dyn-replace")

	w.mu.Lock()
	_ = w.state.fsw.Remove(w.bucketsDir)
	w.state.bucketsDirWatched = false
	w.mu.Unlock()

	var replaced atomic.Bool
	w.onDirWatched = func(bucket, absDir string) {
		if bucket == "dyn-replace" && absDir == bucketRoot && replaced.CompareAndSwap(false, true) {
			w.mu.Lock()
			_ = w.state.fsw.Remove(bucketRoot)
			w.mu.Unlock()
			if err := os.Rename(bucketRoot, filepath.Join(t.TempDir(), "old-dyn-root")); err != nil {
				t.Errorf("Rename dyn-replace during attach: %v", err)
				return
			}
			if err := os.MkdirAll(bucketRoot, 0o700); err != nil {
				t.Errorf("MkdirAll replacement dyn-replace: %v", err)
				return
			}
			w.handleBucketRootEvent("dyn-replace", fsnotify.Create)
		}
	}

	if err := w.OnBucketCreated(env.ctx, bkt); err != nil {
		t.Fatalf("OnBucketCreated: %v", err)
	}
	if !replaced.Load() {
		t.Fatal("expected root replacement during dynamic attach")
	}

	rec.waitOverflow(t, "dyn-replace", 1)
	if !w.isBucketRootWatchCurrent("dyn-replace") {
		t.Fatal("isBucketRootWatchCurrent = false after dynamic-attach recovery")
	}
	mustWriteFile(t, filepath.Join(bucketRoot, "after-dyn-replace.txt"), "ok")
	rec.waitSync(t, "dyn-replace", "after-dyn-replace.txt")
}

func TestFiletreeReconcilerMissingFileAndDeletedBucket(t *testing.T) {
	env := newWatchTestEnv(t)
	bkt := env.createBucket(t, "rec-bkt", storage.StorageFiletree)
	rec := NewFiletreeReconciler(env.dirs, env.gate)

	// SyncFile indexes existing file, then deletes tracked row when file vanishes before hash.
	gonePath := filepath.Join(env.bucketDir(bkt.Name), "gone.txt")
	mustWriteFile(t, gonePath, "ephemeral")
	if err := rec.SyncFile(env.ctx, bkt, "gone.txt"); err != nil {
		t.Fatalf("SyncFile(add): %v", err)
	}
	env.act.MustHead(bkt.Name, "gone.txt")

	if err := os.Remove(gonePath); err != nil {
		t.Fatalf("Remove gone.txt: %v", err)
	}
	if err := rec.SyncFile(env.ctx, bkt, "gone.txt"); err != nil {
		t.Fatalf("SyncFile(missing): %v", err)
	}
	_, headErr := env.store.HeadObject(env.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "gone.txt"})
	storagetest.AssertErrIs(t, headErr, storage.ErrNoSuchKey, "SyncFile should prune vanished file")

	// MarkDirtyAndCatchUp indexes disk tree and clears dirty_scan; PrunePath removes subtree.
	mustWriteFile(t, filepath.Join(env.bucketDir(bkt.Name), "dir", "a.txt"), "alpha")
	mustWriteFile(t, filepath.Join(env.bucketDir(bkt.Name), "dir", "b.txt"), "beta")
	if err := rec.MarkDirtyAndCatchUp(env.ctx, bkt); err != nil {
		t.Fatalf("MarkDirtyAndCatchUp: %v", err)
	}
	env.act.MustHead(bkt.Name, "dir/a.txt")
	gotBkt, err := env.store.GetBucket(env.ctx, bkt.Name)
	if err != nil || gotBkt.DirtyScan {
		t.Fatalf("bucket after MarkDirtyAndCatchUp = (%+v, %v), want dirty_scan=false", gotBkt, err)
	}
	if err := rec.PrunePath(env.ctx, bkt, "dir"); err != nil {
		t.Fatalf("PrunePath: %v", err)
	}
	_, dirErr := env.store.HeadObject(env.ctx, storage.HeadObjectInput{Bucket: bkt.Name, Key: "dir/a.txt"})
	storagetest.AssertErrIs(t, dirErr, storage.ErrNoSuchKey, "PrunePath should delete subtree")

	// Remove on-disk subtree and delete the bucket concurrently: all 4 reconciler methods must swallow ErrNoSuchBucket.
	if err := os.RemoveAll(filepath.Join(env.bucketDir(bkt.Name), "dir")); err != nil {
		t.Fatalf("RemoveAll dir: %v", err)
	}
	if err := env.store.DeleteBucket(env.ctx, bkt.Name); err != nil {
		t.Fatalf("DeleteBucket: %v", err)
	}
	mustWriteFile(t, filepath.Join(env.bucketDir(bkt.Name), "ghost.txt"), "ghost")
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{"CatchUpScan", func() error { return rec.CatchUpScan(env.ctx, bkt) }},
		{"SyncFile_existing", func() error { return rec.SyncFile(env.ctx, bkt, "ghost.txt") }},
		{"SyncFile_missing", func() error { return rec.SyncFile(env.ctx, bkt, "missing.txt") }},
		{"PrunePath", func() error { return rec.PrunePath(env.ctx, bkt, "dir") }},
		{"MarkDirtyAndCatchUp", func() error { return rec.MarkDirtyAndCatchUp(env.ctx, bkt) }},
	} {
		if err := tc.fn(); err != nil {
			t.Fatalf("%s on deleted bucket err = %v, want nil", tc.name, err)
		}
	}
}
