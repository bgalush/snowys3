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
	"github.com/bgalush/snowys3/internal/storage/quota"
	"github.com/bgalush/snowys3/internal/testutil"
)

type watchTestEnv struct {
	ctx   context.Context
	dirs  layout.Dirs
	store *storage.Store
}

func newWatchTestEnv(t *testing.T) *watchTestEnv {
	t.Helper()

	dataDir := t.TempDir()
	dirs, err := layout.Resolve(layout.Options{DataDir: dataDir})
	if err != nil {
		t.Fatalf("layout.Resolve: %v", err)
	}
	if err := dirs.Ensure(); err != nil {
		t.Fatalf("dirs.Ensure: %v", err)
	}

	_, ctx := testutil.OpenMigratedApp(t, dirs.DataDir, dirs.DBPath())

	gate := sqlitex.NewWriterGate()
	qm := quota.NewManager(quota.Config{
		DBDir:      dirs.DBDir,
		CASDir:     dirs.CASDir,
		BucketsDir: dirs.BucketsDir,
	})
	casB, err := cas.New(cas.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("cas.New: %v", err)
	}
	ftB, err := filetree.New(filetree.Config{Dirs: dirs, Gate: gate, Quota: qm, DevMode: true})
	if err != nil {
		t.Fatalf("filetree.New: %v", err)
	}
	memB := memory.New(gate, qm)

	return &watchTestEnv{
		ctx:   ctx,
		dirs:  dirs,
		store: storage.NewStore(casB, ftB, memB),
	}
}

func (e *watchTestEnv) createBucket(t *testing.T, name string, kind storage.StorageType) storage.Bucket {
	t.Helper()
	bkt, err := e.store.CreateBucket(e.ctx, storage.CreateBucketInput{
		Name:        name,
		StorageType: kind,
	})
	if err != nil {
		t.Fatalf("CreateBucket(%q, %q): %v", name, kind, err)
	}
	return bkt
}

func (e *watchTestEnv) bucketDir(name string) string {
	return filepath.Join(e.dirs.BucketsDir, name)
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
	return &recordingReconciler{
		notifyCh: make(chan recordedEvent, 256),
	}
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

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestParseSpec(t *testing.T) {
	t.Parallel()

	t.Run("disabled on empty or whitespace", func(t *testing.T) {
		for _, raw := range []string{"", "   ", "\t\n"} {
			spec, err := ParseSpec(raw)
			if err != nil {
				t.Fatalf("ParseSpec(%q) unexpected error: %v", raw, err)
			}
			if spec.Enabled || spec.All || len(spec.Buckets) != 0 {
				t.Fatalf("ParseSpec(%q) = %+v, want disabled", raw, spec)
			}
			if spec.Matches("photos") {
				t.Fatalf("disabled spec should not match any bucket")
			}
			if spec.String() != "" {
				t.Fatalf("disabled spec.String() = %q, want empty", spec.String())
			}
		}
	})

	t.Run("wildcard all", func(t *testing.T) {
		for _, raw := range []string{"*", " * "} {
			spec, err := ParseSpec(raw)
			if err != nil {
				t.Fatalf("ParseSpec(%q) unexpected error: %v", raw, err)
			}
			if !spec.Enabled || !spec.All || len(spec.Buckets) != 0 {
				t.Fatalf("ParseSpec(%q) = %+v, want Enabled+All", raw, spec)
			}
			if !spec.Matches("photos") || !spec.Matches("media") {
				t.Fatalf("wildcard spec should match all buckets")
			}
			if spec.String() != "*" {
				t.Fatalf("wildcard spec.String() = %q, want '*'", spec.String())
			}
		}
	})

	t.Run("single and csv deduplicated", func(t *testing.T) {
		spec, err := ParseSpec("photos")
		if err != nil {
			t.Fatalf("ParseSpec(photos): %v", err)
		}
		if !spec.Enabled || spec.All || !slices.Equal(spec.Buckets, []string{"photos"}) {
			t.Fatalf("ParseSpec(photos) = %+v", spec)
		}

		spec, err = ParseSpec(" photos , media , photos , archive.2026 ")
		if err != nil {
			t.Fatalf("ParseSpec(csv): %v", err)
		}
		want := []string{"photos", "media", "archive.2026"}
		if !spec.Enabled || spec.All || !slices.Equal(spec.Buckets, want) {
			t.Fatalf("ParseSpec(csv) = %+v, want %v", spec, want)
		}
		if !spec.Matches("media") || spec.Matches("other") {
			t.Fatalf("spec.Matches mismatch for %+v", spec)
		}
		if spec.String() != "photos,media,archive.2026" {
			t.Fatalf("spec.String() = %q", spec.String())
		}
	})

	t.Run("rejects invalid specs", func(t *testing.T) {
		invalid := []string{
			",",
			"photos,",
			",photos",
			"photos,,media",
			"photos, ,media",
			"*,photos",
			"photos,*",
			"*,*",
			"INVALID",
			"ab",
			"snowy",
			"../etc",
			"photos/sub",
			"a..b",
			"192.168.1.1",
			"xn--bad",
		}
		for _, raw := range invalid {
			spec, err := ParseSpec(raw)
			if err == nil {
				t.Errorf("ParseSpec(%q) succeeded with %+v, want error", raw, spec)
				continue
			}
			if !errors.Is(err, ErrInvalidWatchSpec) {
				t.Errorf("ParseSpec(%q) err = %v, want ErrInvalidWatchSpec", raw, err)
			}
		}
	})
}

func TestValidateTargets(t *testing.T) {
	env := newWatchTestEnv(t)

	ftPhotos := env.createBucket(t, "photos", storage.StorageFiletree)
	ftMedia := env.createBucket(t, "media", storage.StorageFiletree)
	_ = env.createBucket(t, "blobs", storage.StorageCAS)
	_ = env.createBucket(t, "ephemeral", storage.StorageMemory)

	t.Run("disabled spec returns nil", func(t *testing.T) {
		targets, err := ValidateTargets(env.ctx, nil, Spec{})
		if err != nil {
			t.Fatalf("ValidateTargets disabled: %v", err)
		}
		if targets != nil {
			t.Fatalf("targets = %v, want nil", targets)
		}
	})

	t.Run("nil store rejected when enabled", func(t *testing.T) {
		var typedNil *storage.Store
		if _, err := ValidateTargets(env.ctx, typedNil, Spec{Enabled: true, All: true}); err == nil {
			t.Fatal("expected error for typed-nil *storage.Store")
		}
		if _, err := ValidateTargets(env.ctx, nil, Spec{Enabled: true, All: true}); err == nil {
			t.Fatal("expected error for untyped nil store")
		}
	})

	t.Run("wildcard selects only filetree buckets", func(t *testing.T) {
		spec, err := ParseSpec("*")
		if err != nil {
			t.Fatalf("ParseSpec: %v", err)
		}
		targets, err := ValidateTargets(env.ctx, env.store, spec)
		if err != nil {
			t.Fatalf("ValidateTargets(*): %v", err)
		}
		gotNames := make([]string, 0, len(targets))
		for _, b := range targets {
			gotNames = append(gotNames, b.Name)
		}
		want := []string{ftMedia.Name, ftPhotos.Name} // ListBuckets orders ASC
		if !slices.Equal(gotNames, want) {
			t.Fatalf("targets = %v, want %v", gotNames, want)
		}
	})

	t.Run("explicit valid filetree buckets preserve spec order", func(t *testing.T) {
		spec, err := ParseSpec("photos,media")
		if err != nil {
			t.Fatalf("ParseSpec: %v", err)
		}
		targets, err := ValidateTargets(env.ctx, env.store, spec)
		if err != nil {
			t.Fatalf("ValidateTargets: %v", err)
		}
		if len(targets) != 2 || targets[0].Name != "photos" || targets[1].Name != "media" {
			t.Fatalf("targets = %+v, want [photos media]", targets)
		}
	})

	t.Run("missing bucket fails fast", func(t *testing.T) {
		spec, _ := ParseSpec("photos,nonexistent")
		_, err := ValidateTargets(env.ctx, env.store, spec)
		if !errors.Is(err, ErrWatchTargetNotFound) {
			t.Fatalf("err = %v, want ErrWatchTargetNotFound", err)
		}
	})

	t.Run("cas bucket fails fast", func(t *testing.T) {
		spec, _ := ParseSpec("blobs")
		_, err := ValidateTargets(env.ctx, env.store, spec)
		if !errors.Is(err, ErrWatchTargetNotFiletree) {
			t.Fatalf("err = %v, want ErrWatchTargetNotFiletree", err)
		}
	})

	t.Run("memory bucket fails fast", func(t *testing.T) {
		spec, _ := ParseSpec("photos,ephemeral")
		_, err := ValidateTargets(env.ctx, env.store, spec)
		if !errors.Is(err, ErrWatchTargetNotFiletree) {
			t.Fatalf("err = %v, want ErrWatchTargetNotFiletree", err)
		}
	})
}

func TestWatcherInitialCatchUpAndCRUD(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)
	env.createBucket(t, "other", storage.StorageFiletree)
	env.createBucket(t, "blobs", storage.StorageCAS)

	// Pre-create a nested subdirectory before Start so initial recursive watch covers it.
	nestedDir := filepath.Join(env.bucketDir("photos"), "albums", "2026")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	spec, err := ParseSpec("photos")
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// 1. Initial catch-up scan ran synchronously on Start for photos only.
	if got := rec.count("catchup", "photos", ""); got != 1 {
		t.Fatalf("initial catchup count for photos = %d, want 1", got)
	}
	if got := rec.count("catchup", "other", ""); got != 0 {
		t.Fatalf("initial catchup count for unwatched bucket other = %d, want 0", got)
	}

	// 2. Create file in bucket root -> SyncFile.
	rootFile := filepath.Join(env.bucketDir("photos"), "vacation.jpg")
	if err := os.WriteFile(rootFile, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFile root: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "vacation.jpg") >= 1
	}, "sync of vacation.jpg")

	// 3. Modify existing file -> SyncFile increments.
	beforeMod := rec.count("sync", "photos", "vacation.jpg")
	if err := os.WriteFile(rootFile, []byte("v2-modified"), 0o600); err != nil {
		t.Fatalf("WriteFile modify: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "vacation.jpg") > beforeMod
	}, "resync of modified vacation.jpg")

	// 4. Rename file -> PrunePath(old) + SyncFile(new).
	renamedFile := filepath.Join(env.bucketDir("photos"), "trip.jpg")
	if err := os.Rename(rootFile, renamedFile); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "vacation.jpg") >= 1 &&
			rec.count("sync", "photos", "trip.jpg") >= 1
	}, "rename prune+sync")

	// 5. Delete file -> PrunePath.
	if err := os.Remove(renamedFile); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "trip.jpg") >= 1
	}, "prune of deleted trip.jpg")

	// 6. Nested pre-existing directory create + delete -> SyncFile + PrunePath.
	nestedFile := filepath.Join(nestedDir, "beach.png")
	if err := os.WriteFile(nestedFile, []byte("png-data"), 0o600); err != nil {
		t.Fatalf("WriteFile nested: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "albums/2026/beach.png") >= 1
	}, "sync of nested albums/2026/beach.png")

	if err := os.Remove(nestedFile); err != nil {
		t.Fatalf("Remove nested: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "albums/2026/beach.png") >= 1
	}, "prune of nested albums/2026/beach.png")

	// 7. Writes in unwatched filetree bucket 'other' are completely ignored.
	if w.isDirWatched("other", env.bucketDir("other")) {
		t.Fatal("unwatched bucket 'other' should not have an active dir watch")
	}
	if err := os.WriteFile(filepath.Join(env.bucketDir("other"), "ignored.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile other: %v", err)
	}
	// Write a sentinel file in the watched bucket and wait for it to sync through the
	// full fsnotify -> debounce -> worker pipeline as a deterministic barrier.
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "barrier.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile barrier: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "barrier.txt") >= 1
	}, "sync of photos/barrier.txt after unwatched write")
	if got := rec.count("sync", "other", "ignored.txt"); got != 0 {
		t.Fatalf("unwatched bucket 'other' triggered %d syncs, want 0", got)
	}
}

func TestWatcherBurstWritesCoalesce(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   120 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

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

	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "burst.bin") >= 1
	}, "coalesced sync of burst.bin")

	// Write a sentinel file and wait for it to sync through a full subsequent debounce
	// cycle to ensure no duplicate trailing syncs fire for burst.bin.
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "after-burst.txt"), []byte("done"), 0o600); err != nil {
		t.Fatalf("WriteFile after-burst: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "after-burst.txt") >= 1
	}, "sync of after-burst.txt sentinel")
	if got := rec.count("sync", "photos", "burst.bin"); got != 1 {
		t.Fatalf("burst writes triggered %d SyncFile calls, want 1", got)
	}
}

func TestWatcherNewlyCreatedNestedSubdirRaceFree(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// Back-to-back mkdir -p a/b && write a/b/file.txt with zero delay.
	deepDir := filepath.Join(env.bucketDir("photos"), "a", "b")
	if err := os.MkdirAll(deepDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deepDir, "file.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile a/b/file.txt: %v", err)
	}

	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "a/b/file.txt") >= 1
	}, "sync of a/b/file.txt")

	// Subsequent file created in the dynamically watched a/b dir is also observed.
	if err := os.WriteFile(filepath.Join(deepDir, "later.txt"), []byte("later"), 0o600); err != nil {
		t.Fatalf("WriteFile a/b/later.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "a/b/later.txt") >= 1
	}, "sync of a/b/later.txt")

	// Moving a pre-populated directory tree into the bucket discovers nested files too.
	srcTree := filepath.Join(t.TempDir(), "imported")
	if err := os.MkdirAll(filepath.Join(srcTree, "sub"), 0o700); err != nil {
		t.Fatalf("MkdirAll srcTree: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcTree, "sub", "moved.txt"), []byte("moved"), 0o600); err != nil {
		t.Fatalf("WriteFile moved.txt: %v", err)
	}
	if err := os.Rename(srcTree, filepath.Join(env.bucketDir("photos"), "imported")); err != nil {
		t.Fatalf("Rename dir into bucket: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "imported/sub/moved.txt") >= 1
	}, "sync of imported/sub/moved.txt")
}

func TestWatcherIgnoresStagingAndSymlinks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile outside: %v", err)
	}

	// Pre-existing symlinked directory before Start must never be watched.
	preLinkDir := filepath.Join(env.bucketDir("photos"), "prelink-dir")
	if err := os.Symlink(outsideDir, preLinkDir); err != nil {
		t.Fatalf("Symlink prelink-dir: %v", err)
	}

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// 1. Writes inside .snowy-staging/ and any .snowy* directory must be ignored.
	stagingDir := filepath.Join(env.bucketDir("photos"), ".snowy-staging", "mp-123")
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		t.Fatalf("MkdirAll staging: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), ".snowy-staging", "put-1.tmp"), []byte("tmp"), 0o600); err != nil {
		t.Fatalf("WriteFile staging tmp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stagingDir, "1.part"), []byte("part"), 0o600); err != nil {
		t.Fatalf("WriteFile staging part: %v", err)
	}
	nestedSnowy := filepath.Join(env.bucketDir("photos"), "sub", ".snowy-internal")
	if err := os.MkdirAll(nestedSnowy, 0o700); err != nil {
		t.Fatalf("MkdirAll nested snowy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedSnowy, "hidden.txt"), []byte("hidden"), 0o600); err != nil {
		t.Fatalf("WriteFile hidden: %v", err)
	}

	// 2. Runtime file symlink and dir symlink must be ignored.
	if err := os.Symlink(outsideFile, filepath.Join(env.bucketDir("photos"), "link.txt")); err != nil {
		t.Fatalf("Symlink link.txt: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(env.bucketDir("photos"), "link-dir")); err != nil {
		t.Fatalf("Symlink link-dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "after.txt"), []byte("escape"), 0o600); err != nil {
		t.Fatalf("WriteFile outside after: %v", err)
	}

	// 3. Write two sequential sentinel files and wait for both to settle so every
	// earlier fsnotify event and debounce window has fully drained.
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "sentinel.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile sentinel: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "sentinel.txt") >= 1
	}, "sync of sentinel.txt")

	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "sentinel2.txt"), []byte("ok2"), 0o600); err != nil {
		t.Fatalf("WriteFile sentinel2: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "sentinel2.txt") >= 1
	}, "sync of sentinel2.txt")

	for _, ev := range rec.snapshot() {
		if ev.op == "catchup" {
			continue
		}
		if ev.key == "sentinel.txt" || ev.key == "sentinel2.txt" {
			continue
		}
		// Symlinks may trigger a safe no-follow PrunePath (for runtime symlink creation, or on
		// kqueue/macOS when writes to a pre-existing symlink's target dir surface as a parent-entry
		// event), but MUST never trigger SyncFile or expose outside files.
		if ev.op == "prune" && (ev.key == "link.txt" || ev.key == "link-dir" || ev.key == "prelink-dir") {
			continue
		}
		t.Fatalf("unexpected watcher event for ignored path: %+v", ev)
	}
}

func TestWatcherPrunesIndexedPathsReplacedBySymlinks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile outside: %v", err)
	}

	subDir := filepath.Join(env.bucketDir("photos"), "album")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll album: %v", err)
	}
	indexedFile := filepath.Join(env.bucketDir("photos"), "pic.txt")
	if err := os.WriteFile(indexedFile, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFile pic.txt: %v", err)
	}

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// 1. Atomically replace pic.txt with a symlink via rename (no Remove event on pic.txt).
	tmpLink := filepath.Join(t.TempDir(), "swap-link")
	if err := os.Symlink(outsideFile, tmpLink); err != nil {
		t.Fatalf("Symlink tmpLink: %v", err)
	}
	if err := os.Rename(tmpLink, indexedFile); err != nil {
		t.Fatalf("Rename tmpLink -> pic.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "pic.txt") >= 1
	}, "prune of pic.txt replaced by symlink")
	if got := rec.count("sync", "photos", "pic.txt"); got != 0 {
		t.Fatalf("pic.txt replaced by symlink triggered %d syncs, want 0", got)
	}

	// 2. Replace watched subdirectory "album" with a symlink to outsideDir -> prunes "album" and never watches outsideDir.
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatalf("RemoveAll album: %v", err)
	}
	if err := os.Symlink(outsideDir, subDir); err != nil {
		t.Fatalf("Symlink album: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "album") >= 1
	}, "prune of album replaced by symlink")

	// Writing inside outsideDir after replacement must NOT trigger any sync events.
	if w.isDirWatched("photos", subDir) {
		t.Fatal("symlinked album directory must not remain watched")
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "escaped.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("WriteFile outside escaped: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "post-symlink-sentinel.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile post-symlink-sentinel: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "post-symlink-sentinel.txt") >= 1
	}, "sync of post-symlink-sentinel.txt")
	if got := rec.count("sync", "photos", "album/escaped.txt"); got != 0 {
		t.Fatalf("symlinked dir leaked sync for album/escaped.txt (%d)", got)
	}
}

func TestWatcherRecoversBucketRootRemovalAndRecreation(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// Creating/removing an untracked sibling directory in bucketsDir must be completely ignored.
	untracked := filepath.Join(env.dirs.BucketsDir, "untracked-dir")
	if err := os.MkdirAll(untracked, 0o700); err != nil {
		t.Fatalf("MkdirAll untracked: %v", err)
	}
	if err := os.RemoveAll(untracked); err != nil {
		t.Fatalf("RemoveAll untracked: %v", err)
	}

	// Remove the watched bucket root directory on disk -> triggers bucket recovery (MarkDirtyAndCatchUp).
	bucketRoot := env.bucketDir("photos")
	if err := os.RemoveAll(bucketRoot); err != nil {
		t.Fatalf("RemoveAll bucketRoot: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") >= 1
	}, "bucket recovery after bucket root removal")

	// Recreate the bucket root directory -> watcher reattaches watch to new inode and catches up.
	beforeRecreate := rec.count("overflow", "photos", "")
	if err := os.MkdirAll(bucketRoot, 0o700); err != nil {
		t.Fatalf("MkdirAll recreated bucketRoot: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") > beforeRecreate
	}, "bucket recovery after bucket root recreation")

	// Subsequent file writes inside the recreated bucket root are watched and synced live.
	if err := os.WriteFile(filepath.Join(bucketRoot, "reborn.txt"), []byte("live-again"), 0o600); err != nil {
		t.Fatalf("WriteFile reborn.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "reborn.txt") >= 1
	}, "live sync of reborn.txt inside recreated bucket root")

	if got := rec.count("overflow", "untracked-dir", ""); got != 0 {
		t.Fatalf("untracked-dir triggered %d recoveries, want 0", got)
	}
}

func TestWatcherDynamicBucketLifecycle(t *testing.T) {
	env := newWatchTestEnv(t)

	// Start with --watch * and zero filetree buckets initially.
	spec, _ := ParseSpec("*")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   80 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	if got := w.WatchedBuckets(); len(got) != 0 {
		t.Fatalf("initial WatchedBuckets = %v, want empty", got)
	}

	// Creating a CAS bucket must not attach.
	casBkt := env.createBucket(t, "cas-bkt", storage.StorageCAS)
	if err := w.OnBucketCreated(env.ctx, casBkt); err != nil {
		t.Fatalf("OnBucketCreated(cas): %v", err)
	}
	if got := w.WatchedBuckets(); len(got) != 0 {
		t.Fatalf("WatchedBuckets after cas create = %v, want empty", got)
	}

	// Creating a filetree bucket attaches dynamically and runs catch-up scan.
	dynBkt := env.createBucket(t, "dynamic", storage.StorageFiletree)
	if err := w.OnBucketCreated(env.ctx, dynBkt); err != nil {
		t.Fatalf("OnBucketCreated(dynamic): %v", err)
	}
	if got := w.WatchedBuckets(); !slices.Equal(got, []string{"dynamic"}) {
		t.Fatalf("WatchedBuckets = %v, want [dynamic]", got)
	}
	if got := rec.count("catchup", "dynamic", ""); got != 1 {
		t.Fatalf("catchup count for dynamic = %d, want 1", got)
	}

	// New file in dynamic bucket is synced without spurious bucket-root recovery.
	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "hello.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatalf("WriteFile dynamic/hello.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "dynamic", "hello.txt") >= 1
	}, "sync of dynamic/hello.txt")
	if got := rec.count("overflow", "dynamic", ""); got != 0 {
		t.Fatalf("unexpected overflow recovery count for dynamic = %d, want 0", got)
	}

	// Attach a second control bucket so we can deterministically flush the watcher
	// event/debounce pipeline after deleting "dynamic" without hardcoded sleeps.
	controlBkt := env.createBucket(t, "control", storage.StorageFiletree)
	if err := w.OnBucketCreated(env.ctx, controlBkt); err != nil {
		t.Fatalf("OnBucketCreated(control): %v", err)
	}

	// Write a pending file, wait deterministically for its debounce timer to be
	// scheduled, then immediately delete the bucket before the timer expires.
	scheduledCh := make(chan debounceKey, 16)
	w.mu.Lock()
	w.onTimerScheduled = func(dk debounceKey) {
		select {
		case scheduledCh <- dk:
		default:
		}
	}
	w.mu.Unlock()

	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "canceled.txt"), []byte("bye"), 0o600); err != nil {
		t.Fatalf("WriteFile dynamic/canceled.txt: %v", err)
	}
	schedDeadline := time.NewTimer(10 * time.Second)
	for {
		select {
		case dk := <-scheduledCh:
			if dk.bucket == "dynamic" && dk.key == "canceled.txt" {
				schedDeadline.Stop()
				goto canceledScheduled
			}
		case <-schedDeadline.C:
			t.Fatal("timed out waiting for dynamic/canceled.txt debounce timer to schedule")
		}
	}
canceledScheduled:
	w.OnBucketDeleted("dynamic")

	if got := w.WatchedBuckets(); !slices.Equal(got, []string{"control"}) {
		t.Fatalf("WatchedBuckets after delete = %v, want [control]", got)
	}
	if got := w.pendingTimerCount(); got != 0 {
		t.Fatalf("pending timers after OnBucketDeleted = %d, want 0", got)
	}

	// Further writes in the deleted bucket are ignored while a sentinel in the
	// sibling watched bucket completes a full debounce + worker cycle.
	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "after-delete.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("WriteFile after-delete.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.bucketDir("control"), "barrier.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile control/barrier.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "control", "barrier.txt") >= 1
	}, "sync of control/barrier.txt after OnBucketDeleted")

	if got := rec.count("sync", "dynamic", "canceled.txt"); got != 0 {
		t.Fatalf("canceled.txt synced %d times after OnBucketDeleted, want 0", got)
	}
	if got := rec.count("sync", "dynamic", "after-delete.txt"); got != 0 {
		t.Fatalf("after-delete.txt synced %d times after OnBucketDeleted, want 0", got)
	}

	// Verify explicit spec does NOT attach out-of-scope buckets on OnBucketCreated.
	env.createBucket(t, "scoped", storage.StorageFiletree)
	scopedSpec, _ := ParseSpec("scoped")
	scopedRec := newRecordingReconciler()
	sw, err := New(Config{
		Spec:       scopedSpec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: scopedRec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New scoped: %v", err)
	}
	if err := sw.Start(env.ctx); err != nil {
		t.Fatalf("scoped Start: %v", err)
	}
	t.Cleanup(func() { _ = sw.Close() })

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

	spec, _ := ParseSpec("*")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// Inject fsnotify.ErrEventOverflow into the live watcher error channel.
	w.state.fsw.Errors <- fsnotify.ErrEventOverflow

	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") >= 1 &&
			rec.count("overflow", "media", "") >= 1
	}, "overflow recovery for photos and media")

	// Watcher continues processing normal events cleanly after overflow recovery.
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "post-overflow.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile post-overflow: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "post-overflow.txt") >= 1
	}, "sync after overflow recovery")

	// Regression check: if a watched subdirectory inode is replaced while its cached watchedDirs entry
	// remains stale (as happens when overflow drops Remove/Rename), overflow recovery clears stale
	// watches before rebuilding so events in the new directory inode are observed.
	// Wait deterministically via onDirWatched until watcher registers subDir.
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
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll replaced-sub: %v", err)
	}
	dirDeadline := time.NewTimer(10 * time.Second)
	for !w.isDirWatched("photos", subDir) {
		select {
		case <-dirWatchedCh:
		case <-dirDeadline.C:
			t.Fatalf("expected %s to be watched", subDir)
		}
	}
	dirDeadline.Stop()
	// Replace subDir inode and simulate missed Remove by re-seeding the stale watchedDirs entry
	// right before overflow recovery runs.
	movedOut := filepath.Join(t.TempDir(), "old-sub")
	if err := os.Rename(subDir, movedOut); err != nil {
		t.Fatalf("Rename replaced-sub out: %v", err)
	}
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll new replaced-sub: %v", err)
	}
	// Force stale watchedDirs entry without live watch on new inode, then trigger overflow recovery.
	w.mu.Lock()
	if bs, ok := w.state.buckets["photos"]; ok {
		_ = w.state.fsw.Remove(subDir)
		bs.watchedDirs[subDir] = struct{}{}
	}
	w.mu.Unlock()

	beforeOverflow := rec.count("overflow", "photos", "")
	w.state.fsw.Errors <- fsnotify.ErrEventOverflow
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") > beforeOverflow
	}, "second overflow recovery rebuilding replaced-sub watch")

	if err := os.WriteFile(filepath.Join(subDir, "fresh.txt"), []byte("fresh"), 0o600); err != nil {
		t.Fatalf("WriteFile replaced-sub/fresh.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "replaced-sub/fresh.txt") >= 1
	}, "sync of replaced-sub/fresh.txt after overflow watch rebuild")
}

func TestWatcherCleanShutdownNoGoroutineLeaks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	// Poll briefly until any runtime/SQLite setup goroutines stabilize before measuring baseline.
	baseline := stabilizedGoroutineBaseline()

	spec, _ := ParseSpec("photos")

	t.Run("shutdown via Close with pending timers", func(t *testing.T) {
		rec := newRecordingReconciler()
		w, err := New(Config{
			Spec:       spec,
			Dirs:       env.dirs,
			Store:      env.store,
			Reconciler: rec,
			Debounce:   2 * time.Second, // long debounce so timers are pending on Close
			Logger:     quietLogger(),
		})
		if err != nil {
			t.Fatalf("watch.New: %v", err)
		}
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
		// Second Start must fail cleanly.
		if err := w.Start(env.ctx); err == nil {
			t.Fatal("expected error calling Start twice")
		}

		for i := range 5 {
			p := filepath.Join(env.bucketDir("photos"), "pending-"+string(rune('a'+i))+".txt")
			if err := os.WriteFile(p, []byte("pending"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		}
		schedDeadline := time.NewTimer(10 * time.Second)
		for w.pendingTimerCount() < 5 {
			select {
			case <-scheduledCh:
			case <-schedDeadline.C:
				t.Fatalf("timed out waiting for 5 pending timers (got %d)", w.pendingTimerCount())
			}
		}
		schedDeadline.Stop()

		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := w.pendingTimerCount(); got != 0 {
			t.Fatalf("pending timers after Close = %d, want 0", got)
		}
		// Close must be idempotent.
		if err := w.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		// Start after Close must fail cleanly.
		if err := w.Start(env.ctx); err == nil {
			t.Fatal("expected error calling Start after Close")
		}
	})

	t.Run("shutdown via context cancellation and Wait", func(t *testing.T) {
		rec := newRecordingReconciler()
		w, err := New(Config{
			Spec:       spec,
			Dirs:       env.dirs,
			Store:      env.store,
			Reconciler: rec,
			Debounce:   50 * time.Millisecond,
			Logger:     quietLogger(),
		})
		if err != nil {
			t.Fatalf("watch.New: %v", err)
		}
		runCtx, cancel := context.WithCancel(env.ctx)
		if err := w.Start(runCtx); err != nil {
			cancel()
			t.Fatalf("Start: %v", err)
		}

		cancel()
		w.Wait()
	})

	t.Run("Start failure cleans up goroutines", func(t *testing.T) {
		rec := newRecordingReconciler()
		rec.catchUpErr = errors.New("boom")
		w, err := New(Config{
			Spec:       spec,
			Dirs:       env.dirs,
			Store:      env.store,
			Reconciler: rec,
			Debounce:   50 * time.Millisecond,
			Logger:     quietLogger(),
		})
		if err != nil {
			t.Fatalf("watch.New: %v", err)
		}
		if err := w.Start(env.ctx); err == nil {
			t.Fatal("expected Start error when CatchUpScan fails")
		}
	})

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("goroutine leak detected: baseline=%d, current=%d", baseline, runtime.NumGoroutine())
		}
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

	spec, _ := ParseSpec("*")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	dynBkt := env.createBucket(t, "dynamic", storage.StorageFiletree)
	if err := w.OnBucketCreated(env.ctx, dynBkt); err != nil {
		t.Fatalf("OnBucketCreated(dynamic): %v", err)
	}

	// Simulate a delayed CREATE event on buckets/dynamic arriving after
	// OnBucketCreated already attached the bucket root watch.
	w.handleEvent(fsnotify.Event{
		Name: env.bucketDir("dynamic"),
		Op:   fsnotify.Create,
	})

	// Immediate write must still be observed live without any spurious recovery teardown.
	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "immediate.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile immediate.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "dynamic", "immediate.txt") >= 1
	}, "sync of dynamic/immediate.txt after stale CREATE")

	if got := rec.count("overflow", "dynamic", ""); got != 0 {
		t.Fatalf("stale CREATE triggered %d overflow recoveries, want 0", got)
	}
}

func TestWatcherBucketRootInodeReplacementTriggersRecovery(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	// Detach the underlying fsnotify watches for bucketsDir and bucketRoot
	// (without clearing bs.watchedDirs / bs.rootInfo) so renaming bucketRoot does
	// not queue a kernel IN_MOVE_SELF / RENAME event into fsw.Events that would
	// race with the synthetic CREATE event below. This guarantees bs.rootInfo
	// still holds the old inode and forces isBucketRootWatchCurrent to detect the
	// os.SameFile mismatch on CREATE alone.
	bucketRoot := env.bucketDir("photos")
	w.mu.Lock()
	_ = w.state.fsw.Remove(w.bucketsDir)
	w.state.bucketsDirWatched = false
	_ = w.state.fsw.Remove(bucketRoot)
	w.mu.Unlock()

	oldRoot := filepath.Join(t.TempDir(), "old-photos")
	if err := os.Rename(bucketRoot, oldRoot); err != nil {
		t.Fatalf("Rename old bucketRoot: %v", err)
	}
	if err := os.MkdirAll(bucketRoot, 0o700); err != nil {
		t.Fatalf("MkdirAll replacement bucketRoot: %v", err)
	}

	if w.isBucketRootWatchCurrent("photos") {
		t.Fatal("isBucketRootWatchCurrent = true after inode replacement, want false")
	}

	// Directly invoke handleBucketRootEvent with CREATE only (no REMOVE/RENAME);
	// isBucketRootWatchCurrent must detect the os.SameFile inode mismatch and
	// schedule bucket recovery + reattach the watch to the new inode.
	before := rec.count("overflow", "photos", "")
	w.handleBucketRootEvent("photos", fsnotify.Create)
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") > before
	}, "bucket recovery after inode replacement CREATE")

	if !w.isBucketRootWatchCurrent("photos") {
		t.Fatal("isBucketRootWatchCurrent = false after recovery reattach, want true")
	}

	if err := os.WriteFile(filepath.Join(bucketRoot, "after-replace.txt"), []byte("synced"), 0o600); err != nil {
		t.Fatalf("WriteFile after-replace.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "after-replace.txt") >= 1
	}, "live sync of after-replace.txt on replacement inode")
	if got := rec.count("overflow", "photos", ""); got != before+1 {
		t.Fatalf("overflow recovery count = %d, want %d", got, before+1)
	}
}

func stabilizedGoroutineBaseline() int {
	runtime.GC()
	prev := runtime.NumGoroutine()
	stable := 0
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		runtime.GC()
		cur := runtime.NumGoroutine()
		if cur == prev {
			stable++
			if stable >= 3 {
				return cur
			}
		} else {
			prev = cur
			stable = 0
		}
	}
	return runtime.NumGoroutine()
}

func TestWatcherRootReplacedMidAttachTriggersRecovery(t *testing.T) {
	t.Parallel()
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	spec, _ := ParseSpec("photos")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}

	var swapped atomic.Bool
	w.onAfterAddRootWatch = func(bucket, absDir string) {
		if bucket == "photos" && swapped.CompareAndSwap(false, true) {
			// Detach bucketsDir and bucketRoot watches from fsnotify so no kernel
			// IN_MOVE_SELF/RENAME event masks the mid-attach Lstat/SameFile detection.
			_ = w.state.fsw.Remove(w.bucketsDir)
			w.state.bucketsDirWatched = false
			_ = w.state.fsw.Remove(absDir)

			movedOut := filepath.Join(t.TempDir(), "old-mid-attach")
			if err := os.Rename(absDir, movedOut); err != nil {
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

	// Mid-attach mismatch must automatically schedule bucket recovery and attach the replacement root.
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") >= 1
	}, "bucket recovery after mid-attach root replacement")

	if !w.isBucketRootWatchCurrent("photos") {
		t.Fatal("isBucketRootWatchCurrent = false after mid-attach recovery")
	}

	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "post-mid-attach.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile post-mid-attach.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "post-mid-attach.txt") >= 1
	}, "sync of post-mid-attach.txt on replacement root")
}

func TestWatcherRootReplacedDuringDynamicAttachTriggersRecovery(t *testing.T) {
	t.Parallel()
	env := newWatchTestEnv(t)

	spec, _ := ParseSpec("*")
	rec := newRecordingReconciler()
	w, err := New(Config{
		Spec:       spec,
		Dirs:       env.dirs,
		Store:      env.store,
		Reconciler: rec,
		Debounce:   50 * time.Millisecond,
		Logger:     quietLogger(),
	})
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}
	if err := w.Start(env.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })

	bkt := env.createBucket(t, "dyn-replace", storage.StorageFiletree)
	bucketRoot := env.bucketDir("dyn-replace")

	// Replace the bucket root while bs.attaching == true (inside onDirWatched during attachBucketTree).
	// Detach bucketsDir watch first so kernel RENAME/CREATE events do not mask the attaching==true
	// suppression path or race with the single recovery triggered by finishDynamicAttach.
	w.mu.Lock()
	_ = w.state.fsw.Remove(w.bucketsDir)
	w.state.bucketsDirWatched = false
	w.mu.Unlock()

	var replaced atomic.Bool
	w.onDirWatched = func(bucket, absDir string) {
		if bucket == "dyn-replace" && absDir == bucketRoot && replaced.CompareAndSwap(false, true) {
			// Detach the underlying fsnotify watch on bucketRoot (without clearing
			// bs.watchedDirs/bs.rootInfo) so renaming bucketRoot does not emit a
			// kernel IN_MOVE_SELF event that would mask finishDynamicAttach detection.
			w.mu.Lock()
			_ = w.state.fsw.Remove(bucketRoot)
			w.mu.Unlock()

			movedOut := filepath.Join(t.TempDir(), "old-dyn-root")
			if err := os.Rename(bucketRoot, movedOut); err != nil {
				t.Errorf("Rename dyn-replace during attach: %v", err)
				return
			}
			if err := os.MkdirAll(bucketRoot, 0o700); err != nil {
				t.Errorf("MkdirAll replacement dyn-replace: %v", err)
				return
			}
			// Simulate CREATE arriving while bs.attaching == true (ignored by isBucketRootWatchCurrent).
			w.handleBucketRootEvent("dyn-replace", fsnotify.Create)
		}
	}

	if err := w.OnBucketCreated(env.ctx, bkt); err != nil {
		t.Fatalf("OnBucketCreated: %v", err)
	}
	if !replaced.Load() {
		t.Fatal("expected root replacement during dynamic attach")
	}

	// finishDynamicAttach must detect the inode change that occurred while attaching==true and trigger recovery.
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "dyn-replace", "") >= 1
	}, "bucket recovery after root replacement while attaching")

	if !w.isBucketRootWatchCurrent("dyn-replace") {
		t.Fatal("isBucketRootWatchCurrent = false after dynamic-attach recovery")
	}

	if err := os.WriteFile(filepath.Join(bucketRoot, "after-dyn-replace.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile after-dyn-replace.txt: %v", err)
	}
	rec.waitFor(t, 10*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "dyn-replace", "after-dyn-replace.txt") >= 1
	}, "sync of after-dyn-replace.txt on replacement dynamic bucket root")
}
