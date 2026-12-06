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
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"

	"github.com/bgalush/snowys3/database/migrations"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
	"github.com/bgalush/snowys3/internal/storage/memory"
	"github.com/bgalush/snowys3/internal/storage/quota"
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

	lcfg := config.Default()
	lcfg.App.Env = config.Local
	lcfg.App.Key = crypt.GenerateKey(crypt.AES256CBC)
	lcfg.App.BasePath = dirs.DataDir
	lcfg.Database.URL = "sqlite://" + filepath.ToSlash(dirs.DBPath())
	lcfg.Cache.Store = "memory"

	app, err := laravel.New(laravel.Options{
		Env:        config.NewEnv(nil),
		Config:     lcfg,
		Drivers:    []db.Driver{sqlite.Driver},
		Migrations: migrations.All,
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())
	if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
		t.Fatalf("migrate: %v", err)
	}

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
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "vacation.jpg") >= 1
	}, "sync of vacation.jpg")

	// 3. Modify existing file -> SyncFile increments.
	beforeMod := rec.count("sync", "photos", "vacation.jpg")
	if err := os.WriteFile(rootFile, []byte("v2-modified"), 0o600); err != nil {
		t.Fatalf("WriteFile modify: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "vacation.jpg") > beforeMod
	}, "resync of modified vacation.jpg")

	// 4. Rename file -> PrunePath(old) + SyncFile(new).
	renamedFile := filepath.Join(env.bucketDir("photos"), "trip.jpg")
	if err := os.Rename(rootFile, renamedFile); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "vacation.jpg") >= 1 &&
			rec.count("sync", "photos", "trip.jpg") >= 1
	}, "rename prune+sync")

	// 5. Delete file -> PrunePath.
	if err := os.Remove(renamedFile); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "trip.jpg") >= 1
	}, "prune of deleted trip.jpg")

	// 6. Nested pre-existing directory create + delete -> SyncFile + PrunePath.
	nestedFile := filepath.Join(nestedDir, "beach.png")
	if err := os.WriteFile(nestedFile, []byte("png-data"), 0o600); err != nil {
		t.Fatalf("WriteFile nested: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "albums/2026/beach.png") >= 1
	}, "sync of nested albums/2026/beach.png")

	if err := os.Remove(nestedFile); err != nil {
		t.Fatalf("Remove nested: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("prune", "photos", "albums/2026/beach.png") >= 1
	}, "prune of nested albums/2026/beach.png")

	// 7. Writes in unwatched filetree bucket 'other' are completely ignored.
	if err := os.WriteFile(filepath.Join(env.bucketDir("other"), "ignored.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile other: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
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
		time.Sleep(2 * time.Millisecond)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "burst.bin") >= 1
	}, "coalesced sync of burst.bin")

	// Wait past another debounce window to ensure no duplicate trailing syncs fire.
	time.Sleep(250 * time.Millisecond)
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

	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "a/b/file.txt") >= 1
	}, "sync of a/b/file.txt")

	// Subsequent file created in the dynamically watched a/b dir is also observed.
	if err := os.WriteFile(filepath.Join(deepDir, "later.txt"), []byte("later"), 0o600); err != nil {
		t.Fatalf("WriteFile a/b/later.txt: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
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
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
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

	// 3. Write a legitimate sentinel file and wait for it to settle.
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "sentinel.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile sentinel: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "sentinel.txt") >= 1
	}, "sync of sentinel.txt")

	time.Sleep(150 * time.Millisecond)

	for _, ev := range rec.snapshot() {
		if ev.op == "catchup" {
			continue
		}
		if ev.key != "sentinel.txt" {
			t.Fatalf("unexpected watcher event for ignored path: %+v", ev)
		}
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

	// New file in dynamic bucket is synced.
	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "hello.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatalf("WriteFile dynamic/hello.txt: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "dynamic", "hello.txt") >= 1
	}, "sync of dynamic/hello.txt")

	// Write a pending file then immediately delete bucket before debounce expires.
	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "canceled.txt"), []byte("bye"), 0o600); err != nil {
		t.Fatalf("WriteFile dynamic/canceled.txt: %v", err)
	}
	w.OnBucketDeleted("dynamic")

	if got := w.WatchedBuckets(); len(got) != 0 {
		t.Fatalf("WatchedBuckets after delete = %v, want empty", got)
	}

	// Wait past debounce window: pending timer must have been canceled, and further writes ignored.
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(env.bucketDir("dynamic"), "after-delete.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatalf("WriteFile after-delete.txt: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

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
	w.fsw.Errors <- fsnotify.ErrEventOverflow

	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("overflow", "photos", "") >= 1 &&
			rec.count("overflow", "media", "") >= 1
	}, "overflow recovery for photos and media")

	// Watcher continues processing normal events cleanly after overflow recovery.
	if err := os.WriteFile(filepath.Join(env.bucketDir("photos"), "post-overflow.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile post-overflow: %v", err)
	}
	rec.waitFor(t, 3*time.Second, func(_ []recordedEvent) bool {
		return rec.count("sync", "photos", "post-overflow.txt") >= 1
	}, "sync after overflow recovery")
}

func TestWatcherCleanShutdownNoGoroutineLeaks(t *testing.T) {
	env := newWatchTestEnv(t)
	env.createBucket(t, "photos", storage.StorageFiletree)

	// Allow any runtime/SQLite setup goroutines to stabilize before measuring baseline.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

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
		time.Sleep(40 * time.Millisecond)

		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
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

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: baseline=%d, current=%d", baseline, runtime.NumGoroutine())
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
