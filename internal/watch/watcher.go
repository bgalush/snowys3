package watch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/filetree"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

// DefaultDebounce is the default per-key write-settling debounce window.
const DefaultDebounce = 500 * time.Millisecond

var (
	// ErrInvalidWatchSpec indicates a malformed --watch target specification.
	ErrInvalidWatchSpec = errors.New("invalid watch specification")
	// ErrWatchTargetNotFound indicates an explicitly watched bucket does not exist.
	ErrWatchTargetNotFound = errors.New("watch target bucket does not exist")
	// ErrWatchTargetNotFiletree indicates an explicitly watched bucket is not a filetree bucket.
	ErrWatchTargetNotFiletree = errors.New("watch target bucket is not a filetree bucket")
)

// Spec represents a parsed --watch target specification.
type Spec struct {
	Enabled bool
	All     bool
	Buckets []string
}

// ParseSpec parses a raw --watch value:
//   - "" (or whitespace) -> disabled
//   - "*"                -> watch all filetree buckets (including dynamically created ones)
//   - "photos,media"     -> watch the named filetree buckets (trimmed, deduplicated)
//
// Empty CSV segments, invalid S3 bucket names, and mixing "*" with explicit names
// are rejected with ErrInvalidWatchSpec.
func ParseSpec(raw string) (Spec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Spec{}, nil
	}

	parts := strings.Split(trimmed, ",")
	seen := make(map[string]struct{}, len(parts))
	buckets := make([]string, 0, len(parts))
	wildcardCount := 0

	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return Spec{}, fmt.Errorf("%w: empty bucket name in %q", ErrInvalidWatchSpec, raw)
		}
		if item == "*" {
			wildcardCount++
			continue
		}
		if !naming.ValidBucketName(item) {
			return Spec{}, fmt.Errorf("%w: invalid bucket name %q", ErrInvalidWatchSpec, item)
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		buckets = append(buckets, item)
	}

	if wildcardCount > 0 {
		if len(buckets) > 0 || wildcardCount > 1 {
			return Spec{}, fmt.Errorf("%w: wildcard '*' cannot be combined with other watch targets in %q", ErrInvalidWatchSpec, raw)
		}
		return Spec{Enabled: true, All: true}, nil
	}

	return Spec{
		Enabled: true,
		Buckets: buckets,
	}, nil
}

// Matches reports whether bucketName is within the watch scope of s.
func (s Spec) Matches(bucketName string) bool {
	if !s.Enabled {
		return false
	}
	if s.All {
		return true
	}
	return slices.Contains(s.Buckets, bucketName)
}

// String formats s back into its canonical flag representation.
func (s Spec) String() string {
	if !s.Enabled {
		return ""
	}
	if s.All {
		return "*"
	}
	return strings.Join(s.Buckets, ",")
}

// BucketLister lists buckets from the storage layer for watch target validation.
// *storage.Store implements this interface.
type BucketLister interface {
	ListBuckets(ctx context.Context) ([]storage.Bucket, error)
}

var _ BucketLister = (*storage.Store)(nil)

// ValidateTargets resolves the initial in-scope filetree buckets for spec.
// When spec is disabled it returns (nil, nil).
// When spec.All is true it returns all existing filetree buckets.
// When explicit bucket names are specified it fails fast if any bucket does not
// exist or has a storage_type other than filetree.
func ValidateTargets(ctx context.Context, store BucketLister, spec Spec) ([]storage.Bucket, error) {
	if !spec.Enabled {
		return nil, nil
	}
	if isNilStore(store) {
		return nil, errors.New("watch target validation requires a storage store")
	}

	all, err := store.ListBuckets(ctx)
	if err != nil {
		return nil, fmt.Errorf("list buckets for watch validation: %w", err)
	}

	if spec.All {
		targets := make([]storage.Bucket, 0, len(all))
		for _, b := range all {
			if b.StorageType == storage.StorageFiletree && naming.ValidBucketName(b.Name) {
				targets = append(targets, b)
			}
		}
		return targets, nil
	}

	if len(spec.Buckets) == 0 {
		return nil, fmt.Errorf("%w: no watch target buckets specified", ErrInvalidWatchSpec)
	}

	byName := make(map[string]storage.Bucket, len(all))
	for _, b := range all {
		byName[b.Name] = b
	}

	targets := make([]storage.Bucket, 0, len(spec.Buckets))
	for _, name := range spec.Buckets {
		b, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("%w: bucket %q", ErrWatchTargetNotFound, name)
		}
		if b.StorageType != storage.StorageFiletree {
			return nil, fmt.Errorf(
				"%w: bucket %q has storage_type %q (expected %q)",
				ErrWatchTargetNotFiletree, name, b.StorageType, storage.StorageFiletree,
			)
		}
		targets = append(targets, b)
	}
	return targets, nil
}

func isNilStore(store BucketLister) bool {
	if store == nil {
		return true
	}
	if s, ok := store.(*storage.Store); ok && s == nil {
		return true
	}
	return false
}

// Reconciler bridges debounced filesystem watcher events to SQLite metadata reconciliation.
type Reconciler interface {
	CatchUpScan(ctx context.Context, bucket storage.Bucket) error
	SyncFile(ctx context.Context, bucket storage.Bucket, relKey string) error
	PrunePath(ctx context.Context, bucket storage.Bucket, relKey string) error
	MarkDirtyAndCatchUp(ctx context.Context, bucket storage.Bucket) error
}

// Config configures a debounced live filesystem Watcher.
type Config struct {
	Spec       Spec
	Dirs       layout.Dirs
	Store      *storage.Store
	Reconciler Reconciler
	Debounce   time.Duration
	Audit      *audit.Dispatcher
	Logger     *slog.Logger
}

type debounceKey struct {
	bucket string
	key    string
}

type pendingTimer struct {
	timer *time.Timer
	gen   uint64
}

type bucketState struct {
	bucket      storage.Bucket
	rootDir     string
	rootInfo    os.FileInfo
	attaching   bool
	watchedDirs map[string]struct{}
	ctx         context.Context
	cancel      context.CancelFunc
}

// Watcher monitors in-scope filetree buckets via fsnotify and dispatches
// debounced single-path and overflow catch-up reconciliations.
type Watcher struct {
	spec       Spec
	bucketsDir string
	store      *storage.Store
	reconciler Reconciler
	debounce   time.Duration
	audit      *audit.Dispatcher
	logger     *slog.Logger

	mu                sync.Mutex
	started           bool
	stopping          bool
	closed            bool
	runCtx            context.Context
	cancel            context.CancelFunc
	fsw               *fsnotify.Watcher
	fswCloseOnce      sync.Once
	fswCloseErr       error
	bucketsDirWatched bool
	buckets           map[string]*bucketState
	timers            map[debounceKey]*pendingTimer
	nextGen           uint64
	readyQueue        []debounceKey
	readySet          map[debounceKey]struct{}
	overflowPending   bool
	bucketRecoveries  map[string]struct{}
	workSignal        chan struct{}
	wg                sync.WaitGroup
}

// New constructs a live filesystem Watcher from cfg.
// When cfg.Spec.Enabled is false, New returns a disabled no-op Watcher.
func New(cfg Config) (*Watcher, error) {
	if cfg.Spec.Enabled {
		if !cfg.Spec.All && len(cfg.Spec.Buckets) == 0 {
			return nil, fmt.Errorf("%w: enabled watch spec requires '*' or bucket names", ErrInvalidWatchSpec)
		}
		if strings.TrimSpace(cfg.Dirs.BucketsDir) == "" {
			return nil, errors.New("watch requires non-empty Dirs.BucketsDir")
		}
		if cfg.Store == nil {
			return nil, errors.New("watch requires non-nil Store")
		}
		if cfg.Reconciler == nil {
			return nil, errors.New("watch requires non-nil Reconciler")
		}
	}

	debounce := cfg.Debounce
	if debounce <= 0 {
		debounce = DefaultDebounce
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	var bucketsDir string
	if strings.TrimSpace(cfg.Dirs.BucketsDir) != "" {
		bucketsDir = filepath.Clean(cfg.Dirs.BucketsDir)
	}

	return &Watcher{
		spec:       cfg.Spec,
		bucketsDir: bucketsDir,
		store:      cfg.Store,
		reconciler: cfg.Reconciler,
		debounce:   debounce,
		audit:      cfg.Audit,
		logger:     logger,
	}, nil
}

// Spec returns the watch target specification configured for w.
func (w *Watcher) Spec() Spec {
	if w == nil {
		return Spec{}
	}
	return w.spec
}

// WatchedBuckets returns the sorted list of bucket names currently watched by w.
func (w *Watcher) WatchedBuckets() []string {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	names := make([]string, 0, len(w.buckets))
	for name := range w.buckets {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Start validates watch targets, installs recursive fsnotify watches on all
// in-scope filetree buckets, launches the background event/worker loops, and
// runs an initial CatchUpScan on every in-scope bucket before returning.
func (w *Watcher) Start(ctx context.Context) error {
	if w == nil || !w.spec.Enabled {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := w.checkStartable(); err != nil {
		return err
	}

	targets, err := ValidateTargets(ctx, w.store, w.spec)
	if err != nil {
		return err
	}

	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("create fsnotify watcher: %w", err)
	}

	if err := w.initRunningState(ctx, fsw); err != nil {
		_ = fsw.Close()
		return err
	}

	if err := w.attachInitialTargets(targets); err != nil {
		_ = w.Close()
		return err
	}

	w.wg.Go(func() { w.eventLoop(fsw) })
	w.wg.Go(func() { w.workerLoop() })

	for _, bkt := range targets {
		if err := w.reconciler.CatchUpScan(ctx, bkt); err != nil {
			_ = w.Close()
			return fmt.Errorf("initial catch-up scan for bucket %q: %w", bkt.Name, err)
		}
	}

	return nil
}

func (w *Watcher) checkStartable() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("watcher already closed")
	}
	if w.started {
		return errors.New("watcher already started")
	}
	return nil
}

func (w *Watcher) initRunningState(ctx context.Context, fsw *fsnotify.Watcher) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return errors.New("watcher already closed")
	}
	if w.started {
		return errors.New("watcher already started")
	}

	runCtx, cancel := context.WithCancel(ctx)
	w.started = true
	w.stopping = false
	w.runCtx = runCtx
	w.cancel = cancel
	w.fsw = fsw
	w.bucketsDirWatched = false
	w.buckets = make(map[string]*bucketState)
	w.timers = make(map[debounceKey]*pendingTimer)
	w.readyQueue = nil
	w.readySet = make(map[debounceKey]struct{})
	w.overflowPending = false
	w.bucketRecoveries = make(map[string]struct{})
	w.workSignal = make(chan struct{}, 1)
	return nil
}

func (w *Watcher) attachInitialTargets(targets []storage.Bucket) error {
	if err := w.ensureBucketsDirWatch(); err != nil {
		return err
	}
	for _, bkt := range targets {
		bs := w.registerBucketState(bkt)
		if bs == nil {
			return errors.New("watcher stopped during startup")
		}
		if err := w.attachBucketTree(bkt.Name, false); err != nil {
			return err
		}
	}
	return nil
}

func (w *Watcher) ensureBucketsDirWatch() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping || w.fsw == nil || w.bucketsDir == "" || w.bucketsDirWatched {
		return nil
	}
	if err := w.fsw.Add(w.bucketsDir); err != nil {
		return fmt.Errorf("watch buckets dir %q: %w", w.bucketsDir, err)
	}
	w.bucketsDirWatched = true
	return nil
}

func (w *Watcher) rewatchBucketsDir() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping || w.fsw == nil || w.bucketsDir == "" {
		return nil
	}
	if w.bucketsDirWatched {
		_ = w.fsw.Remove(w.bucketsDir)
		w.bucketsDirWatched = false
	}
	if err := w.fsw.Add(w.bucketsDir); err != nil {
		return fmt.Errorf("watch buckets dir %q: %w", w.bucketsDir, err)
	}
	w.bucketsDirWatched = true
	return nil
}

// Wait blocks until all background watcher goroutines have exited.
func (w *Watcher) Wait() {
	if w == nil {
		return
	}
	w.wg.Wait()
}

// Close stops the watcher, cancels pending debounce timers and active bucket
// contexts, closes the underlying fsnotify watcher, and waits for all
// background goroutines to exit. Close is idempotent.
func (w *Watcher) Close() error {
	if w == nil {
		return nil
	}
	w.beginStop(true)
	err := w.closeFSW()
	w.wg.Wait()
	return err
}

func (w *Watcher) beginStop(markClosed bool) {
	w.mu.Lock()
	if markClosed {
		w.closed = true
	}
	if w.stopping {
		w.mu.Unlock()
		return
	}
	w.stopping = true
	cancel := w.cancel

	for dk, pt := range w.timers {
		pt.timer.Stop()
		delete(w.timers, dk)
	}
	w.readyQueue = nil
	clear(w.readySet)
	w.overflowPending = false
	clear(w.bucketRecoveries)
	w.bucketsDirWatched = false

	bucketCancels := make([]context.CancelFunc, 0, len(w.buckets))
	for name, bs := range w.buckets {
		bucketCancels = append(bucketCancels, bs.cancel)
		delete(w.buckets, name)
	}
	w.mu.Unlock()

	for _, c := range bucketCancels {
		if c != nil {
			c()
		}
	}
	if cancel != nil {
		cancel()
	}
}

func (w *Watcher) closeFSW() error {
	w.mu.Lock()
	fsw := w.fsw
	w.mu.Unlock()
	if fsw == nil {
		return nil
	}
	w.fswCloseOnce.Do(func() {
		err := fsw.Close()
		if err != nil && !errors.Is(err, fsnotify.ErrClosed) {
			w.fswCloseErr = err
		}
	})
	return w.fswCloseErr
}

// OnBucketCreated dynamically attaches recursive filesystem watches and runs a
// catch-up scan when an in-scope filetree bucket is created at runtime.
func (w *Watcher) OnBucketCreated(ctx context.Context, bucket storage.Bucket) error {
	if w == nil || !w.spec.Enabled {
		return nil
	}
	if bucket.StorageType != storage.StorageFiletree || !w.spec.Matches(bucket.Name) {
		return nil
	}
	if !naming.ValidBucketName(bucket.Name) {
		return fmt.Errorf("invalid bucket name %q", bucket.Name)
	}

	bs, tracked := w.acquireDynamicAttach(bucket)
	if !tracked {
		return nil
	}
	defer w.wg.Done()

	if err := w.attachBucketTree(bucket.Name, false); err != nil {
		w.OnBucketDeleted(bucket.Name)
		return err
	}
	w.finishDynamicAttach(bs)

	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = bs.ctx
	}
	scanCtx, cancelScan := context.WithCancel(baseCtx)
	stopAfter := context.AfterFunc(bs.ctx, cancelScan)
	defer func() {
		stopAfter()
		cancelScan()
	}()

	if err := w.reconciler.CatchUpScan(scanCtx, bucket); err != nil {
		return fmt.Errorf("catch-up scan for created bucket %q: %w", bucket.Name, err)
	}
	return nil
}

func (w *Watcher) acquireDynamicAttach(bucket storage.Bucket) (*bucketState, bool) {
	w.mu.Lock()
	if !w.started || w.stopping || w.closed {
		w.mu.Unlock()
		return nil, false
	}

	var oldCancel context.CancelFunc
	if existing, ok := w.buckets[bucket.Name]; ok {
		if existing.bucket.ID == bucket.ID {
			w.mu.Unlock()
			return nil, false
		}
		oldCancel = w.detachBucketLocked(bucket.Name)
	}

	bs := w.newBucketStateLocked(bucket)
	bs.attaching = true
	w.buckets[bucket.Name] = bs
	w.wg.Add(1)
	w.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	return bs, true
}

func (w *Watcher) finishDynamicAttach(bs *bucketState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if cur, ok := w.buckets[bs.bucket.Name]; ok && cur == bs {
		bs.attaching = false
	}
}

// OnBucketDeleted removes all filesystem watches and cancels pending debounce
// timers and in-flight bucket operations for bucketName.
func (w *Watcher) OnBucketDeleted(bucketName string) {
	if w == nil || !w.spec.Enabled || bucketName == "" {
		return
	}

	w.mu.Lock()
	cancel := w.detachBucketLocked(bucketName)
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func (w *Watcher) detachBucketLocked(bucketName string) context.CancelFunc {
	bs, ok := w.buckets[bucketName]
	if !ok {
		return nil
	}
	delete(w.buckets, bucketName)
	delete(w.bucketRecoveries, bucketName)

	for dir := range bs.watchedDirs {
		if w.fsw != nil {
			_ = w.fsw.Remove(dir)
		}
		delete(bs.watchedDirs, dir)
	}

	for dk, pt := range w.timers {
		if dk.bucket == bucketName {
			pt.timer.Stop()
			delete(w.timers, dk)
		}
	}

	if len(w.readyQueue) > 0 {
		filtered := w.readyQueue[:0]
		for _, dk := range w.readyQueue {
			if dk.bucket == bucketName {
				delete(w.readySet, dk)
				continue
			}
			filtered = append(filtered, dk)
		}
		w.readyQueue = filtered
	}

	return bs.cancel
}

func (w *Watcher) registerBucketState(bucket storage.Bucket) *bucketState {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping {
		return nil
	}
	bs := w.newBucketStateLocked(bucket)
	w.buckets[bucket.Name] = bs
	return bs
}

func (w *Watcher) newBucketStateLocked(bucket storage.Bucket) *bucketState {
	bsCtx, bsCancel := context.WithCancel(w.runCtx) //nolint:gosec // G118: cancel stored in bucketState.cancel and called by detachBucketLocked/beginStop
	return &bucketState{
		bucket:      bucket,
		rootDir:     filepath.Join(w.bucketsDir, bucket.Name),
		watchedDirs: make(map[string]struct{}),
		ctx:         bsCtx,
		cancel:      bsCancel,
	}
}

func (w *Watcher) attachBucketTree(bucketName string, discoverFiles bool) error {
	root, err := openBucketRoot(w.bucketsDir, bucketName)
	if err != nil {
		return fmt.Errorf("open bucket root %q: %w", bucketName, err)
	}
	defer func() { _ = root.Close() }()

	if err := w.watchSubtree(root, bucketName, "", discoverFiles); err != nil {
		return fmt.Errorf("watch bucket %q: %w", bucketName, err)
	}
	return nil
}

func (w *Watcher) watchSubtree(root *os.Root, bucketName, startRel string, discoverFiles bool) error {
	stack := []string{startRel}
	for len(stack) > 0 {
		relDir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if err := w.watchSingleDir(root, bucketName, relDir, discoverFiles, &stack); err != nil {
			return err
		}
	}
	return nil
}

func (w *Watcher) watchSingleDir(
	root *os.Root,
	bucketName, relDir string,
	discoverFiles bool,
	stack *[]string,
) error {
	absDir := filepath.Join(w.bucketsDir, bucketName)
	openPath := "."
	if relDir != "" {
		safeDir, err := filetree.SafePath(relDir)
		if err != nil {
			return nil
		}
		info, isSym, err := lstatNoSymlinkPath(root, safeDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				return nil
			}
			return err
		}
		if isSym || !info.IsDir() {
			return nil
		}
		relDir = safeDir
		openPath = safeDir
		absDir = filepath.Join(absDir, filepath.FromSlash(safeDir))
	}

	// Add the watch BEFORE listing directory entries so concurrent creates inside
	// this directory cannot fall between ReadDir and fsnotify.Add.
	if err := w.addDirWatch(bucketName, absDir); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, fsnotify.ErrClosed) {
			return nil
		}
		return err
	}

	entries, err := readRootDirEntries(root, openPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	for _, entry := range entries {
		w.inspectDirEntry(root, bucketName, relDir, entry.Name(), discoverFiles, stack)
	}
	return nil
}

func (w *Watcher) inspectDirEntry(
	root *os.Root,
	bucketName, parentRel, name string,
	discoverFiles bool,
	stack *[]string,
) {
	if strings.HasPrefix(name, ".snowy") {
		return
	}
	childRel := name
	if parentRel != "" {
		childRel = path.Join(parentRel, name)
	}
	safeChild, err := filetree.SafePath(childRel)
	if err != nil {
		return
	}

	info, err := root.Lstat(safeChild)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	if info.IsDir() {
		*stack = append(*stack, safeChild)
		return
	}
	if discoverFiles && info.Mode().IsRegular() {
		w.scheduleKey(bucketName, safeChild)
	}
}

func (w *Watcher) addDirWatch(bucketName, absDir string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping || w.fsw == nil {
		return nil
	}
	bs, ok := w.buckets[bucketName]
	if !ok {
		return nil
	}
	if _, exists := bs.watchedDirs[absDir]; exists {
		return nil
	}
	if err := w.fsw.Add(absDir); err != nil {
		return err
	}
	bs.watchedDirs[absDir] = struct{}{}
	if absDir == bs.rootDir {
		if info, err := os.Lstat(absDir); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			bs.rootInfo = info
		}
	}
	return nil
}

func (w *Watcher) clearBucketWatches(bucketName string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	bs, ok := w.buckets[bucketName]
	if !ok {
		return
	}
	bs.rootInfo = nil
	for dir := range bs.watchedDirs {
		if w.fsw != nil {
			_ = w.fsw.Remove(dir)
		}
		delete(bs.watchedDirs, dir)
	}
}

func (w *Watcher) removeDirWatchesUnder(bucketName, absPath string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	bs, ok := w.buckets[bucketName]
	if !ok {
		return
	}
	prefix := absPath + string(filepath.Separator)
	for dir := range bs.watchedDirs {
		if dir == absPath || strings.HasPrefix(dir, prefix) {
			if w.fsw != nil {
				_ = w.fsw.Remove(dir)
			}
			delete(bs.watchedDirs, dir)
			if dir == bs.rootDir {
				bs.rootInfo = nil
			}
		}
	}
}

func (w *Watcher) isBucketWatched(bucketName string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopping {
		return false
	}
	_, ok := w.buckets[bucketName]
	return ok
}

func (w *Watcher) isDirWatched(bucketName, absPath string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	bs, ok := w.buckets[bucketName]
	if !ok {
		return false
	}
	_, watched := bs.watchedDirs[absPath]
	return watched
}

func (w *Watcher) eventLoop(fsw *fsnotify.Watcher) {
	defer func() {
		w.beginStop(false)
		_ = w.closeFSW()
	}()

	for {
		select {
		case <-w.runCtx.Done():
			return
		case ev, ok := <-fsw.Events:
			if !ok {
				return
			}
			w.handleEvent(ev)
		case err, ok := <-fsw.Errors:
			if !ok {
				return
			}
			w.handleWatchError(err)
		}
	}
}

func (w *Watcher) handleEvent(ev fsnotify.Event) {
	if ev.Op == 0 || ev.Name == "" {
		return
	}
	if bucketName, isRoot := w.resolveBucketRootEvent(ev.Name); isRoot {
		w.handleBucketRootEvent(bucketName, ev.Op)
		return
	}
	bucketName, relKey, ok := w.resolveEventPath(ev.Name)
	if !ok || !w.isBucketWatched(bucketName) {
		return
	}

	absPath := filepath.Clean(ev.Name)
	if ev.Has(fsnotify.Remove) || ev.Has(fsnotify.Rename) {
		w.removeDirWatchesUnder(bucketName, absPath)
	}
	if ev.Op&^(fsnotify.Write|fsnotify.Chmod) == 0 && w.isDirWatched(bucketName, absPath) {
		return
	}
	if ev.Has(fsnotify.Create) || ev.Has(fsnotify.Rename) {
		if w.inspectCreatedPath(bucketName, relKey) {
			return
		}
	}

	w.scheduleKey(bucketName, relKey)
}

func (w *Watcher) handleBucketRootEvent(bucketName string, op fsnotify.Op) {
	if !w.isBucketWatched(bucketName) {
		return
	}
	if op.Has(fsnotify.Remove) || op.Has(fsnotify.Rename) {
		w.clearBucketWatches(bucketName)
		w.scheduleBucketRecovery(bucketName)
		return
	}
	if op.Has(fsnotify.Create) {
		// Ignore a delayed CREATE event from initial bucket creation when the
		// bucket root is actively being attached or already watched on the same
		// directory inode; otherwise runBucketRecovery would tear down and
		// re-add the watch, opening a blind window for immediate file writes.
		if w.isBucketRootWatchCurrent(bucketName) {
			return
		}
		w.scheduleBucketRecovery(bucketName)
	}
}

func (w *Watcher) isBucketRootWatchCurrent(bucketName string) bool {
	w.mu.Lock()
	if w.stopping {
		w.mu.Unlock()
		return true
	}
	bs, ok := w.buckets[bucketName]
	if !ok || bs.attaching {
		w.mu.Unlock()
		return true
	}
	_, watched := bs.watchedDirs[bs.rootDir]
	watchedInfo := bs.rootInfo
	rootDir := bs.rootDir
	w.mu.Unlock()

	if !watched || watchedInfo == nil {
		return false
	}
	curInfo, err := os.Lstat(rootDir)
	if err != nil || curInfo.Mode()&os.ModeSymlink != 0 || !curInfo.IsDir() {
		return false
	}
	return os.SameFile(watchedInfo, curInfo)
}

func (w *Watcher) handleWatchError(err error) {
	if err == nil || w.runCtx.Err() != nil || errors.Is(err, fsnotify.ErrClosed) {
		return
	}
	if errors.Is(err, fsnotify.ErrEventOverflow) {
		w.logger.WarnContext(w.runCtx, "filesystem watch event queue overflow; scheduling catch-up scan", "error", err)
		w.scheduleOverflowRecovery()
		return
	}
	w.logger.WarnContext(w.runCtx, "filesystem watch error", "error", err)
}

func (w *Watcher) inspectCreatedPath(bucketName, relKey string) bool {
	root, err := openBucketRoot(w.bucketsDir, bucketName)
	if err != nil {
		return true
	}
	defer func() { _ = root.Close() }()

	info, isSym, err := lstatNoSymlinkPath(root, relKey)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR)
	}
	if isSym {
		w.removeDirWatchesUnder(bucketName, filepath.Join(w.bucketsDir, bucketName, filepath.FromSlash(relKey)))
		return false
	}
	if info.IsDir() {
		if err := w.watchSubtree(root, bucketName, relKey, true); err != nil {
			w.logger.Warn("watch new subdirectory failed", "bucket", bucketName, "dir", relKey, "error", err)
		}
		return true
	}
	return false
}

func (w *Watcher) resolveBucketRootEvent(evName string) (string, bool) {
	clean := filepath.Clean(evName)
	relToBuckets, err := filepath.Rel(w.bucketsDir, clean)
	if err != nil || relToBuckets == "" || relToBuckets == "." || relToBuckets == ".." {
		return "", false
	}
	slashRel := filepath.ToSlash(relToBuckets)
	if strings.HasPrefix(slashRel, "../") || strings.Contains(slashRel, "/") {
		return "", false
	}
	if !naming.ValidBucketName(slashRel) {
		return "", false
	}
	return slashRel, true
}

func (w *Watcher) resolveEventPath(evName string) (bucketName, relKey string, ok bool) {
	clean := filepath.Clean(evName)
	relToBuckets, err := filepath.Rel(w.bucketsDir, clean)
	if err != nil || relToBuckets == "" || relToBuckets == "." || relToBuckets == ".." {
		return "", "", false
	}
	slashRel := filepath.ToSlash(relToBuckets)
	if strings.HasPrefix(slashRel, "../") {
		return "", "", false
	}
	bucket, rest, hasRest := strings.Cut(slashRel, "/")
	if !hasRest || bucket == "" || rest == "" {
		return "", "", false
	}
	safeKey, err := filetree.SafePath(rest)
	if err != nil {
		return "", "", false
	}
	return bucket, safeKey, true
}

func (w *Watcher) scheduleKey(bucketName, relKey string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping {
		return
	}
	if _, ok := w.buckets[bucketName]; !ok {
		return
	}

	dk := debounceKey{bucket: bucketName, key: relKey}
	if existing, ok := w.timers[dk]; ok {
		existing.timer.Stop()
	}

	w.nextGen++
	gen := w.nextGen
	pt := &pendingTimer{gen: gen}
	pt.timer = time.AfterFunc(w.debounce, func() {
		w.onTimerFire(dk, gen)
	})
	w.timers[dk] = pt
}

func (w *Watcher) onTimerFire(dk debounceKey, gen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping {
		return
	}
	cur, ok := w.timers[dk]
	if !ok || cur.gen != gen {
		return
	}
	delete(w.timers, dk)

	if _, ok := w.buckets[dk.bucket]; !ok {
		return
	}
	if _, queued := w.readySet[dk]; !queued {
		w.readySet[dk] = struct{}{}
		w.readyQueue = append(w.readyQueue, dk)
	}
	w.signalWorkLocked()
}

func (w *Watcher) scheduleOverflowRecovery() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping {
		return
	}
	w.overflowPending = true
	w.signalWorkLocked()
}

func (w *Watcher) scheduleBucketRecovery(bucketName string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.stopping {
		return
	}
	if _, ok := w.buckets[bucketName]; !ok {
		return
	}
	w.bucketRecoveries[bucketName] = struct{}{}
	w.signalWorkLocked()
}

func (w *Watcher) signalWorkLocked() {
	select {
	case w.workSignal <- struct{}{}:
	default:
	}
}

func (w *Watcher) workerLoop() {
	for {
		select {
		case <-w.runCtx.Done():
			return
		case <-w.workSignal:
			w.drainWork()
		}
	}
}

func (w *Watcher) drainWork() {
	for {
		if w.runCtx.Err() != nil {
			return
		}
		if w.takeOverflowPending() {
			w.runOverflowRecovery()
			continue
		}
		if bucketName, ok := w.popBucketRecovery(); ok {
			w.runBucketRecovery(bucketName)
			continue
		}
		dk, ok := w.popReadyKey()
		if !ok {
			return
		}
		w.reconcileKey(dk)
	}
}

func (w *Watcher) takeOverflowPending() bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.overflowPending {
		return false
	}
	w.overflowPending = false
	return true
}

func (w *Watcher) popBucketRecovery() (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.bucketRecoveries) == 0 {
		return "", false
	}
	var next string
	for name := range w.bucketRecoveries {
		if next == "" || name < next {
			next = name
		}
	}
	delete(w.bucketRecoveries, next)
	return next, true
}

func (w *Watcher) popReadyKey() (debounceKey, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.readyQueue) == 0 {
		return debounceKey{}, false
	}
	dk := w.readyQueue[0]
	w.readyQueue[0] = debounceKey{}
	w.readyQueue = w.readyQueue[1:]
	if len(w.readyQueue) == 0 {
		w.readyQueue = nil
	}
	delete(w.readySet, dk)
	return dk, true
}

func (w *Watcher) runOverflowRecovery() {
	runID := newWatchRunID()
	if err := w.rewatchBucketsDir(); err != nil && w.runCtx.Err() == nil {
		w.logger.WarnContext(w.runCtx, "rewatch buckets dir after overflow failed", "run_id", runID, "error", err)
	}
	states := w.snapshotBucketStates()
	for _, bs := range states {
		if bs.ctx.Err() != nil {
			continue
		}
		w.clearBucketWatches(bs.bucket.Name)
		if err := w.attachBucketTree(bs.bucket.Name, false); err != nil && !errors.Is(err, os.ErrNotExist) && bs.ctx.Err() == nil {
			w.logger.WarnContext(bs.ctx, "rewatch bucket after overflow failed", "run_id", runID, "bucket", bs.bucket.Name, "error", err)
		}
		if err := w.reconciler.MarkDirtyAndCatchUp(bs.ctx, bs.bucket); err != nil && bs.ctx.Err() == nil {
			w.logger.WarnContext(bs.ctx, "overflow catch-up scan failed", "run_id", runID, "bucket", bs.bucket.Name, "error", err)
			w.emitWatchAudit(bs.ctx, runID, "Watch.CatchUpScan", bs.bucket.Name, "", "CatchUpScanError")
		} else if bs.ctx.Err() == nil {
			w.logger.InfoContext(bs.ctx, "overflow catch-up scan completed", "run_id", runID, "bucket", bs.bucket.Name)
			w.emitWatchAudit(bs.ctx, runID, "Watch.CatchUpScan", bs.bucket.Name, "", "")
		}
	}
}

func (w *Watcher) runBucketRecovery(bucketName string) {
	runID := newWatchRunID()
	bs, ok := w.lookupBucketState(bucketName)
	if !ok || bs.ctx.Err() != nil {
		return
	}
	w.clearBucketWatches(bucketName)
	if err := w.attachBucketTree(bucketName, false); err != nil && !errors.Is(err, os.ErrNotExist) && bs.ctx.Err() == nil {
		w.logger.WarnContext(bs.ctx, "rewatch bucket root after change failed", "run_id", runID, "bucket", bucketName, "error", err)
	}
	if err := w.reconciler.MarkDirtyAndCatchUp(bs.ctx, bs.bucket); err != nil && bs.ctx.Err() == nil {
		w.logger.WarnContext(bs.ctx, "bucket root recovery catch-up scan failed", "run_id", runID, "bucket", bucketName, "error", err)
		w.emitWatchAudit(bs.ctx, runID, "Watch.CatchUpScan", bucketName, "", "CatchUpScanError")
	} else if bs.ctx.Err() == nil {
		w.logger.InfoContext(bs.ctx, "bucket root recovery catch-up scan completed", "run_id", runID, "bucket", bucketName)
		w.emitWatchAudit(bs.ctx, runID, "Watch.CatchUpScan", bucketName, "", "")
	}
}

func (w *Watcher) snapshotBucketStates() []*bucketState {
	w.mu.Lock()
	defer w.mu.Unlock()

	names := make([]string, 0, len(w.buckets))
	for name := range w.buckets {
		names = append(names, name)
	}
	slices.Sort(names)

	states := make([]*bucketState, 0, len(names))
	for _, name := range names {
		states = append(states, w.buckets[name])
	}
	return states
}

func (w *Watcher) lookupBucketState(bucketName string) (*bucketState, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopping {
		return nil, false
	}
	bs, ok := w.buckets[bucketName]
	return bs, ok
}

func (w *Watcher) reconcileKey(dk debounceKey) {
	bs, ok := w.lookupBucketState(dk.bucket)
	if !ok || bs.ctx.Err() != nil {
		return
	}

	safeKey, err := filetree.SafePath(dk.key)
	if err != nil {
		return
	}

	root, err := openBucketRoot(w.bucketsDir, dk.bucket)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && bs.ctx.Err() == nil {
			w.logger.Warn("open bucket root for reconcile failed", "bucket", dk.bucket, "key", safeKey, "error", err)
		}
		return
	}
	defer func() { _ = root.Close() }()

	info, isSym, err := lstatNoSymlinkPath(root, safeKey)
	if err != nil {
		w.reconcileStatError(bs, safeKey, err)
		return
	}

	if isSym {
		w.prunePath(bs, safeKey)
		return
	}
	if info.IsDir() {
		if watchErr := w.watchSubtree(root, dk.bucket, safeKey, true); watchErr != nil && bs.ctx.Err() == nil {
			w.logger.Warn("watch directory during reconcile failed", "bucket", dk.bucket, "dir", safeKey, "error", watchErr)
		}
		return
	}
	if !info.Mode().IsRegular() {
		w.prunePath(bs, safeKey)
		return
	}

	runID := newWatchRunID()
	if syncErr := w.reconciler.SyncFile(bs.ctx, bs.bucket, safeKey); syncErr != nil && bs.ctx.Err() == nil {
		w.logger.WarnContext(bs.ctx, "watch sync file failed", "run_id", runID, "bucket", dk.bucket, "key", safeKey, "error", syncErr)
		w.emitWatchAudit(bs.ctx, runID, "Watch.SyncFile", dk.bucket, safeKey, "SyncError")
	} else if bs.ctx.Err() == nil {
		w.logger.DebugContext(bs.ctx, "watch synced file", "run_id", runID, "bucket", dk.bucket, "key", safeKey)
		w.emitWatchAudit(bs.ctx, runID, "Watch.SyncFile", dk.bucket, safeKey, "")
	}
}

func (w *Watcher) reconcileStatError(bs *bucketState, safeKey string, statErr error) {
	if errors.Is(statErr, os.ErrNotExist) || errors.Is(statErr, syscall.ENOTDIR) {
		w.prunePath(bs, safeKey)
		return
	}
	if bs.ctx.Err() == nil {
		w.logger.WarnContext(bs.ctx, "watch lstat path failed", "bucket", bs.bucket.Name, "key", safeKey, "error", statErr)
	}
}

func (w *Watcher) prunePath(bs *bucketState, safeKey string) {
	runID := newWatchRunID()
	w.removeDirWatchesUnder(bs.bucket.Name, filepath.Join(bs.rootDir, filepath.FromSlash(safeKey)))
	if pruneErr := w.reconciler.PrunePath(bs.ctx, bs.bucket, safeKey); pruneErr != nil && bs.ctx.Err() == nil {
		w.logger.WarnContext(bs.ctx, "watch prune path failed", "run_id", runID, "bucket", bs.bucket.Name, "key", safeKey, "error", pruneErr)
		w.emitWatchAudit(bs.ctx, runID, "Watch.PrunePath", bs.bucket.Name, safeKey, "PruneError")
	} else if bs.ctx.Err() == nil {
		w.logger.DebugContext(bs.ctx, "watch pruned path", "run_id", runID, "bucket", bs.bucket.Name, "key", safeKey)
		w.emitWatchAudit(bs.ctx, runID, "Watch.PrunePath", bs.bucket.Name, safeKey, "")
	}
}

func newWatchRunID() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return "watch-" + hex.EncodeToString(raw[:])
}

func (w *Watcher) emitWatchAudit(ctx context.Context, runID, action, bucket, key, errCode string) {
	if w.audit == nil || !w.audit.ShouldAudit(audit.CategorySystemMutation) {
		return
	}
	_ = w.audit.EmitOutcome(ctx, audit.Event{
		RunID:     runID,
		Category:  audit.CategorySystemMutation,
		Action:    action,
		Actor:     audit.Actor{AuthType: audit.AuthTypeSystem},
		Bucket:    bucket,
		Key:       key,
		ErrorCode: errCode,
	})
}

func lstatNoSymlinkPath(root *os.Root, safeKey string) (os.FileInfo, bool, error) {
	parts := strings.Split(safeKey, "/")
	cur := ""
	var info os.FileInfo
	for i, part := range parts {
		if i == 0 {
			cur = part
		} else {
			cur += "/" + part
		}
		st, err := root.Lstat(cur)
		if err != nil {
			return nil, false, err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, true, nil
		}
		if i < len(parts)-1 && !st.IsDir() {
			return nil, false, syscall.ENOTDIR
		}
		info = st
	}
	return info, false, nil
}

func openBucketRoot(bucketsDir, bucketName string) (*os.Root, error) {
	if !naming.ValidBucketName(bucketName) {
		return nil, fmt.Errorf("invalid bucket name %q", bucketName)
	}
	parentRoot, err := os.OpenRoot(bucketsDir)
	if err != nil {
		return nil, fmt.Errorf("open buckets dir: %w", err)
	}
	defer func() { _ = parentRoot.Close() }()

	info, err := parentRoot.Lstat(bucketName)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("bucket root %q is not a regular directory", bucketName)
	}
	return parentRoot.OpenRoot(bucketName)
}

func readRootDirEntries(root *os.Root, dirRel string) ([]os.DirEntry, error) {
	f, err := root.Open(dirRel)
	if err != nil {
		return nil, err
	}
	entries, readErr := f.ReadDir(-1)
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	return entries, closeErr
}
