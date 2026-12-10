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

	mu           sync.Mutex
	state        watcherState
	fswCloseOnce sync.Once
	fswCloseErr  error
	wg           sync.WaitGroup

	// Unexported test synchronization hooks (nil in production).
	onDirWatched func(bucket, absDir string)
	// onAfterAddRootWatch runs while Watcher.mu is held (immediately after fsw.Add
	// on bs.rootDir and before the post-Add Lstat). Test hooks MUST perform raw
	// filesystem operations only and MUST NOT re-enter Watcher methods that lock w.mu.
	onAfterAddRootWatch func(bucket, absDir string)
	onTimerScheduled    func(dk debounceKey)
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

	return w.state.sortedBucketNames()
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
	return w.state.canStart()
}

func (w *Watcher) initRunningState(ctx context.Context, fsw *fsnotify.Watcher) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.transitionToRunning(ctx, fsw)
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

	if !w.state.isRunning() || w.state.fsw == nil || w.bucketsDir == "" || w.state.bucketsDirWatched {
		return nil
	}
	if err := w.state.fsw.Add(w.bucketsDir); err != nil {
		return fmt.Errorf("watch buckets dir %q: %w", w.bucketsDir, err)
	}
	w.state.bucketsDirWatched = true
	return nil
}

func (w *Watcher) rewatchBucketsDir() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.state.isRunning() || w.state.fsw == nil || w.bucketsDir == "" {
		return nil
	}
	if w.state.bucketsDirWatched {
		_ = w.state.fsw.Remove(w.bucketsDir)
		w.state.bucketsDirWatched = false
	}
	if err := w.state.fsw.Add(w.bucketsDir); err != nil {
		return fmt.Errorf("watch buckets dir %q: %w", w.bucketsDir, err)
	}
	w.state.bucketsDirWatched = true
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
	cancel, bucketCancels := w.state.transitionToStopping(markClosed)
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
	fsw := w.state.fsw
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
	if !w.state.isRunning() {
		w.mu.Unlock()
		return nil, false
	}

	var oldCancel context.CancelFunc
	if existing, ok := w.state.buckets[bucket.Name]; ok {
		if existing.bucket.ID == bucket.ID {
			w.mu.Unlock()
			return nil, false
		}
		oldCancel = w.state.detachBucket(bucket.Name)
	}

	bs := w.state.newBucketState(w.bucketsDir, bucket)
	bs.attaching = true
	w.state.buckets[bucket.Name] = bs
	w.wg.Add(1)
	w.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	return bs, true
}

func (w *Watcher) finishDynamicAttach(bs *bucketState) {
	w.mu.Lock()
	cur, ok := w.state.buckets[bs.bucket.Name]
	if !ok || cur != bs {
		w.mu.Unlock()
		return
	}
	bs.attaching = false
	_, watched := bs.watchedDirs[bs.rootDir]
	watchedInfo := bs.rootInfo
	rootDir := bs.rootDir
	w.mu.Unlock()

	if !watched || watchedInfo == nil {
		w.scheduleBucketRecovery(bs.bucket.Name)
		return
	}
	curInfo, err := os.Lstat(rootDir)
	if err != nil || curInfo.Mode()&os.ModeSymlink != 0 || !curInfo.IsDir() || !os.SameFile(watchedInfo, curInfo) {
		w.scheduleBucketRecovery(bs.bucket.Name)
	}
}

// OnBucketDeleted removes all filesystem watches and cancels pending debounce
// timers and in-flight bucket operations for bucketName.
func (w *Watcher) OnBucketDeleted(bucketName string) {
	if w == nil || !w.spec.Enabled || bucketName == "" {
		return
	}

	w.mu.Lock()
	cancel := w.state.detachBucket(bucketName)
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

func (w *Watcher) registerBucketState(bucket storage.Bucket) *bucketState {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.state.isRunning() {
		return nil
	}
	bs := w.state.newBucketState(w.bucketsDir, bucket)
	w.state.buckets[bucket.Name] = bs
	return bs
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

	var expectedRootInfo os.FileInfo
	if relDir == "" {
		info, err := root.Stat(".")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		expectedRootInfo = info
	}

	// Add the watch BEFORE listing directory entries so concurrent creates inside
	// this directory cannot fall between ReadDir and fsnotify.Add.
	if err := w.addDirWatch(bucketName, absDir, expectedRootInfo); err != nil {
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

func (w *Watcher) addDirWatch(bucketName, absDir string, expectedRootInfo os.FileInfo) error {
	w.mu.Lock()
	if !w.state.isRunning() || w.state.fsw == nil {
		w.mu.Unlock()
		return nil
	}
	bs, ok := w.state.buckets[bucketName]
	if !ok {
		w.mu.Unlock()
		return nil
	}
	if _, exists := bs.watchedDirs[absDir]; exists {
		w.mu.Unlock()
		return nil
	}
	if absDir == bs.rootDir {
		return w.addBucketRootWatchLocked(bucketName, absDir, bs, expectedRootInfo)
	}
	if err := w.state.fsw.Add(absDir); err != nil {
		w.mu.Unlock()
		return err
	}
	bs.watchedDirs[absDir] = struct{}{}
	hook := w.onDirWatched
	w.mu.Unlock()

	if hook != nil {
		hook(bucketName, absDir)
	}
	return nil
}

// addBucketRootWatchLocked attaches an fsnotify watch to bs.rootDir while holding w.mu,
// verifying via before/after Lstat + os.SameFile that the directory inode was not replaced
// before or during fsw.Add. It always releases w.mu before returning.
func (w *Watcher) addBucketRootWatchLocked(bucketName, absDir string, bs *bucketState, expectedRootInfo os.FileInfo) error {
	beforeInfo, err := os.Lstat(absDir)
	if err != nil {
		w.mu.Unlock()
		return err
	}
	if beforeInfo.Mode()&os.ModeSymlink != 0 || !beforeInfo.IsDir() ||
		(expectedRootInfo != nil && !os.SameFile(expectedRootInfo, beforeInfo)) {
		bs.rootInfo = nil
		w.state.enqueueBucketRecovery(bucketName)
		w.mu.Unlock()
		return nil
	}
	if err := w.state.fsw.Add(absDir); err != nil {
		w.mu.Unlock()
		return err
	}
	// Test hook invoked while w.mu is held (raw filesystem ops only; must not re-enter Watcher).
	if w.onAfterAddRootWatch != nil {
		w.onAfterAddRootWatch(bucketName, absDir)
	}
	afterInfo, afterErr := os.Lstat(absDir)
	if afterErr != nil || afterInfo.Mode()&os.ModeSymlink != 0 || !afterInfo.IsDir() || !os.SameFile(beforeInfo, afterInfo) {
		_ = w.state.fsw.Remove(absDir)
		bs.rootInfo = nil
		w.state.enqueueBucketRecovery(bucketName)
		w.mu.Unlock()
		return nil
	}
	bs.watchedDirs[absDir] = struct{}{}
	bs.rootInfo = afterInfo
	hook := w.onDirWatched
	w.mu.Unlock()

	if hook != nil {
		hook(bucketName, absDir)
	}
	return nil
}

func (w *Watcher) clearBucketWatches(bucketName string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	bs, ok := w.state.buckets[bucketName]
	if !ok {
		return
	}
	bs.rootInfo = nil
	for dir := range bs.watchedDirs {
		if w.state.fsw != nil {
			_ = w.state.fsw.Remove(dir)
		}
		delete(bs.watchedDirs, dir)
	}
}

func (w *Watcher) removeDirWatchesUnder(bucketName, absPath string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	bs, ok := w.state.buckets[bucketName]
	if !ok {
		return
	}
	prefix := absPath + string(filepath.Separator)
	for dir := range bs.watchedDirs {
		if dir == absPath || strings.HasPrefix(dir, prefix) {
			if w.state.fsw != nil {
				_ = w.state.fsw.Remove(dir)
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
	if !w.state.isRunning() {
		return false
	}
	_, ok := w.state.buckets[bucketName]
	return ok
}

func (w *Watcher) isDirWatched(bucketName, absPath string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	bs, ok := w.state.buckets[bucketName]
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
		case <-w.state.runCtx.Done():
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
	if w.state.isStoppingOrClosed() {
		w.mu.Unlock()
		return true
	}
	bs, ok := w.state.buckets[bucketName]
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
	if err == nil || w.state.runCtx.Err() != nil || errors.Is(err, fsnotify.ErrClosed) {
		return
	}
	if errors.Is(err, fsnotify.ErrEventOverflow) {
		w.logger.WarnContext(w.state.runCtx, "filesystem watch event queue overflow; scheduling catch-up scan", "error", err)
		w.scheduleOverflowRecovery()
		return
	}
	w.logger.WarnContext(w.state.runCtx, "filesystem watch error", "error", err)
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

func (w *Watcher) pendingTimerCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.state.timers)
}

func (w *Watcher) scheduleKey(bucketName, relKey string) {
	dk := debounceKey{bucket: bucketName, key: relKey}
	w.mu.Lock()
	scheduled := w.state.scheduleDebounce(dk, w.debounce, w.onTimerFire)
	hook := w.onTimerScheduled
	w.mu.Unlock()

	if scheduled && hook != nil {
		hook(dk)
	}
}

func (w *Watcher) onTimerFire(dk debounceKey, gen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.fireTimer(dk, gen)
}

func (w *Watcher) scheduleOverflowRecovery() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.enqueueOverflow()
}

func (w *Watcher) scheduleBucketRecovery(bucketName string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.enqueueBucketRecovery(bucketName)
}

func (w *Watcher) workerLoop() {
	for {
		select {
		case <-w.state.runCtx.Done():
			return
		case <-w.state.workSignal:
			w.drainWork()
		}
	}
}

func (w *Watcher) drainWork() {
	for {
		if w.state.runCtx.Err() != nil {
			return
		}
		item := w.popNextWork()
		switch item.kind {
		case workNone:
			return
		case workOverflow:
			w.runOverflowRecovery()
		case workBucketRecovery:
			w.runBucketRecovery(item.bucket)
		case workReconcileKey:
			w.reconcileKey(item.key)
		}
	}
}

func (w *Watcher) popNextWork() workItem {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state.popNextWork()
}

func (w *Watcher) runOverflowRecovery() {
	runID := newWatchRunID()
	if err := w.rewatchBucketsDir(); err != nil && w.state.runCtx.Err() == nil {
		w.logger.WarnContext(w.state.runCtx, "rewatch buckets dir after overflow failed", "run_id", runID, "error", err)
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

	names := w.state.sortedBucketNames()
	states := make([]*bucketState, 0, len(names))
	for _, name := range names {
		states = append(states, w.state.buckets[name])
	}
	return states
}

func (w *Watcher) lookupBucketState(bucketName string) (*bucketState, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.state.isRunning() {
		return nil, false
	}
	bs, ok := w.state.buckets[bucketName]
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
	if err := w.emitWatchIntent(bs.ctx, runID, "Watch.SyncFile", dk.bucket, safeKey); err != nil {
		w.logger.ErrorContext(bs.ctx, "watch sync file aborted: strict audit intent failed", "run_id", runID, "bucket", dk.bucket, "key", safeKey, "error", err)
		return
	}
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
	if err := w.emitWatchIntent(bs.ctx, runID, "Watch.PrunePath", bs.bucket.Name, safeKey); err != nil {
		w.logger.ErrorContext(bs.ctx, "watch prune path aborted: strict audit intent failed", "run_id", runID, "bucket", bs.bucket.Name, "key", safeKey, "error", err)
		return
	}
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

func (w *Watcher) emitWatchIntent(ctx context.Context, runID, action, bucket, key string) error {
	if w.audit == nil || !w.audit.ShouldAudit(audit.CategorySystemMutation) {
		return nil
	}
	return w.audit.EmitIntent(ctx, audit.Event{
		RunID:    runID,
		Category: audit.CategorySystemMutation,
		Action:   action,
		Actor:    audit.Actor{AuthType: audit.AuthTypeSystem},
		Bucket:   bucket,
		Key:      key,
	})
}

func (w *Watcher) emitWatchAudit(ctx context.Context, runID, action, bucket, key, errCode string) {
	if w.audit == nil || !w.audit.ShouldAudit(audit.CategorySystemMutation) {
		return
	}
	if err := w.audit.EmitOutcome(ctx, audit.Event{
		RunID:     runID,
		Category:  audit.CategorySystemMutation,
		Action:    action,
		Actor:     audit.Actor{AuthType: audit.AuthTypeSystem},
		Bucket:    bucket,
		Key:       key,
		ErrorCode: errCode,
	}); err != nil && w.logger != nil {
		w.logger.WarnContext(ctx, "watch audit outcome emission failed", "run_id", runID, "action", action, "bucket", bucket, "error", err)
	}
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
