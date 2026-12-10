package watch

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/bgalush/snowys3/internal/storage"
)

// watcherPhase represents the explicit lifecycle state of a Watcher.
type watcherPhase int

const (
	phaseIdle watcherPhase = iota
	phaseRunning
	phaseStopping
	phaseClosed
)

type workKind int

const (
	workNone workKind = iota
	workOverflow
	workBucketRecovery
	workReconcileKey
)

type workItem struct {
	kind   workKind
	bucket string
	key    debounceKey
}

// watcherState encapsulates all mutex-guarded lifecycle, watch registration,
// debounce timer, and prioritized reconciliation queue state for a Watcher.
// All methods assume the caller holds Watcher.mu.
type watcherState struct {
	phase             watcherPhase
	runCtx            context.Context
	cancel            context.CancelFunc
	fsw               *fsnotify.Watcher
	bucketsDirWatched bool
	buckets           map[string]*bucketState
	timers            map[debounceKey]*pendingTimer
	nextGen           uint64
	readyQueue        []debounceKey
	readySet          map[debounceKey]struct{}
	overflowPending   bool
	bucketRecoveries  map[string]struct{}
	workSignal        chan struct{}
}

func (s *watcherState) canStart() error {
	switch s.phase {
	case phaseClosed:
		return errors.New("watcher already closed")
	case phaseRunning, phaseStopping:
		return errors.New("watcher already started")
	case phaseIdle:
		return nil
	default:
		return errors.New("watcher already started")
	}
}

func (s *watcherState) isRunning() bool {
	return s.phase == phaseRunning
}

func (s *watcherState) isStoppingOrClosed() bool {
	return s.phase == phaseStopping || s.phase == phaseClosed
}

func (s *watcherState) transitionToRunning(ctx context.Context, fsw *fsnotify.Watcher) error {
	if err := s.canStart(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx) //nolint:gosec // G118: cancel stored in watcherState.cancel and called by transitionToStopping
	s.phase = phaseRunning
	s.runCtx = runCtx
	s.cancel = cancel
	s.fsw = fsw
	s.bucketsDirWatched = false
	s.buckets = make(map[string]*bucketState)
	s.timers = make(map[debounceKey]*pendingTimer)
	s.readyQueue = nil
	s.readySet = make(map[debounceKey]struct{})
	s.overflowPending = false
	s.bucketRecoveries = make(map[string]struct{})
	s.workSignal = make(chan struct{}, 1)
	return nil
}

// transitionToStopping moves the watcher into phaseStopping (or phaseClosed when markClosed is true),
// stops all pending timers, clears queued work, detaches all bucket states, and returns cancel functions
// for the caller to invoke after releasing the mutex.
func (s *watcherState) transitionToStopping(markClosed bool) (context.CancelFunc, []context.CancelFunc) {
	wasStopping := s.isStoppingOrClosed()
	if markClosed {
		s.phase = phaseClosed
	} else if !wasStopping {
		s.phase = phaseStopping
	}
	if wasStopping {
		return nil, nil
	}

	cancel := s.cancel
	for dk, pt := range s.timers {
		pt.timer.Stop()
		delete(s.timers, dk)
	}
	s.readyQueue = nil
	clear(s.readySet)
	s.overflowPending = false
	clear(s.bucketRecoveries)
	s.bucketsDirWatched = false

	bucketCancels := make([]context.CancelFunc, 0, len(s.buckets))
	for name, bs := range s.buckets {
		bucketCancels = append(bucketCancels, bs.cancel)
		delete(s.buckets, name)
	}
	return cancel, bucketCancels
}

func (s *watcherState) newBucketState(bucketsDir string, bucket storage.Bucket) *bucketState {
	bsCtx, bsCancel := context.WithCancel(s.runCtx) //nolint:gosec // G118: cancel stored in bucketState.cancel and called by detachBucket/transitionToStopping
	return &bucketState{
		bucket:      bucket,
		rootDir:     filepath.Join(bucketsDir, bucket.Name),
		watchedDirs: make(map[string]struct{}),
		ctx:         bsCtx,
		cancel:      bsCancel,
	}
}

func (s *watcherState) detachBucket(bucketName string) context.CancelFunc {
	bs, ok := s.buckets[bucketName]
	if !ok {
		return nil
	}
	delete(s.buckets, bucketName)
	delete(s.bucketRecoveries, bucketName)

	for dir := range bs.watchedDirs {
		if s.fsw != nil {
			_ = s.fsw.Remove(dir)
		}
		delete(bs.watchedDirs, dir)
	}

	s.cancelBucketWork(bucketName)
	return bs.cancel
}

func (s *watcherState) cancelBucketWork(bucketName string) {
	for dk, pt := range s.timers {
		if dk.bucket == bucketName {
			pt.timer.Stop()
			delete(s.timers, dk)
		}
	}

	if len(s.readyQueue) > 0 {
		filtered := s.readyQueue[:0]
		for _, dk := range s.readyQueue {
			if dk.bucket == bucketName {
				delete(s.readySet, dk)
				continue
			}
			filtered = append(filtered, dk)
		}
		s.readyQueue = filtered
	}
}

func (s *watcherState) scheduleDebounce(dk debounceKey, delay time.Duration, onFire func(debounceKey, uint64)) bool {
	if !s.isRunning() {
		return false
	}
	if _, ok := s.buckets[dk.bucket]; !ok {
		return false
	}
	if existing, ok := s.timers[dk]; ok {
		existing.timer.Stop()
	}

	s.nextGen++
	gen := s.nextGen
	pt := &pendingTimer{gen: gen}
	pt.timer = time.AfterFunc(delay, func() {
		onFire(dk, gen)
	})
	s.timers[dk] = pt
	return true
}

func (s *watcherState) fireTimer(dk debounceKey, gen uint64) {
	if !s.isRunning() {
		return
	}
	cur, ok := s.timers[dk]
	if !ok || cur.gen != gen {
		return
	}
	delete(s.timers, dk)

	if _, ok := s.buckets[dk.bucket]; !ok {
		return
	}
	if _, queued := s.readySet[dk]; !queued {
		s.readySet[dk] = struct{}{}
		s.readyQueue = append(s.readyQueue, dk)
	}
	s.signalWork()
}

func (s *watcherState) enqueueOverflow() {
	if !s.isRunning() {
		return
	}
	s.overflowPending = true
	s.signalWork()
}

func (s *watcherState) enqueueBucketRecovery(bucketName string) {
	if !s.isRunning() {
		return
	}
	if _, ok := s.buckets[bucketName]; !ok {
		return
	}
	s.bucketRecoveries[bucketName] = struct{}{}
	s.signalWork()
}

func (s *watcherState) signalWork() {
	if s.workSignal == nil {
		return
	}
	select {
	case s.workSignal <- struct{}{}:
	default:
	}
}

// popNextWork dequeues the highest-priority pending work item:
// 1. Global overflow recovery
// 2. Lexicographically smallest pending bucket root recovery
// 3. Oldest debounced key reconciliation
func (s *watcherState) popNextWork() workItem {
	if s.overflowPending {
		s.overflowPending = false
		return workItem{kind: workOverflow}
	}
	if len(s.bucketRecoveries) > 0 {
		var next string
		for name := range s.bucketRecoveries {
			if next == "" || name < next {
				next = name
			}
		}
		delete(s.bucketRecoveries, next)
		return workItem{kind: workBucketRecovery, bucket: next}
	}
	if len(s.readyQueue) > 0 {
		dk := s.readyQueue[0]
		s.readyQueue[0] = debounceKey{}
		s.readyQueue = s.readyQueue[1:]
		if len(s.readyQueue) == 0 {
			s.readyQueue = nil
		}
		delete(s.readySet, dk)
		return workItem{kind: workReconcileKey, key: dk}
	}
	return workItem{kind: workNone}
}

func (s *watcherState) sortedBucketNames() []string {
	names := make([]string, 0, len(s.buckets))
	for name := range s.buckets {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
