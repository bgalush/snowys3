package watch

import (
	"context"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestWatcherStateLifecycleAndWorkPriority(t *testing.T) {
	t.Parallel()

	var s watcherState
	if err := s.canStart(); err != nil {
		t.Fatalf("idle canStart: %v", err)
	}
	if err := s.transitionToRunning(context.Background(), nil); err != nil {
		t.Fatalf("transitionToRunning: %v", err)
	}
	if !s.isRunning() {
		t.Fatal("expected phaseRunning")
	}
	if err := s.canStart(); err == nil {
		t.Fatal("expected already-started error")
	}

	s.buckets["beta"] = s.newBucketState("/tmp", storage.Bucket{ID: 1, Name: "beta"})
	s.buckets["alpha"] = s.newBucketState("/tmp", storage.Bucket{ID: 2, Name: "alpha"})

	// Enqueue keys, bucket recoveries, and overflow; verify strict priority:
	// overflow > lexicographically smallest bucket recovery > FIFO ready keys.
	dk1 := debounceKey{bucket: "alpha", key: "k1"}
	dk2 := debounceKey{bucket: "beta", key: "k2"}
	s.scheduleDebounce(dk1, time.Hour, func(debounceKey, uint64) {})
	gen1 := s.nextGen
	s.scheduleDebounce(dk1, time.Hour, func(debounceKey, uint64) {})
	gen1New := s.nextGen
	// Stale timer generation must be ignored.
	s.fireTimer(dk1, gen1)
	if len(s.readyQueue) != 0 {
		t.Fatalf("stale timer generation enqueued work: %+v", s.readyQueue)
	}
	s.fireTimer(dk1, gen1New)

	s.scheduleDebounce(dk2, time.Hour, func(debounceKey, uint64) {})
	s.fireTimer(dk2, s.nextGen)

	s.enqueueBucketRecovery("beta")
	s.enqueueBucketRecovery("alpha")
	s.enqueueOverflow()

	wantOrder := []workItem{
		{kind: workOverflow},
		{kind: workBucketRecovery, bucket: "alpha"},
		{kind: workBucketRecovery, bucket: "beta"},
		{kind: workReconcileKey, key: dk1},
		{kind: workReconcileKey, key: dk2},
		{kind: workNone},
	}
	for i, want := range wantOrder {
		got := s.popNextWork()
		if got != want {
			t.Fatalf("pop[%d] = %+v, want %+v", i, got, want)
		}
	}

	// Detach cancels pending work only for the detached bucket.
	s.scheduleDebounce(dk1, time.Hour, func(debounceKey, uint64) {})
	s.fireTimer(dk1, s.nextGen)
	s.scheduleDebounce(dk2, time.Hour, func(debounceKey, uint64) {})
	s.fireTimer(dk2, s.nextGen)
	s.enqueueBucketRecovery("alpha")
	s.enqueueBucketRecovery("beta")

	cancelAlpha := s.detachBucket("alpha")
	if cancelAlpha == nil {
		t.Fatal("expected non-nil cancel func on detach")
	}
	cancelAlpha()

	if item := s.popNextWork(); item.kind != workBucketRecovery || item.bucket != "beta" {
		t.Fatalf("after detach alpha, expected beta recovery, got %+v", item)
	}
	if item := s.popNextWork(); item.kind != workReconcileKey || item.key != dk2 {
		t.Fatalf("after detach alpha, expected dk2, got %+v", item)
	}
	if item := s.popNextWork(); item.kind != workNone {
		t.Fatalf("expected workNone, got %+v", item)
	}

	// Closing transitions to phaseClosed and rejects restart.
	cancelRoot, bktCancels := s.transitionToStopping(true)
	if cancelRoot == nil || len(bktCancels) != 1 {
		t.Fatalf("transitionToStopping = (%v, %d cancels), want non-nil root + 1 bucket cancel", cancelRoot != nil, len(bktCancels))
	}
	cancelRoot()
	bktCancels[0]()
	if s.isRunning() {
		t.Fatal("expected not running after close")
	}
	if err := s.canStart(); err == nil || err.Error() != "watcher already closed" {
		t.Fatalf("canStart after close = %v, want watcher already closed", err)
	}
}
