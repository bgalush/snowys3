package watch

import (
	"context"
	"errors"

	"github.com/bgalush/snowys3/internal/filetreescan"
	"github.com/bgalush/snowys3/internal/sqlitex"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/layout"
)

// FiletreeReconciler adapts internal/filetreescan to the watch.Reconciler interface
// without introducing a package cycle between services, watch, and workflows.
type FiletreeReconciler struct {
	dirs layout.Dirs
	gate *sqlitex.WriterGate
}

// NewFiletreeReconciler creates a live watcher Reconciler backed by internal/filetreescan.
func NewFiletreeReconciler(dirs layout.Dirs, gate *sqlitex.WriterGate) *FiletreeReconciler {
	return &FiletreeReconciler{
		dirs: dirs,
		gate: gate,
	}
}

// CatchUpScan runs a synchronous chunked scan + missing-row prune + counter reconciliation
// for bucket, clearing dirty_scan on completion.
func (r *FiletreeReconciler) CatchUpScan(ctx context.Context, bucket storage.Bucket) error {
	_, err := filetreescan.ScanBucket(ctx, r.dirs, r.gate, bucket.ID, bucket.Name, true)
	if errors.Is(err, storage.ErrNoSuchBucket) {
		return nil
	}
	return err
}

// SyncFile hashes (outside WriterGate) and indexes relKey if new or changed,
// pruning the tracked row if the file vanished concurrently.
func (r *FiletreeReconciler) SyncFile(ctx context.Context, bucket storage.Bucket, relKey string) error {
	res, err := filetreescan.IndexSingleFile(ctx, r.dirs, r.gate, bucket.ID, bucket.Name, relKey)
	if err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) {
			return nil
		}
		return err
	}
	if res.Action == filetreescan.FileActionMissing {
		_, delErr := filetreescan.DeleteSingleFile(ctx, r.gate, bucket.ID, relKey)
		if errors.Is(delErr, storage.ErrNoSuchBucket) {
			return nil
		}
		return delErr
	}
	return nil
}

// PrunePath removes relKey and any nested keys under relKey + "/" from SQLite,
// adjusting bucket quota counters atomically.
func (r *FiletreeReconciler) PrunePath(ctx context.Context, bucket storage.Bucket, relKey string) error {
	_, err := filetreescan.DeletePath(ctx, r.gate, bucket.ID, relKey)
	if errors.Is(err, storage.ErrNoSuchBucket) {
		return nil
	}
	return err
}

// MarkDirtyAndCatchUp durably flags dirty_scan = 1 before running a full catch-up
// reconciliation scan (which clears dirty_scan = 0 once completed).
func (r *FiletreeReconciler) MarkDirtyAndCatchUp(ctx context.Context, bucket storage.Bucket) error {
	if err := filetreescan.MarkBucketDirty(ctx, r.gate, bucket.ID); err != nil {
		if errors.Is(err, storage.ErrNoSuchBucket) {
			return nil
		}
		return err
	}
	return r.CatchUpScan(ctx, bucket)
}
