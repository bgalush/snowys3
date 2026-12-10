package maintenance

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"time"

	"go.laravel.com/date"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/metrics"
	"github.com/bgalush/snowys3/internal/storage/cas"
	"github.com/bgalush/snowys3/internal/storage/filetree"
)

const scrubPageSize = 256

// ScrubberProvider is optionally implemented by application service containers
// to expose the shared bit-rot Scrubber without introducing package cycles.
type ScrubberProvider interface {
	StorageScrubber() *Scrubber
}

// ScrubberConfig configures the throttled background bit-rot Scrubber.
type ScrubberConfig struct {
	CAS               *cas.Backend
	Filetree          *filetree.FiletreeBackend
	Metrics           *metrics.Registry
	Audit             *audit.Dispatcher
	BudgetBytesPerSec float64 // <= 0 means unlimited throughput
	MaxItemsPerRun    int     // <= 0 means no item cap per run
	MaxBytesPerRun    int64   // <= 0 means no byte cap per run
	Logger            *slog.Logger
}

// ScrubReport summarizes a completed or partial bit-rot scrubber run.
type ScrubReport struct {
	RunID             string
	BlobsChecked      int
	BlobsValid        int
	BlobsHealed       int
	BlobsCorrupted    int
	BlobsMissing      int
	BlobsSkipped      int
	BlobsUnverifiable int
	ObjectsChecked    int
	ObjectsValid      int
	ObjectsHealed     int
	ObjectsCorrupted  int
	ObjectsSkipped    int
	BytesRead         int64
	CompletedAt       time.Time
}

// TotalChecked returns the total number of CAS blobs and filetree objects verified.
func (r ScrubReport) TotalChecked() int {
	return r.BlobsChecked + r.ObjectsChecked
}

// TotalCorrupted returns the total number of corrupted/missing items detected in the run.
func (r ScrubReport) TotalCorrupted() int {
	return r.BlobsCorrupted + r.BlobsMissing + r.ObjectsCorrupted
}

// BytesPerSecond converts a byte count per period (e.g. 100MiB / 1min) to bytes/sec.
// Non-positive bytes or period yields 0 (unlimited).
func BytesPerSecond(bytes int64, per time.Duration) float64 {
	if bytes <= 0 || per <= 0 {
		return 0
	}
	return float64(bytes) / per.Seconds()
}

// Scrubber performs rate-limited background integrity verification across CAS blobs
// and filetree objects ordered by oldest last_verified_at (NULLS FIRST).
type Scrubber struct {
	cas               *cas.Backend
	filetree          *filetree.FiletreeBackend
	metrics           *metrics.Registry
	audit             *audit.Dispatcher
	budgetBytesPerSec float64
	maxItemsPerRun    int
	maxBytesPerRun    int64
	logger            *slog.Logger
	sem               chan struct{}

	// Clock and sleep hooks default to real wall-clock timers and may be overridden in tests.
	nowFn   func() time.Time
	sleepFn func(ctx context.Context, d time.Duration) error
}

// NewScrubber constructs a throttled background bit-rot Scrubber.
func NewScrubber(cfg ScrubberConfig) *Scrubber {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	budget := cfg.BudgetBytesPerSec
	if budget < 0 || math.IsNaN(budget) || math.IsInf(budget, 0) {
		budget = 0
	}
	return &Scrubber{
		cas:               cfg.CAS,
		filetree:          cfg.Filetree,
		metrics:           cfg.Metrics,
		audit:             cfg.Audit,
		budgetBytesPerSec: budget,
		maxItemsPerRun:    cfg.MaxItemsPerRun,
		maxBytesPerRun:    cfg.MaxBytesPerRun,
		logger:            logger,
		sem:               make(chan struct{}, 1),
		nowFn:             time.Now,
		sleepFn:           sleepWithContext,
	}
}

// Run executes one serialized bit-rot scrubber pass ordered by oldest last_verified_at
// (NULLS FIRST) across CAS blobs and filetree objects within the configured budget.
func (s *Scrubber) Run(ctx context.Context) (ScrubReport, error) {
	var report ScrubReport
	if s == nil {
		return report, nil
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return report, ctx.Err()
	}

	start := time.Now()
	report.RunID = newMaintenanceRunID("scrub")
	runStart := scrubberNowUTC(ctx)
	if s.audit != nil && s.audit.ShouldAudit(audit.CategorySystemMutation) {
		if err := s.audit.EmitIntent(ctx, audit.Event{
			RunID:    report.RunID,
			Category: audit.CategorySystemMutation,
			Action:   "Scrubber.Run",
			Actor:    audit.Actor{AuthType: audit.AuthTypeSystem},
		}); err != nil {
			s.logger.ErrorContext(ctx, "storage integrity scrub aborted: strict audit intent failed", "run_id", report.RunID, "error", err)
			return report, fmt.Errorf("scrubber: audit intent failed: %w", err)
		}
	}
	limiter := newByteRateLimiter(s.budgetBytesPerSec, s.nowFn, s.sleepFn)

	var (
		casStream = newCASScrubStream(s.cas, runStart)
		ftStream  = newFiletreeScrubStream(s.filetree, runStart)
		preferFT  bool
		runErr    error
	)

	for {
		if err := ctx.Err(); err != nil {
			runErr = err
			break
		}
		if s.reachedRunLimit(report) {
			break
		}

		casHead, hasCAS, err := casStream.peek(ctx)
		if err != nil {
			runErr = err
			break
		}
		ftHead, hasFT, err := ftStream.peek(ctx)
		if err != nil {
			runErr = err
			break
		}
		if !hasCAS && !hasFT {
			break
		}

		kind := pickNextScrubSource(casHead, hasCAS, ftHead, hasFT, preferFT)
		if kind == scrubSourceCAS {
			cand := casStream.pop()
			preferFT = true
			if err := s.processCASBlob(ctx, cand, limiter, &report); err != nil {
				runErr = err
				break
			}
			continue
		}

		cand := ftStream.pop()
		preferFT = false
		if err := s.processFiletreeObject(ctx, cand, limiter, &report); err != nil {
			runErr = err
			break
		}
	}

	s.updateMetricsAfterRun(ctx, &report, runErr)
	durationMS := time.Since(start).Milliseconds()
	switch {
	case runErr != nil:
		s.logger.ErrorContext(ctx, "storage integrity scrub finished with error",
			"run_id", report.RunID,
			"blobs_checked", report.BlobsChecked,
			"blobs_corrupted", report.BlobsCorrupted,
			"blobs_missing", report.BlobsMissing,
			"blobs_healed", report.BlobsHealed,
			"objects_checked", report.ObjectsChecked,
			"objects_corrupted", report.ObjectsCorrupted,
			"objects_healed", report.ObjectsHealed,
			"bytes_read", report.BytesRead,
			"duration_ms", durationMS,
			"error", runErr,
		)
	case report.TotalCorrupted() > 0:
		s.logger.WarnContext(ctx, "storage integrity scrub detected corruption",
			"run_id", report.RunID,
			"blobs_checked", report.BlobsChecked,
			"blobs_corrupted", report.BlobsCorrupted,
			"blobs_missing", report.BlobsMissing,
			"blobs_healed", report.BlobsHealed,
			"objects_checked", report.ObjectsChecked,
			"objects_corrupted", report.ObjectsCorrupted,
			"objects_healed", report.ObjectsHealed,
			"bytes_read", report.BytesRead,
			"duration_ms", durationMS,
		)
	default:
		s.logger.InfoContext(ctx, "storage integrity scrub completed",
			"run_id", report.RunID,
			"blobs_checked", report.BlobsChecked,
			"blobs_healed", report.BlobsHealed,
			"objects_checked", report.ObjectsChecked,
			"objects_healed", report.ObjectsHealed,
			"bytes_read", report.BytesRead,
			"duration_ms", durationMS,
		)
	}
	return report, runErr
}

func (s *Scrubber) reachedRunLimit(report ScrubReport) bool {
	if s.maxItemsPerRun > 0 && report.TotalChecked() >= s.maxItemsPerRun {
		return true
	}
	if s.maxBytesPerRun > 0 && report.BytesRead >= s.maxBytesPerRun {
		return true
	}
	return false
}

func (s *Scrubber) processCASBlob(
	ctx context.Context,
	cand cas.ScrubBlobCandidate,
	limiter *byteRateLimiter,
	report *ScrubReport,
) error {
	res, err := s.cas.VerifyBlobForScrub(ctx, cand, limiter.Consume)
	report.BytesRead += res.BytesRead
	if err != nil {
		return err
	}

	switch res.Outcome {
	case cas.ScrubOutcomeValid:
		report.BlobsChecked++
		report.BlobsValid++
		if res.Healed {
			report.BlobsHealed++
			s.logger.InfoContext(ctx, "scrubber verified previously corrupted CAS blob as healthy",
				"run_id", report.RunID,
				"blob_id", res.BlobID,
				"sha256", res.SHA256,
			)
			s.emitScrubAudit(ctx, report.RunID, "Scrubber.RecoverBlob", "", "", res.SHA256, "")
		}
	case cas.ScrubOutcomeCorrupted:
		report.BlobsChecked++
		report.BlobsCorrupted++
		s.logger.ErrorContext(ctx, "scrubber detected corrupted CAS blob",
			"run_id", report.RunID,
			"blob_id", res.BlobID,
			"sha256", res.SHA256,
			"reason", res.Reason,
		)
		s.emitScrubAudit(ctx, report.RunID, "Scrubber.MarkBlobCorrupted", "", "", res.SHA256, "CorruptedBlob")
	case cas.ScrubOutcomeMissing:
		report.BlobsChecked++
		report.BlobsMissing++
		s.logger.ErrorContext(ctx, "scrubber detected missing CAS blob",
			"run_id", report.RunID,
			"blob_id", res.BlobID,
			"sha256", res.SHA256,
			"reason", res.Reason,
		)
		s.emitScrubAudit(ctx, report.RunID, "Scrubber.MarkBlobMissing", "", "", res.SHA256, "MissingBlob")
	case cas.ScrubOutcomeSkipped:
		report.BlobsSkipped++
	case cas.ScrubOutcomeUnverifiable:
		report.BlobsChecked++
		report.BlobsUnverifiable++
		s.logger.WarnContext(ctx, "scrubber could not verify SSE-S3 blob DEK",
			"run_id", report.RunID,
			"blob_id", res.BlobID,
			"sha256", res.SHA256,
			"reason", res.Reason,
		)
	}
	return nil
}

func (s *Scrubber) processFiletreeObject(
	ctx context.Context,
	cand filetree.ScrubObjectCandidate,
	limiter *byteRateLimiter,
	report *ScrubReport,
) error {
	var expectedSHA string
	if cand.SHA256 != nil {
		expectedSHA = *cand.SHA256
	}
	res, err := s.filetree.VerifyObjectForScrubWithPace(
		ctx,
		cand.BucketName,
		cand.ID,
		cand.Key,
		cand.Size,
		cand.FileMtimeNs,
		expectedSHA,
		limiter.Consume,
	)
	report.BytesRead += res.BytesRead
	if err != nil {
		return err
	}

	switch res.Outcome {
	case filetree.ScrubOutcomeValid:
		report.ObjectsChecked++
		report.ObjectsValid++
		if res.Healed {
			report.ObjectsHealed++
			s.logger.InfoContext(ctx, "scrubber verified previously corrupted filetree object as healthy",
				"run_id", report.RunID,
				"object_id", res.ObjectID,
				"bucket", res.Bucket,
				"key", cand.Key,
			)
			s.emitScrubAudit(ctx, report.RunID, "Scrubber.RecoverObject", res.Bucket, cand.Key, "", "")
		}
	case filetree.ScrubOutcomeCorrupted:
		report.ObjectsChecked++
		report.ObjectsCorrupted++
		s.logger.ErrorContext(ctx, "scrubber detected corrupted filetree object",
			"run_id", report.RunID,
			"object_id", res.ObjectID,
			"bucket", res.Bucket,
			"key", cand.Key,
			"reason", res.Reason,
		)
		s.emitScrubAudit(ctx, report.RunID, "Scrubber.MarkObjectCorrupted", res.Bucket, cand.Key, "", "CorruptedObject")
	case filetree.ScrubOutcomeSkipped:
		report.ObjectsSkipped++
	}
	return nil
}

func (s *Scrubber) updateMetricsAfterRun(ctx context.Context, report *ScrubReport, runErr error) {
	if runErr == nil {
		report.CompletedAt = scrubberNowUTC(ctx)
	}
	if s.metrics == nil {
		return
	}
	if runErr == nil {
		s.metrics.SetScrubberLastRun(report.CompletedAt)
		s.metrics.SetScrubberUnverifiableBlobs(int64(report.BlobsUnverifiable))
		if _, err := s.metrics.RefreshIntegrity(ctx); err != nil {
			s.logger.WarnContext(ctx, "scrubber failed to refresh integrity metrics", "run_id", report.RunID, "error", err)
		}
		return
	}

	if report.BlobsUnverifiable > 0 {
		s.metrics.SetScrubberUnverifiableBlobs(int64(report.BlobsUnverifiable))
	}
	if report.TotalCorrupted() > 0 {
		if _, err := s.metrics.RefreshIntegrity(context.WithoutCancel(ctx)); err != nil {
			s.logger.WarnContext(ctx, "scrubber failed to refresh integrity metrics after interrupted run", "run_id", report.RunID, "error", err)
		}
	}
}

type scrubSource int

const (
	scrubSourceCAS scrubSource = iota
	scrubSourceFiletree
)

func pickNextScrubSource(
	casHead cas.ScrubBlobCandidate,
	hasCAS bool,
	ftHead filetree.ScrubObjectCandidate,
	hasFT bool,
	preferFT bool,
) scrubSource {
	if !hasFT {
		return scrubSourceCAS
	}
	if !hasCAS {
		return scrubSourceFiletree
	}

	cmp := compareVerifiedAt(casHead.LastVerifiedAt, ftHead.LastVerifiedAt)
	switch {
	case cmp < 0:
		return scrubSourceCAS
	case cmp > 0:
		return scrubSourceFiletree
	case preferFT:
		return scrubSourceFiletree
	default:
		return scrubSourceCAS
	}
}

func compareVerifiedAt(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case a.Before(*b):
		return -1
	case a.After(*b):
		return 1
	default:
		return 0
	}
}

type casScrubStream struct {
	backend            *cas.Backend
	verifiedAtOrBefore time.Time
	buf                []cas.ScrubBlobCandidate
	idx                int
	cursorLastVerified *time.Time
	cursorID           int64
	hasCursor          bool
	exhausted          bool
	seen               map[int64]struct{}
}

func newCASScrubStream(backend *cas.Backend, verifiedAtOrBefore time.Time) *casScrubStream {
	return &casScrubStream{
		backend:            backend,
		verifiedAtOrBefore: verifiedAtOrBefore,
		exhausted:          backend == nil,
		seen:               make(map[int64]struct{}),
	}
}

func (st *casScrubStream) peek(ctx context.Context) (cas.ScrubBlobCandidate, bool, error) {
	for {
		for st.idx < len(st.buf) {
			cand := st.buf[st.idx]
			if _, dup := st.seen[cand.ID]; dup {
				st.idx++
				continue
			}
			return cand, true, nil
		}
		if st.exhausted {
			return cas.ScrubBlobCandidate{}, false, nil
		}

		page, err := st.backend.ListBlobsForScrub(
			ctx,
			st.verifiedAtOrBefore,
			st.cursorLastVerified,
			st.cursorID,
			st.hasCursor,
			scrubPageSize,
		)
		if err != nil {
			return cas.ScrubBlobCandidate{}, false, err
		}
		if len(page) == 0 {
			st.exhausted = true
			return cas.ScrubBlobCandidate{}, false, nil
		}

		last := page[len(page)-1]
		st.cursorLastVerified = cloneTimePtr(last.LastVerifiedAt)
		st.cursorID = last.ID
		st.hasCursor = true
		st.buf = page
		st.idx = 0
		if len(page) < scrubPageSize {
			st.exhausted = true
		}
	}
}

func (st *casScrubStream) pop() cas.ScrubBlobCandidate {
	cand := st.buf[st.idx]
	st.idx++
	st.seen[cand.ID] = struct{}{}
	return cand
}

type filetreeScrubStream struct {
	backend            *filetree.FiletreeBackend
	verifiedAtOrBefore time.Time
	buf                []filetree.ScrubObjectCandidate
	idx                int
	cursorLastVerified *time.Time
	cursorID           int64
	hasCursor          bool
	exhausted          bool
	seen               map[int64]struct{}
}

func newFiletreeScrubStream(backend *filetree.FiletreeBackend, verifiedAtOrBefore time.Time) *filetreeScrubStream {
	return &filetreeScrubStream{
		backend:            backend,
		verifiedAtOrBefore: verifiedAtOrBefore,
		exhausted:          backend == nil,
		seen:               make(map[int64]struct{}),
	}
}

func (st *filetreeScrubStream) peek(ctx context.Context) (filetree.ScrubObjectCandidate, bool, error) {
	for {
		for st.idx < len(st.buf) {
			cand := st.buf[st.idx]
			if _, dup := st.seen[cand.ID]; dup {
				st.idx++
				continue
			}
			return cand, true, nil
		}
		if st.exhausted {
			return filetree.ScrubObjectCandidate{}, false, nil
		}

		page, err := st.backend.ListObjectsForScrub(
			ctx,
			st.verifiedAtOrBefore,
			st.cursorLastVerified,
			st.cursorID,
			st.hasCursor,
			scrubPageSize,
		)
		if err != nil {
			return filetree.ScrubObjectCandidate{}, false, err
		}
		if len(page) == 0 {
			st.exhausted = true
			return filetree.ScrubObjectCandidate{}, false, nil
		}

		last := page[len(page)-1]
		st.cursorLastVerified = cloneTimePtr(last.LastVerifiedAt)
		st.cursorID = last.ID
		st.hasCursor = true
		st.buf = page
		st.idx = 0
		if len(page) < scrubPageSize {
			st.exhausted = true
		}
	}
}

func (st *filetreeScrubStream) pop() filetree.ScrubObjectCandidate {
	cand := st.buf[st.idx]
	st.idx++
	st.seen[cand.ID] = struct{}{}
	return cand
}

type byteRateLimiter struct {
	bytesPerSec float64
	nowFn       func() time.Time
	sleepFn     func(ctx context.Context, d time.Duration) error
	start       time.Time
	consumed    int64
	started     bool
}

func newByteRateLimiter(
	bytesPerSec float64,
	nowFn func() time.Time,
	sleepFn func(ctx context.Context, d time.Duration) error,
) *byteRateLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	return &byteRateLimiter{
		bytesPerSec: bytesPerSec,
		nowFn:       nowFn,
		sleepFn:     sleepFn,
	}
}

func (l *byteRateLimiter) Consume(ctx context.Context, n int64) error {
	if l == nil || l.bytesPerSec <= 0 || n <= 0 {
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	now := l.nowFn()
	if !l.started {
		l.start = now
		l.started = true
	}
	l.consumed += n

	expectedSec := float64(l.consumed) / l.bytesPerSec
	maxSec := float64(math.MaxInt64) / float64(time.Second)
	if expectedSec >= maxSec {
		expectedSec = maxSec - 1
	}
	expected := time.Duration(expectedSec * float64(time.Second))
	elapsed := now.Sub(l.start)
	if wait := expected - elapsed; wait > 0 {
		return l.sleepFn(ctx, wait)
	}
	return nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := t.UTC()
	return &cp
}

func scrubberNowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}

func (s *Scrubber) emitScrubAudit(ctx context.Context, runID, action, bucket, key, blobHash, errCode string) {
	if s.audit == nil || !s.audit.ShouldAudit(audit.CategorySystemMutation) {
		return
	}
	if err := s.audit.EmitOutcome(ctx, audit.Event{
		RunID:     runID,
		Category:  audit.CategorySystemMutation,
		Action:    action,
		Actor:     audit.Actor{AuthType: audit.AuthTypeSystem},
		Bucket:    bucket,
		Key:       key,
		BlobHash:  blobHash,
		ErrorCode: errCode,
	}); err != nil && s.logger != nil {
		s.logger.WarnContext(ctx, "scrubber audit outcome emission failed", "run_id", runID, "action", action, "error", err)
	}
}
