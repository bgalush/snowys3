package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const defaultErrorLogInterval = 30 * time.Second

// Dispatcher routes, redacts, serializes, and delivers audit events across configured sinks.
// A nil *Dispatcher is safe to call and behaves as a disabled (LevelOff) no-op dispatcher.
type Dispatcher struct {
	mu               sync.RWMutex
	level            Level
	mode             Mode
	redactPII        RedactPII
	hmacKey          []byte
	sinks            []Sink
	sinkNames        []string
	sinkHealthy      []atomic.Bool
	sinkIsAsync      []bool
	logger           *slog.Logger
	metrics          MetricsHook
	now              func() time.Time
	errorLogInterval time.Duration
	closed           bool

	healthy         atomic.Bool
	droppedTotal    atomic.Uint64
	sinkErrorsTotal atomic.Uint64

	errLogMu         sync.Mutex
	lastErrLog       time.Time
	suppressedErrors uint64
}

// NewDispatcher validates cfg and constructs an audit Dispatcher.
func NewDispatcher(cfg Config) (*Dispatcher, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg = cfg.normalized()

	var hmacKey []byte
	if cfg.RedactPII == RedactHMAC {
		var err error
		hmacKey, err = DeriveHMACKey(cfg.MasterKey)
		if err != nil {
			return nil, err
		}
	}

	sinks := make([]Sink, len(cfg.Sinks))
	copy(sinks, cfg.Sinks)

	sinkNames := make([]string, 0, len(sinks))
	for _, s := range sinks {
		sinkNames = append(sinkNames, s.Name())
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	errInterval := cfg.ErrorLogInterval
	if errInterval <= 0 {
		errInterval = defaultErrorLogInterval
	}

	d := &Dispatcher{
		level:            cfg.Level,
		mode:             cfg.Mode,
		redactPII:        cfg.RedactPII,
		hmacKey:          hmacKey,
		sinks:            sinks,
		sinkNames:        sinkNames,
		sinkHealthy:      make([]atomic.Bool, len(sinks)),
		sinkIsAsync:      make([]bool, len(sinks)),
		logger:           logger,
		metrics:          cfg.Metrics,
		now:              nowFn,
		errorLogInterval: errInterval,
	}
	d.healthy.Store(true)
	for i, s := range sinks {
		d.sinkHealthy[i].Store(true)
		if obs, ok := s.(AsyncSinkObserver); ok {
			d.sinkIsAsync[i] = true
			idx := i
			sinkName := s.Name()
			obs.SetAsyncObserver(
				func(droppedEvents int, err error) {
					d.handleAsyncSinkFailure(idx, sinkName, droppedEvents, err)
				},
				func() {
					d.handleAsyncSinkSuccess(idx)
				},
			)
		}
	}
	return d, nil
}

// NewNoopDispatcher returns a disabled (LevelOff) Dispatcher with zero sinks.
func NewNoopDispatcher() *Dispatcher {
	d := &Dispatcher{
		level:            LevelOff,
		mode:             ModeBestEffort,
		redactPII:        RedactNone,
		sinkNames:        []string{},
		logger:           slog.Default(),
		now:              time.Now,
		errorLogInterval: defaultErrorLogInterval,
	}
	d.healthy.Store(true)
	return d
}

// ShouldAudit reports whether events of category cat are enabled at the configured Level.
func (d *Dispatcher) ShouldAudit(cat Category) bool {
	if d == nil {
		return false
	}
	switch d.level {
	case LevelOff:
		return false
	case LevelControl:
		return cat == CategoryControl
	case LevelMutations:
		return cat == CategoryControl || cat == CategoryDataMutation || cat == CategorySystemMutation
	case LevelAll:
		return cat == CategoryControl || cat == CategoryDataMutation || cat == CategorySystemMutation || cat == CategoryDataRead
	default:
		return false
	}
}

// IsStrict reports whether the dispatcher is actively auditing in strict fail-closed mode.
func (d *Dispatcher) IsStrict() bool {
	return d != nil && d.level != LevelOff && d.mode == ModeStrict
}

// EmitIntent writes a pre-execution stage="intent" record synchronously (with sync=true)
// when auditing is enabled for ev.Category AND Mode == ModeStrict.
//
// In best-effort mode or when the category is not audited, EmitIntent is a no-op returning nil.
// Under strict mode, EmitIntent succeeds if at least one sink succeeds, and returns an error
// wrapping ErrAllSinksFailed only if every configured sink fails.
func (d *Dispatcher) EmitIntent(ctx context.Context, ev Event) error {
	if d == nil || !d.ShouldAudit(ev.Category) || d.mode != ModeStrict {
		return nil
	}
	return d.emit(ctx, ev, StageIntent, true)
}

// EmitOutcome writes a post-execution stage="outcome" record when auditing is enabled
// for ev.Category. Under best-effort mode, sink failures are recorded via counters and
// rate-limited diagnostic logs and EmitOutcome always returns nil (fail-open).
// Under strict mode, writes use sync=true and EmitOutcome returns an error wrapping
// ErrAllSinksFailed only if every configured sink fails.
func (d *Dispatcher) EmitOutcome(ctx context.Context, ev Event) error {
	if d == nil || !d.ShouldAudit(ev.Category) {
		return nil
	}
	return d.emit(ctx, ev, StageOutcome, d.mode == ModeStrict)
}

func (d *Dispatcher) emit(ctx context.Context, ev Event, stage Stage, syncWrite bool) error {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.closed {
		return d.handleAllFailed(ctx, stage, ErrSinkClosed, false)
	}

	prepared := d.prepareEventLocked(ctx, ev, stage)
	line, err := marshalEventLine(prepared)
	if err != nil {
		return d.handleAllFailed(ctx, stage, fmt.Errorf("audit: marshal event: %w", err), false)
	}

	var (
		succeeded int
		errs      []error
	)
	for i, s := range d.sinks {
		if writeErr := s.Write(line, syncWrite); writeErr != nil {
			d.sinkErrorsTotal.Add(1)
			d.sinkHealthy[i].Store(false)
			d.healthy.Store(false)
			if d.metrics.OnSinkError != nil {
				d.metrics.OnSinkError(s.Name())
			}
			d.logSinkError(ctx, s.Name(), stage, writeErr)
			errs = append(errs, fmt.Errorf("sink %s: %w", s.Name(), writeErr))
			continue
		}
		if syncWrite || !d.sinkIsAsync[i] {
			d.sinkHealthy[i].Store(true)
		}
		succeeded++
	}

	if succeeded == 0 {
		return d.handleAllFailed(ctx, stage, errors.Join(errs...), len(errs) > 0)
	}

	d.recomputeHealth()
	if d.metrics.OnEvent != nil {
		d.metrics.OnEvent(prepared.Category, stage, ClassifyOutcome(prepared))
	}
	return nil
}

func (d *Dispatcher) handleAsyncSinkFailure(idx int, sinkName string, droppedEvents int, err error) {
	d.sinkErrorsTotal.Add(1)
	if idx >= 0 && idx < len(d.sinkHealthy) {
		d.sinkHealthy[idx].Store(false)
	}
	d.healthy.Store(false)
	if d.metrics.OnSinkError != nil {
		d.metrics.OnSinkError(sinkName)
	}
	d.logSinkError(context.Background(), sinkName, StageOutcome, err)
	if droppedEvents > 0 && len(d.sinks) == 1 {
		d.droppedTotal.Add(uint64(droppedEvents))
		if d.metrics.OnDropped != nil {
			for range droppedEvents {
				d.metrics.OnDropped()
			}
		}
	}
}

func (d *Dispatcher) handleAsyncSinkSuccess(idx int) {
	if idx >= 0 && idx < len(d.sinkHealthy) {
		d.sinkHealthy[idx].Store(true)
	}
	d.recomputeHealth()
}

func (d *Dispatcher) recomputeHealth() {
	allHealthy := true
	for i := range d.sinkHealthy {
		if !d.sinkHealthy[i].Load() {
			allHealthy = false
			break
		}
	}
	d.healthy.Store(allHealthy)
}

func (d *Dispatcher) handleAllFailed(ctx context.Context, stage Stage, cause error, alreadyLogged bool) error {
	d.droppedTotal.Add(1)
	d.healthy.Store(false)
	if d.metrics.OnDropped != nil {
		d.metrics.OnDropped()
	}
	if !alreadyLogged {
		d.logSinkError(ctx, "dispatcher", stage, cause)
	}
	if d.mode == ModeStrict {
		return fmt.Errorf("%w: %w", ErrAllSinksFailed, cause)
	}
	return nil
}

func (d *Dispatcher) prepareEventLocked(ctx context.Context, ev Event, stage Stage) Event {
	ev.SchemaVersion = SchemaVersion
	ev.Stream = StreamAudit
	ev.Stage = stage
	if ev.Timestamp == "" {
		ev.Timestamp = d.now().UTC().Format(time.RFC3339Nano)
	} else {
		ev.Timestamp = SanitizeValue(ev.Timestamp, 64)
	}

	if ev.TraceID == "" && ev.SpanID == "" {
		ev.TraceID, ev.SpanID = ExtractTraceContext(ctx, "")
	}

	ev.RequestID = SanitizeValue(ev.RequestID, 128)
	ev.RunID = SanitizeValue(ev.RunID, 128)
	ev.TraceID = SanitizeValue(ev.TraceID, 64)
	ev.SpanID = SanitizeValue(ev.SpanID, 32)
	ev.Action = SanitizeValue(ev.Action, 128)
	ev.Actor.UserID = SanitizeValue(ev.Actor.UserID, 128)
	ev.Actor.AccessKeyID = SanitizeValue(ev.Actor.AccessKeyID, 128)
	ev.UserAgent = SanitizeUserAgent(ev.UserAgent)
	ev.ResourceType = SanitizeValue(ev.ResourceType, 64)
	ev.ResourceID = SanitizeValue(ev.ResourceID, 256)
	ev.Bucket = SanitizeValue(ev.Bucket, 256)
	ev.VersionID = SanitizeValue(ev.VersionID, 128)
	ev.BlobHash = SanitizeValue(ev.BlobHash, 128)
	ev.ErrorCode = SanitizeValue(RedactSecretString(ev.ErrorCode), 128)
	ev.SSEMode = SanitizeValue(ev.SSEMode, 64)

	switch d.redactPII {
	case RedactNone:
		ev.SourceIP = SanitizeValue(ev.SourceIP, 128)
		ev.Key = SanitizeValue(ev.Key, 0)
	case RedactHMAC:
		ev.SourceIP = HashPII(d.hmacKey, ev.SourceIP)
		ev.Key = HashPII(d.hmacKey, ev.Key)
	case RedactOmit:
		ev.SourceIP = ""
		ev.Key = ""
	}

	return ev
}

func marshalEventLine(ev Event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (d *Dispatcher) logSinkError(ctx context.Context, sinkName string, stage Stage, err error) {
	if d.logger == nil {
		return
	}
	now := d.now()

	d.errLogMu.Lock()
	if !d.lastErrLog.IsZero() && now.Sub(d.lastErrLog) < d.errorLogInterval {
		d.suppressedErrors++
		d.errLogMu.Unlock()
		return
	}
	suppressed := d.suppressedErrors
	d.suppressedErrors = 0
	d.lastErrLog = now
	d.errLogMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	d.logger.ErrorContext(
		ctx,
		"audit sink write failed",
		"sink", sinkName,
		"stage", string(stage),
		"mode", string(d.mode),
		"suppressed_errors", suppressed,
		"error", err,
	)
}

// Status returns a safe summary of audit configuration, sink names (never paths), and health.
func (d *Dispatcher) Status() StatusSnapshot {
	if d == nil {
		return StatusSnapshot{
			Enabled:   false,
			Level:     LevelOff,
			Mode:      ModeBestEffort,
			RedactPII: RedactNone,
			Sinks:     []string{},
			Healthy:   true,
		}
	}
	return StatusSnapshot{
		Enabled:         d.level != LevelOff,
		Level:           d.level,
		Mode:            d.mode,
		RedactPII:       d.redactPII,
		Sinks:           slices.Clone(d.sinkNames),
		Healthy:         d.healthy.Load(),
		DroppedTotal:    d.droppedTotal.Load(),
		SinkErrorsTotal: d.sinkErrorsTotal.Load(),
	}
}

// QuorumHealthy reports whether the dispatcher can currently satisfy strict-mode
// write quorum (at least one configured sink is healthy, or auditing is disabled).
// Unlike Status().Healthy (which turns false as soon as any sink degrades),
// QuorumHealthy stays true during partial multi-sink degradation so readiness
// probes only fail closed when all configured sinks have failed.
func (d *Dispatcher) QuorumHealthy() bool {
	if d == nil || d.level == LevelOff || len(d.sinkHealthy) == 0 {
		return true
	}
	for i := range d.sinkHealthy {
		if d.sinkHealthy[i].Load() {
			return true
		}
	}
	return false
}

// Reopen calls Reopen() on every configured sink (for SIGHUP / external logrotate).
func (d *Dispatcher) Reopen() error {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.closed {
		return ErrSinkClosed
	}

	var errs []error
	for i, s := range d.sinks {
		if err := s.Reopen(); err != nil {
			d.sinkErrorsTotal.Add(1)
			d.sinkHealthy[i].Store(false)
			d.healthy.Store(false)
			if d.metrics.OnSinkError != nil {
				d.metrics.OnSinkError(s.Name())
			}
			errs = append(errs, fmt.Errorf("reopen sink %s: %w", s.Name(), err))
		} else if !d.sinkIsAsync[i] {
			d.sinkHealthy[i].Store(true)
		}
	}
	d.recomputeHealth()
	return errors.Join(errs...)
}

// Close closes every configured sink and zeroes any derived HMAC key material in memory.
// Close is idempotent.
func (d *Dispatcher) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return nil
	}
	d.closed = true
	clear(d.hmacKey)
	d.hmacKey = nil

	var errs []error
	for _, s := range d.sinks {
		if err := s.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close sink %s: %w", s.Name(), err))
		}
	}
	return errors.Join(errs...)
}
