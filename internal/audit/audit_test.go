package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"
)

type stubSink struct {
	mu          sync.Mutex
	name        string
	lines       [][]byte
	syncFlags   []bool
	failErr     error
	reopenErr   error
	reopenCount int
	closed      bool
}

func (s *stubSink) Name() string { return s.name }

func (s *stubSink) Write(line []byte, syncFlag bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSinkClosed
	}
	if s.failErr != nil {
		return s.failErr
	}
	cp := append([]byte(nil), line...)
	s.lines = append(s.lines, cp)
	s.syncFlags = append(s.syncFlags, syncFlag)
	return nil
}

func (s *stubSink) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reopenCount++
	return s.reopenErr
}

func (s *stubSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *stubSink) setFail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failErr = err
}

func (s *stubSink) snapshotLines() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.lines))
	copy(out, s.lines)
	return out
}

func TestParsersAndConfigValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   string
		want Level
	}{
		{"off", LevelOff},
		{" CONTROL ", LevelControl},
		{"Mutations", LevelMutations},
		{"ALL", LevelAll},
	} {
		got, err := ParseLevel(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseLevel(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseLevel("verbose"); !errors.Is(err, ErrInvalidLevel) {
		t.Fatalf("ParseLevel(verbose) err = %v, want %v", err, ErrInvalidLevel)
	}

	for _, tc := range []struct {
		in   string
		want Mode
	}{
		{"best-effort", ModeBestEffort},
		{" STRICT ", ModeStrict},
	} {
		got, err := ParseMode(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseMode("blocking"); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("ParseMode(blocking) err = %v, want %v", err, ErrInvalidMode)
	}

	for _, tc := range []struct {
		in   string
		want RedactPII
	}{
		{"none", RedactNone},
		{" HMAC ", RedactHMAC},
		{"Omit", RedactOmit},
	} {
		got, err := ParseRedactPII(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseRedactPII(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseRedactPII("mask"); !errors.Is(err, ErrInvalidRedactPII) {
		t.Fatalf("ParseRedactPII(mask) err = %v, want %v", err, ErrInvalidRedactPII)
	}

	// Config.Validate checks.
	if err := (Config{}).Validate(); err != nil {
		t.Fatalf("zero Config (defaults to off) should validate: %v", err)
	}
	if err := (Config{Level: LevelMutations}).Validate(); !errors.Is(err, ErrNoSinks) {
		t.Fatalf("enabled with zero sinks err = %v, want %v", err, ErrNoSinks)
	}
	if err := (Config{Level: LevelControl, Sinks: []Sink{nil}}).Validate(); !errors.Is(err, ErrNilSink) {
		t.Fatalf("nil sink err = %v, want %v", err, ErrNilSink)
	}
	if err := (Config{Level: LevelOff, RedactPII: RedactHMAC}).Validate(); !errors.Is(err, ErrMissingMasterKey) {
		t.Fatalf("hmac without master key (level=off) err = %v, want %v", err, ErrMissingMasterKey)
	}
	if err := (Config{
		Level:     LevelMutations,
		RedactPII: RedactHMAC,
		Sinks:     []Sink{NewStdoutSink(&bytes.Buffer{})},
	}).Validate(); !errors.Is(err, ErrMissingMasterKey) {
		t.Fatalf("hmac without master key (level=mutations) err = %v, want %v", err, ErrMissingMasterKey)
	}
	if err := (Config{
		Level:     LevelMutations,
		Mode:      ModeStrict,
		RedactPII: RedactHMAC,
		MasterKey: bytes.Repeat([]byte{0xab}, 32),
		Sinks:     []Sink{NewStdoutSink(&bytes.Buffer{})},
	}).Validate(); err != nil {
		t.Fatalf("valid strict+hmac config failed Validate: %v", err)
	}
}

func TestShouldAuditMatrixAndNilDispatcher(t *testing.T) {
	t.Parallel()

	// Nil dispatcher is safe for every method.
	var nilDisp *Dispatcher
	if nilDisp.ShouldAudit(CategoryControl) || nilDisp.IsStrict() {
		t.Fatalf("nil dispatcher should not audit or be strict")
	}
	if err := nilDisp.EmitIntent(context.Background(), Event{Category: CategoryControl}); err != nil {
		t.Fatalf("nil EmitIntent: %v", err)
	}
	if err := nilDisp.EmitOutcome(context.Background(), Event{Category: CategoryControl}); err != nil {
		t.Fatalf("nil EmitOutcome: %v", err)
	}
	if err := nilDisp.Reopen(); err != nil {
		t.Fatalf("nil Reopen: %v", err)
	}
	if err := nilDisp.Close(); err != nil {
		t.Fatalf("nil Close: %v", err)
	}
	st := nilDisp.Status()
	if st.Enabled || st.Level != LevelOff || !st.Healthy || st.Sinks == nil {
		t.Fatalf("unexpected nil Status: %+v", st)
	}

	sink := &stubSink{name: "stdout"}
	matrix := []struct {
		level  Level
		cat    Category
		expect bool
	}{
		{LevelOff, CategoryControl, false},
		{LevelOff, CategoryDataMutation, false},
		{LevelOff, CategorySystemMutation, false},
		{LevelOff, CategoryDataRead, false},

		{LevelControl, CategoryControl, true},
		{LevelControl, CategoryDataMutation, false},
		{LevelControl, CategorySystemMutation, false},
		{LevelControl, CategoryDataRead, false},

		{LevelMutations, CategoryControl, true},
		{LevelMutations, CategoryDataMutation, true},
		{LevelMutations, CategorySystemMutation, true},
		{LevelMutations, CategoryDataRead, false},

		{LevelAll, CategoryControl, true},
		{LevelAll, CategoryDataMutation, true},
		{LevelAll, CategorySystemMutation, true},
		{LevelAll, CategoryDataRead, true},
	}

	for _, tc := range matrix {
		cfg := Config{Level: tc.level}
		if tc.level != LevelOff {
			cfg.Sinks = []Sink{sink}
		}
		d, err := NewDispatcher(cfg)
		if err != nil {
			t.Fatalf("NewDispatcher(%s): %v", tc.level, err)
		}
		if got := d.ShouldAudit(tc.cat); got != tc.expect {
			t.Errorf("level=%s ShouldAudit(%s) = %v, want %v", tc.level, tc.cat, got, tc.expect)
		}
	}
}

func TestCanonicalJSONLSchemaAndPIIRedaction(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 7, 22, 30, 15, 123456789, time.FixedZone("EST", -5*3600))
	masterKey := bytes.Repeat([]byte{0x42}, 32)
	hmacKey, err := DeriveHMACKey(masterKey)
	if err != nil {
		t.Fatalf("DeriveHMACKey: %v", err)
	}

	baseEv := Event{
		RequestID:        "REQ-001",
		RunID:            "RUN-001",
		TraceID:          "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:           "00f067aa0ba902b7",
		Category:         CategoryDataMutation,
		Action:           "PutObject",
		Actor:            Actor{UserID: "usr_123", AccessKeyID: "AKIA123", AuthType: AuthTypeSigV4},
		SourceIP:         "192.0.2.42",
		UserAgent:        "aws-sdk-go-v2/1.43\r\nBearer leaked-token",
		Bucket:           "finance",
		Key:              "hr/alice&bob-passport.pdf",
		VersionID:        "ver_9",
		BlobHash:         "sha256:abcdef",
		BytesIn:          1024,
		BytesOut:         0,
		StatusCode:       200,
		DurationMS:       17,
		BypassGovernance: true,
		SSEMode:          "AES256",
		ForceDelete:      true,
	}

	// 1. RedactNone preserves key & source_ip while sanitizing UA & formatting UTC RFC3339Nano.
	var bufNone bytes.Buffer
	dNone, err := NewDispatcher(Config{
		Level:     LevelMutations,
		Mode:      ModeBestEffort,
		RedactPII: RedactNone,
		Sinks:     []Sink{NewStdoutSink(&bufNone)},
		Now:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewDispatcher(none): %v", err)
	}
	if err := dNone.EmitOutcome(context.Background(), baseEv); err != nil {
		t.Fatalf("EmitOutcome(none): %v", err)
	}

	rawLine := bufNone.String()
	if strings.Count(rawLine, "\n") != 1 || !strings.HasSuffix(rawLine, "\n") {
		t.Fatalf("expected single-line JSONL ending with newline, got %q", rawLine)
	}
	if strings.Contains(rawLine, "leaked-token") {
		t.Fatalf("JSONL leaked Bearer token: %q", rawLine)
	}
	var decoded Event
	if err := json.Unmarshal([]byte(rawLine), &decoded); err != nil {
		t.Fatalf("Unmarshal JSONL: %v", err)
	}
	if decoded.SchemaVersion != SchemaVersion || decoded.Stream != StreamAudit || decoded.Stage != StageOutcome {
		t.Fatalf("unexpected header fields: %+v", decoded)
	}
	if decoded.Timestamp != "2026-12-08T03:30:15.123456789Z" {
		t.Fatalf("Timestamp = %q, want UTC RFC3339Nano", decoded.Timestamp)
	}
	if decoded.Key != baseEv.Key || decoded.SourceIP != baseEv.SourceIP {
		t.Fatalf("RedactNone altered key/ip: key=%q ip=%q", decoded.Key, decoded.SourceIP)
	}
	if !decoded.BypassGovernance || !decoded.ForceDelete || decoded.SSEMode != "AES256" {
		t.Fatalf("security flags lost: %+v", decoded)
	}

	// 2. RedactHMAC hashes key and source_ip deterministically matching DeriveHMACKey+HashPII.
	var bufHMAC bytes.Buffer
	dHMAC, err := NewDispatcher(Config{
		Level:     LevelMutations,
		Mode:      ModeBestEffort,
		RedactPII: RedactHMAC,
		MasterKey: masterKey,
		Sinks:     []Sink{NewStdoutSink(&bufHMAC)},
		Now:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewDispatcher(hmac): %v", err)
	}
	if err := dHMAC.EmitOutcome(context.Background(), baseEv); err != nil {
		t.Fatalf("EmitOutcome(hmac): %v", err)
	}
	if strings.Contains(bufHMAC.String(), "alice") || strings.Contains(bufHMAC.String(), "192.0.2.42") {
		t.Fatalf("RedactHMAC leaked plaintext PII: %q", bufHMAC.String())
	}
	var decodedHMAC Event
	if err := json.Unmarshal(bufHMAC.Bytes(), &decodedHMAC); err != nil {
		t.Fatalf("Unmarshal hmac JSONL: %v", err)
	}
	if want := HashPII(hmacKey, baseEv.Key); decodedHMAC.Key != want {
		t.Fatalf("HMAC key = %q, want %q", decodedHMAC.Key, want)
	}
	if want := HashPII(hmacKey, baseEv.SourceIP); decodedHMAC.SourceIP != want {
		t.Fatalf("HMAC source_ip = %q, want %q", decodedHMAC.SourceIP, want)
	}

	// 3. RedactOmit removes key and source_ip completely from the JSON object.
	var bufOmit bytes.Buffer
	dOmit, err := NewDispatcher(Config{
		Level:     LevelMutations,
		Mode:      ModeBestEffort,
		RedactPII: RedactOmit,
		Sinks:     []Sink{NewStdoutSink(&bufOmit)},
		Now:       func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewDispatcher(omit): %v", err)
	}
	if err := dOmit.EmitOutcome(context.Background(), baseEv); err != nil {
		t.Fatalf("EmitOutcome(omit): %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(bufOmit.Bytes(), &rawMap); err != nil {
		t.Fatalf("Unmarshal omit map: %v", err)
	}
	if _, exists := rawMap["key"]; exists {
		t.Fatalf("RedactOmit should omit key field: %v", rawMap)
	}
	if _, exists := rawMap["source_ip"]; exists {
		t.Fatalf("RedactOmit should omit source_ip field: %v", rawMap)
	}
}

func TestBestEffortFailOpenMetricsAndRateLimitedLogs(t *testing.T) {
	t.Parallel()

	failing := &stubSink{name: "file", failErr: errors.New("disk full")}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	var (
		eventsCount    atomic.Int64
		droppedCount   atomic.Int64
		sinkErrorCount atomic.Int64
	)

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	d, err := NewDispatcher(Config{
		Level:            LevelMutations,
		Mode:             ModeBestEffort,
		Sinks:            []Sink{failing},
		Logger:           logger,
		Now:              func() time.Time { return now },
		ErrorLogInterval: 10 * time.Second,
		Metrics: MetricsHook{
			OnEvent:     func(Category, Stage, string) { eventsCount.Add(1) },
			OnDropped:   func() { droppedCount.Add(1) },
			OnSinkError: func(string) { sinkErrorCount.Add(1) },
		},
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	if d.IsStrict() {
		t.Fatalf("IsStrict() = true in best-effort mode")
	}

	// EmitIntent is a no-op in best-effort mode (does not touch failing sink).
	if err := d.EmitIntent(context.Background(), Event{Category: CategoryControl, Action: "Login"}); err != nil {
		t.Fatalf("best-effort EmitIntent err = %v, want nil", err)
	}
	if sinkErrorCount.Load() != 0 {
		t.Fatalf("EmitIntent should not write in best-effort mode")
	}

	// Emit 3 outcomes within rate-limit window -> fail-open (nil error), 3 drops, only 1 slog.Error!
	for range 3 {
		if err := d.EmitOutcome(context.Background(), Event{Category: CategoryControl, Action: "Login"}); err != nil {
			t.Fatalf("best-effort EmitOutcome must fail open, got %v", err)
		}
	}

	st := d.Status()
	if st.Healthy {
		t.Fatalf("Status.Healthy = true after failures, want false")
	}
	if st.DroppedTotal != 3 || st.SinkErrorsTotal != 3 {
		t.Fatalf("unexpected counters: dropped=%d sink_errors=%d", st.DroppedTotal, st.SinkErrorsTotal)
	}
	if droppedCount.Load() != 3 || sinkErrorCount.Load() != 3 || eventsCount.Load() != 0 {
		t.Fatalf("unexpected metrics hook counts: events=%d dropped=%d sinkErr=%d",
			eventsCount.Load(), droppedCount.Load(), sinkErrorCount.Load())
	}
	if gotLogs := strings.Count(strings.TrimSpace(logBuf.String()), "\n") + 1; gotLogs != 1 {
		t.Fatalf("expected 1 rate-limited error log, got %d:\n%s", gotLogs, logBuf.String())
	}

	// Advance clock past ErrorLogInterval -> next failure logs again with suppressed_errors=2.
	now = now.Add(15 * time.Second)
	if err := d.EmitOutcome(context.Background(), Event{Category: CategoryControl, Action: "Login"}); err != nil {
		t.Fatalf("EmitOutcome: %v", err)
	}
	if !strings.Contains(logBuf.String(), `"suppressed_errors":2`) {
		t.Fatalf("expected suppressed_errors=2 in log output:\n%s", logBuf.String())
	}

	// Sink recovers -> Healthy returns to true and OnEvent fires.
	failing.setFail(nil)
	if err := d.EmitOutcome(context.Background(), Event{Category: CategoryControl, Action: "Login", StatusCode: 200}); err != nil {
		t.Fatalf("EmitOutcome after recovery: %v", err)
	}
	if !d.Status().Healthy {
		t.Fatalf("Status.Healthy = false after recovery, want true")
	}
	if eventsCount.Load() != 1 {
		t.Fatalf("eventsCount = %d, want 1", eventsCount.Load())
	}
}

func TestStrictTwoStageAndMultiSinkQuorumFailover(t *testing.T) {
	t.Parallel()

	s1 := &stubSink{name: "stdout"}
	s2 := &stubSink{name: "file"}

	var (
		eventStages []Stage
		lastOutcome string
		dropped     atomic.Int64
		sinkErrs    []string
	)
	var mu sync.Mutex

	d, err := NewDispatcher(Config{
		Level:  LevelMutations,
		Mode:   ModeStrict,
		Sinks:  []Sink{s1, s2},
		Logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
		Metrics: MetricsHook{
			OnEvent: func(_ Category, st Stage, outcome string) {
				mu.Lock()
				defer mu.Unlock()
				eventStages = append(eventStages, st)
				lastOutcome = outcome
			},
			OnDropped: func() { dropped.Add(1) },
			OnSinkError: func(name string) {
				mu.Lock()
				defer mu.Unlock()
				sinkErrs = append(sinkErrs, name)
			},
		},
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	if !d.IsStrict() {
		t.Fatalf("IsStrict() = false in strict mode")
	}

	// 1. Both sinks healthy: intent + outcome both written with sync=true.
	ev := Event{Category: CategoryDataMutation, Action: "DeleteObject", Bucket: "b", Key: "k"}
	if err := d.EmitIntent(context.Background(), ev); err != nil {
		t.Fatalf("EmitIntent: %v", err)
	}
	ev.StatusCode = 204
	if err := d.EmitOutcome(context.Background(), ev); err != nil {
		t.Fatalf("EmitOutcome: %v", err)
	}

	for _, s := range []*stubSink{s1, s2} {
		lines := s.snapshotLines()
		if len(lines) != 2 {
			t.Fatalf("sink %s got %d lines, want 2", s.name, len(lines))
		}
		var e1, e2 Event
		if err := json.Unmarshal(lines[0], &e1); err != nil || e1.Stage != StageIntent {
			t.Fatalf("sink %s line 0 stage = %q (err %v), want intent", s.name, e1.Stage, err)
		}
		if err := json.Unmarshal(lines[1], &e2); err != nil || e2.Stage != StageOutcome {
			t.Fatalf("sink %s line 1 stage = %q (err %v), want outcome", s.name, e2.Stage, err)
		}
		if !s.syncFlags[0] || !s.syncFlags[1] {
			t.Fatalf("sink %s strict mode must pass sync=true, got %v", s.name, s.syncFlags)
		}
	}
	if lastOutcome != OutcomeSuccess {
		t.Fatalf("lastOutcome = %q, want %q", lastOutcome, OutcomeSuccess)
	}

	// 2. Partial failure (1 failing + 1 healthy): quorum succeeds (nil error), 0 drops, 1 sink error, degraded healthy=false.
	s2.setFail(errors.New("ENOSPC"))
	if err := d.EmitIntent(context.Background(), ev); err != nil {
		t.Fatalf("EmitIntent with 1/2 healthy sinks should succeed, got %v", err)
	}
	st := d.Status()
	if st.Healthy {
		t.Fatalf("Status.Healthy = true while 1 sink is failing, want false")
	}
	if st.DroppedTotal != 0 || st.SinkErrorsTotal != 1 {
		t.Fatalf("partial failover counters: dropped=%d sink_errors=%d, want 0/1", st.DroppedTotal, st.SinkErrorsTotal)
	}

	// 3. Total failure (both sinks fail): EmitIntent fails closed with ErrAllSinksFailed.
	s1.setFail(errors.New("EPIPE"))
	err = d.EmitIntent(context.Background(), ev)
	if !errors.Is(err, ErrAllSinksFailed) {
		t.Fatalf("EmitIntent with all sinks failing err = %v, want %v", err, ErrAllSinksFailed)
	}
	st = d.Status()
	if st.DroppedTotal != 1 || st.SinkErrorsTotal != 3 || dropped.Load() != 1 {
		t.Fatalf("all-failed counters: dropped=%d sink_errors=%d hook_dropped=%d",
			st.DroppedTotal, st.SinkErrorsTotal, dropped.Load())
	}

	// Status JSON contains safe sink names only.
	stBytes, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("Marshal StatusSnapshot: %v", err)
	}
	if !strings.Contains(string(stBytes), `"sinks":["stdout","file"]`) {
		t.Fatalf("unexpected Status JSON: %s", string(stBytes))
	}

	// Reopen calls every sink.
	if err := d.Reopen(); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	if s1.reopenCount != 1 || s2.reopenCount != 1 {
		t.Fatalf("reopen counts = (%d, %d), want (1, 1)", s1.reopenCount, s2.reopenCount)
	}
}

func TestDispatcherConcurrentEmitStatusReopenClose(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	d, err := NewDispatcher(Config{
		Level:     LevelAll,
		Mode:      ModeStrict,
		RedactPII: RedactHMAC,
		MasterKey: bytes.Repeat([]byte{0x99}, 32),
		Sinks:     []Sink{NewStdoutSink(&buf)},
		Logger:    slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 30 {
				ev := Event{
					Category: CategoryDataRead,
					Action:   "GetObject",
					Bucket:   "docs",
					Key:      "secret/report.pdf",
					SourceIP: "10.0.0.5",
				}
				_ = d.EmitIntent(context.Background(), ev)
				_ = d.EmitOutcome(context.Background(), ev)
				_ = d.Status()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = d.Reopen()
	}()
	wg.Wait()

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Subsequent strict emit fails closed after Close.
	if err := d.EmitIntent(context.Background(), Event{Category: CategoryControl, Action: "Login"}); !errors.Is(err, ErrAllSinksFailed) {
		t.Fatalf("EmitIntent after Close err = %v, want %v", err, ErrAllSinksFailed)
	}
}

func TestDispatcherOTelContextMasterKeyClearAndStdoutSink(t *testing.T) {
	t.Parallel()

	// NewNoopDispatcher status & behavior.
	noop := NewNoopDispatcher()
	if noop.ShouldAudit(CategoryControl) || noop.IsStrict() {
		t.Fatalf("noop dispatcher should be disabled")
	}
	if st := noop.Status(); st.Enabled || st.Level != LevelOff || len(st.Sinks) != 0 || !st.Healthy {
		t.Fatalf("unexpected noop Status: %+v", st)
	}

	// Verify clearing caller's MasterKey after NewDispatcher does not break HMAC redaction,
	// and active OTel span context populates trace_id/span_id automatically.
	masterKey := bytes.Repeat([]byte{0x77}, 32)
	expectedKey, err := DeriveHMACKey(masterKey)
	if err != nil {
		t.Fatalf("DeriveHMACKey: %v", err)
	}

	var buf bytes.Buffer
	sink := NewStdoutSink(&buf)
	if sink.Name() != SinkNameStdout {
		t.Fatalf("StdoutSink.Name() = %q, want %q", sink.Name(), SinkNameStdout)
	}
	if err := sink.Reopen(); err != nil {
		t.Fatalf("StdoutSink.Reopen: %v", err)
	}

	d, err := NewDispatcher(Config{
		Level:     LevelMutations,
		Mode:      ModeBestEffort,
		RedactPII: RedactHMAC,
		MasterKey: masterKey,
		Sinks:     []Sink{sink},
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	clear(masterKey) // Caller zeroes master key immediately after construction.

	tid, _ := trace.TraceIDFromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	sid, _ := trace.SpanIDFromHex("bbbbbbbbbbbbbbbb")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.FlagsSampled,
	}))

	if err := d.EmitOutcome(ctx, Event{
		Category:   CategorySystemMutation,
		Action:     "SweeperUnlink",
		RunID:      "run-42",
		Actor:      Actor{AuthType: AuthTypeSystem},
		Key:        "private/doc.pdf",
		StatusCode: 200,
	}); err != nil {
		t.Fatalf("EmitOutcome: %v", err)
	}

	var ev Event
	if err := json.Unmarshal(buf.Bytes(), &ev); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if ev.TraceID != tid.String() || ev.SpanID != sid.String() {
		t.Fatalf("OTel trace context not populated: got (%q, %q)", ev.TraceID, ev.SpanID)
	}
	if want := HashPII(expectedKey, "private/doc.pdf"); ev.Key != want {
		t.Fatalf("ev.Key = %q, want %q after caller cleared MasterKey", ev.Key, want)
	}

	// ClassifyOutcome bounded label verification.
	for _, tc := range []struct {
		ev   Event
		want string
	}{
		{Event{StatusCode: 200}, OutcomeSuccess},
		{Event{StatusCode: 0}, OutcomeSuccess},
		{Event{StatusCode: 401}, OutcomeDenied},
		{Event{StatusCode: 403}, OutcomeDenied},
		{Event{ErrorCode: "AccessDenied"}, OutcomeDenied},
		{Event{StatusCode: 404, ErrorCode: "NoSuchKey"}, OutcomeError},
		{Event{StatusCode: 500}, OutcomeError},
		{Event{ErrorCode: "CorruptedBlob"}, OutcomeError},
	} {
		if got := ClassifyOutcome(tc.ev); got != tc.want {
			t.Errorf("ClassifyOutcome(%+v) = %q, want %q", tc.ev, got, tc.want)
		}
	}

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := sink.Write([]byte(`{}`), false); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("StdoutSink.Write after Close = %v, want %v", err, ErrSinkClosed)
	}
}
