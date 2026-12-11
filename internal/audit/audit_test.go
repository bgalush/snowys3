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
)

type stubSink struct {
	mu          sync.Mutex
	name        string
	lines       [][]byte
	syncFlags   []bool
	failErr     error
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
	s.lines = append(s.lines, append([]byte(nil), line...))
	s.syncFlags = append(s.syncFlags, syncFlag)
	return nil
}

func (s *stubSink) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reopenCount++
	return nil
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

func TestParsersAndConfigValidation(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]Level{"off": LevelOff, " CONTROL ": LevelControl, "Mutations": LevelMutations, "ALL": LevelAll} {
		if got, err := ParseLevel(in); err != nil || got != want {
			t.Errorf("ParseLevel(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := ParseLevel("verbose"); !errors.Is(err, ErrInvalidLevel) {
		t.Errorf("ParseLevel(verbose) err = %v, want %v", err, ErrInvalidLevel)
	}
	for in, want := range map[string]Mode{"best-effort": ModeBestEffort, " STRICT ": ModeStrict} {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := ParseMode("blocking"); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("ParseMode(blocking) err = %v, want %v", err, ErrInvalidMode)
	}
	for in, want := range map[string]RedactPII{"none": RedactNone, " HMAC ": RedactHMAC, "Omit": RedactOmit} {
		if got, err := ParseRedactPII(in); err != nil || got != want {
			t.Errorf("ParseRedactPII(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	if _, err := ParseRedactPII("mask"); !errors.Is(err, ErrInvalidRedactPII) {
		t.Errorf("ParseRedactPII(mask) err = %v, want %v", err, ErrInvalidRedactPII)
	}

	sink := NewStdoutSink(&bytes.Buffer{})
	cfgCases := []struct {
		name string
		cfg  Config
		want error
	}{
		{"zero defaults off", Config{}, nil},
		{"no sinks", Config{Level: LevelMutations}, ErrNoSinks},
		{"nil sink", Config{Level: LevelControl, Sinks: []Sink{nil}}, ErrNilSink},
		{"hmac without key off", Config{Level: LevelOff, RedactPII: RedactHMAC}, ErrMissingMasterKey},
		{"hmac without key enabled", Config{Level: LevelMutations, RedactPII: RedactHMAC, Sinks: []Sink{sink}}, ErrMissingMasterKey},
		{"valid strict+hmac", Config{Level: LevelMutations, Mode: ModeStrict, RedactPII: RedactHMAC, MasterKey: bytes.Repeat([]byte{0xab}, 32), Sinks: []Sink{sink}}, nil},
	}
	for _, tc := range cfgCases {
		if err := tc.cfg.Validate(); !errors.Is(err, tc.want) {
			t.Errorf("Config.Validate(%s) = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestShouldAuditMatrixAndNilDispatcher(t *testing.T) {
	t.Parallel()

	var nilDisp *Dispatcher
	if nilDisp.ShouldAudit(CategoryControl) || nilDisp.IsStrict() {
		t.Fatal("nil dispatcher should not audit or be strict")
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
	if st := nilDisp.Status(); st.Enabled || st.Level != LevelOff || !st.Healthy || st.Sinks == nil {
		t.Fatalf("unexpected nil Status: %+v", st)
	}

	sink := &stubSink{name: "stdout"}
	matrix := []struct {
		level  Level
		cat    Category
		expect bool
	}{
		{LevelOff, CategoryControl, false}, {LevelOff, CategoryDataMutation, false}, {LevelOff, CategorySystemMutation, false}, {LevelOff, CategoryDataRead, false},
		{LevelControl, CategoryControl, true}, {LevelControl, CategoryDataMutation, false}, {LevelControl, CategorySystemMutation, false}, {LevelControl, CategoryDataRead, false},
		{LevelMutations, CategoryControl, true}, {LevelMutations, CategoryDataMutation, true}, {LevelMutations, CategorySystemMutation, true}, {LevelMutations, CategoryDataRead, false},
		{LevelAll, CategoryControl, true}, {LevelAll, CategoryDataMutation, true}, {LevelAll, CategorySystemMutation, true}, {LevelAll, CategoryDataRead, true},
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

func TestCanonicalJSONLUTCAndRedactOmit(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 7, 22, 30, 15, 123456789, time.FixedZone("EST", -5*3600))
	baseEv := Event{
		Category:         CategoryDataMutation,
		Action:           "PutObject",
		SourceIP:         "192.0.2.42",
		UserAgent:        "aws-sdk-go-v2/1.43\r\nBearer leaked-token",
		Bucket:           "finance",
		Key:              "hr/alice&bob-passport.pdf",
		StatusCode:       200,
		BypassGovernance: true,
		SSEMode:          "AES256",
		ForceDelete:      true,
	}

	// RedactNone normalizes EST clock to UTC RFC3339Nano, scrubs UA, preserves security flags.
	var bufNone bytes.Buffer
	dNone, err := NewDispatcher(Config{
		Level: LevelMutations, RedactPII: RedactNone,
		Sinks: []Sink{NewStdoutSink(&bufNone)}, Now: func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewDispatcher(none): %v", err)
	}
	if err := dNone.EmitOutcome(context.Background(), baseEv); err != nil {
		t.Fatalf("EmitOutcome(none): %v", err)
	}
	rawLine := bufNone.String()
	if strings.Count(rawLine, "\n") != 1 || strings.Contains(rawLine, "leaked-token") {
		t.Fatalf("unexpected raw JSONL: %q", rawLine)
	}
	var decoded Event
	if err := json.Unmarshal([]byte(rawLine), &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if decoded.Timestamp != "2026-12-08T03:30:15.123456789Z" || !decoded.BypassGovernance || !decoded.ForceDelete || decoded.SSEMode != "AES256" {
		t.Fatalf("unexpected decoded fields: %+v", decoded)
	}

	// RedactOmit strictly removes key and source_ip fields from JSON object.
	var bufOmit bytes.Buffer
	dOmit, err := NewDispatcher(Config{
		Level: LevelMutations, RedactPII: RedactOmit,
		Sinks: []Sink{NewStdoutSink(&bufOmit)}, Now: func() time.Time { return fixedNow },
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
	if _, hasKey := rawMap["key"]; hasKey {
		t.Fatalf("RedactOmit retained key field: %v", rawMap)
	}
	if _, hasIP := rawMap["source_ip"]; hasIP {
		t.Fatalf("RedactOmit retained source_ip field: %v", rawMap)
	}
}

func TestBestEffortRateLimitedLogsAndRecovery(t *testing.T) {
	t.Parallel()

	failing := &stubSink{name: "file", failErr: errors.New("disk full")}
	var logBuf bytes.Buffer
	var eventsCount, sinkErrorCount atomic.Int64
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	d, err := NewDispatcher(Config{
		Level:            LevelMutations,
		Mode:             ModeBestEffort,
		Sinks:            []Sink{failing},
		Logger:           slog.New(slog.NewJSONHandler(&logBuf, nil)),
		Now:              func() time.Time { return now },
		ErrorLogInterval: 10 * time.Second,
		Metrics: MetricsHook{
			OnEvent:     func(Category, Stage, string) { eventsCount.Add(1) },
			OnSinkError: func(string) { sinkErrorCount.Add(1) },
		},
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	// EmitIntent is a no-op in best-effort mode.
	if err := d.EmitIntent(context.Background(), Event{Category: CategoryControl, Action: "Login"}); err != nil || sinkErrorCount.Load() != 0 {
		t.Fatalf("best-effort EmitIntent err=%v sinkErr=%d", err, sinkErrorCount.Load())
	}

	// 3 failures within interval emit only 1 error log; next failure after interval reports suppressed_errors=2.
	for range 3 {
		if err := d.EmitOutcome(context.Background(), Event{Category: CategoryControl, Action: "Login"}); err != nil {
			t.Fatalf("best-effort EmitOutcome must fail open: %v", err)
		}
	}
	if gotLogs := strings.Count(strings.TrimSpace(logBuf.String()), "\n") + 1; gotLogs != 1 {
		t.Fatalf("expected 1 rate-limited error log, got %d:\n%s", gotLogs, logBuf.String())
	}

	now = now.Add(15 * time.Second)
	_ = d.EmitOutcome(context.Background(), Event{Category: CategoryControl, Action: "Login"})
	if !strings.Contains(logBuf.String(), `"suppressed_errors":2`) {
		t.Fatalf("expected suppressed_errors=2 in log:\n%s", logBuf.String())
	}

	// Sink recovery flips Healthy back to true and invokes OnEvent.
	failing.setFail(nil)
	if err := d.EmitOutcome(context.Background(), Event{Category: CategoryControl, Action: "Login", StatusCode: 200}); err != nil {
		t.Fatalf("EmitOutcome after recovery: %v", err)
	}
	if !d.Status().Healthy || eventsCount.Load() != 1 {
		t.Fatalf("post-recovery Healthy=%v events=%d, want true/1", d.Status().Healthy, eventsCount.Load())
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
		wg.Go(func() {
			for range 30 {
				ev := Event{Category: CategoryDataRead, Action: "GetObject", Bucket: "docs", Key: "secret/report.pdf", SourceIP: "10.0.0.5"}
				_ = d.EmitIntent(context.Background(), ev)
				_ = d.EmitOutcome(context.Background(), ev)
				_ = d.Status()
			}
		})
	}
	wg.Go(func() { _ = d.Reopen() })
	wg.Wait()

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := d.EmitIntent(context.Background(), Event{Category: CategoryControl, Action: "Login"}); !errors.Is(err, ErrAllSinksFailed) {
		t.Fatalf("EmitIntent after Close err = %v, want %v", err, ErrAllSinksFailed)
	}
}

func TestDispatcherMasterKeyDefensiveCopyStrictSyncAndClassifyOutcome(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x77}, 32)
	expectedKey, err := DeriveHMACKey(masterKey)
	if err != nil {
		t.Fatalf("DeriveHMACKey: %v", err)
	}

	sink := &stubSink{name: "stdout"}
	d, err := NewDispatcher(Config{
		Level:     LevelMutations,
		Mode:      ModeStrict,
		RedactPII: RedactHMAC,
		MasterKey: masterKey,
		Sinks:     []Sink{sink},
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	clear(masterKey) // Caller zeroes master key immediately after construction.

	if err := d.EmitOutcome(context.Background(), Event{
		Category: CategorySystemMutation, Action: "SweeperUnlink", Key: "private/doc.pdf", StatusCode: 200,
	}); err != nil {
		t.Fatalf("EmitOutcome: %v", err)
	}
	if len(sink.syncFlags) != 1 || !sink.syncFlags[0] {
		t.Fatalf("strict mode must pass sync=true, got %v", sink.syncFlags)
	}
	var ev Event
	if err := json.Unmarshal(sink.lines[0], &ev); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if want := HashPII(expectedKey, "private/doc.pdf"); ev.Key != want {
		t.Fatalf("ev.Key = %q, want %q after caller cleared MasterKey", ev.Key, want)
	}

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

	stdout := NewStdoutSink(&bytes.Buffer{})
	_ = stdout.Close()
	if err := stdout.Write([]byte(`{}`), false); !errors.Is(err, ErrSinkClosed) {
		t.Fatalf("StdoutSink.Write after Close = %v, want %v", err, ErrSinkClosed)
	}
}
