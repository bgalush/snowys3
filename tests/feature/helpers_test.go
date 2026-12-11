package feature_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/audit"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/testutil"
	"github.com/bgalush/snowys3/tests"
)

type toggleAuditSink struct {
	name string
	fail atomic.Bool
	buf  testutil.SyncBuffer
}

func (s *toggleAuditSink) Name() string {
	if s.name != "" {
		return s.name
	}
	return "file"
}

func (s *toggleAuditSink) Write(line []byte, _ bool) error {
	if s.fail.Load() {
		return errors.New("simulated sink outage")
	}
	_, err := s.buf.Write(line)
	return err
}

func (s *toggleAuditSink) Reopen() error { return nil }
func (s *toggleAuditSink) Close() error  { return nil }

func (s *toggleAuditSink) Events(t testing.TB) []audit.Event {
	t.Helper()
	return decodeJSONLEvents(t, s.buf.String())
}

func (s *toggleAuditSink) Raw() string {
	return s.buf.String()
}

func decodeJSONLEvents(t testing.TB, raw string) []audit.Event {
	t.Helper()
	var events []audit.Event
	for line := range strings.SplitSeq(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit JSONL line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func startAuditTestServer(t testing.TB, level audit.Level, mode audit.Mode, opts ...tests.ServerOption) (*server.Server, *toggleAuditSink, string) {
	t.Helper()
	const adminUser = "admin"
	const adminPass = "audit-admin-password-123"

	sink := &toggleAuditSink{name: "file"}
	baseOpts := []tests.ServerOption{
		tests.WithBootstrapAdmin(adminUser, adminPass),
		tests.WithAudit(snowycfg.AuditConfig{
			Level: string(level),
			Mode:  string(mode),
			Sinks: []audit.Sink{sink},
		}),
	}
	srv := tests.StartServer(t, append(baseOpts, opts...)...)
	token := tests.LoginAdmin(t, srv, adminUser, adminPass)
	return srv, sink, token
}

func findAuditEvent(events []audit.Event, action string, stage audit.Stage) (audit.Event, bool) {
	for _, ev := range events {
		if ev.Action != action {
			continue
		}
		if stage != "" && ev.Stage != stage {
			continue
		}
		return ev, true
	}
	return audit.Event{}, false
}

func mustFindAuditEvent(t testing.TB, events []audit.Event, action string, stage audit.Stage) audit.Event {
	t.Helper()
	ev, ok := findAuditEvent(events, action, stage)
	if !ok {
		t.Fatalf("missing audit event action=%q stage=%q in %d events", action, stage, len(events))
	}
	return ev
}

func assertAuditActions(t testing.TB, events []audit.Event, stage audit.Stage, wantActions ...string) {
	t.Helper()
	seen := make(map[string]bool, len(events))
	for _, ev := range events {
		if stage == "" || ev.Stage == stage {
			seen[ev.Action] = true
		}
	}
	for _, want := range wantActions {
		if !seen[want] {
			t.Errorf("missing expected audit action %q (stage=%q, seen=%v)", want, stage, seen)
		}
	}
}

func assertNoSecretsLeaked(t testing.TB, combined string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(combined, secret) {
			t.Fatalf("sensitive value %q leaked into output", secret)
		}
	}
}

func assertBodyContains(t testing.TB, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q in:\n%s", want, body)
		}
	}
}

func newTestMasterKey(t testing.TB) (string, []byte) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(raw), raw
}

func pollUntil(t testing.TB, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cond() {
		return
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, desc)
}
