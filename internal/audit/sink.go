package audit

import (
	"io"
	"os"
	"sync"
)

// SinkNameStdout is the safe status/metrics name for the stdout JSONL sink.
const SinkNameStdout = "stdout"

// SinkNameFile is the safe status/metrics name for the rotating local file sink.
const SinkNameFile = "file"

// SinkNameWebhook is the safe status/metrics name for the HTTP webhook audit sink.
const SinkNameWebhook = "webhook"

// AsyncSinkObserver is optionally implemented by asynchronous sinks so Dispatcher
// can record background delivery failures, drops, and recoveries without blocking callers.
type AsyncSinkObserver interface {
	SetAsyncObserver(onFailure func(droppedEvents int, err error), onSuccess func())
}

// Sink is a pluggable destination for single-line JSONL audit records.
type Sink interface {
	// Name returns a safe, bounded identifier for metrics and status (e.g., "stdout" or "file"),
	// never a raw filesystem path or URL with credentials.
	Name() string
	// Write appends a single JSONL record (ensuring a trailing newline).
	// When sync is true, durable sinks must fsync before returning nil.
	Write(line []byte, sync bool) error
	// Reopen closes and reopens the underlying destination (for SIGHUP / external logrotate).
	Reopen() error
	// Close flushes and releases sink resources.
	Close() error
}

// StdoutSink writes JSONL audit records to a mutex-serialized io.Writer (defaulting to os.Stdout).
type StdoutSink struct {
	mu     sync.Mutex
	w      io.Writer
	closed bool
}

// NewStdoutSink creates a StdoutSink writing to w, or os.Stdout when w is nil.
func NewStdoutSink(w io.Writer) *StdoutSink {
	if w == nil {
		w = os.Stdout
	}
	return &StdoutSink{w: w}
}

// Name returns "stdout".
func (s *StdoutSink) Name() string {
	return SinkNameStdout
}

// Write serializes a single JSONL line to the underlying writer, ensuring a trailing newline.
// The sync flag is ignored because stdout/pipes do not reliably support fsync.
func (s *StdoutSink) Write(line []byte, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrSinkClosed
	}

	buf := ensureNewline(line)
	n, err := s.w.Write(buf)
	if err != nil {
		return err
	}
	if n < len(buf) {
		return io.ErrShortWrite
	}
	return nil
}

// Reopen is a no-op for StdoutSink.
func (s *StdoutSink) Reopen() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrSinkClosed
	}
	return nil
}

// Close marks the StdoutSink closed without closing the underlying os.Stdout writer.
func (s *StdoutSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closed = true
	return nil
}

func ensureNewline(line []byte) []byte {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		return line
	}
	out := make([]byte, len(line)+1)
	copy(out, line)
	out[len(line)] = '\n'
	return out
}
