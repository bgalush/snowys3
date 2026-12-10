package sqlitex

import (
	"context"
	"log/slog"
	"sync/atomic"

	"go.laravel.com/db"
)

const DefaultWriteAttempts = 3

type gateHeldKey struct {
	gate *WriterGate
}

// WriterGate serializes in-process SQLite write transactions so concurrent
// writers do not saturate the sql.DB connection pool and starve WAL readers.
type WriterGate struct {
	sem    chan struct{}
	logger atomic.Pointer[slog.Logger]
}

func NewWriterGate() *WriterGate {
	return &WriterGate{sem: make(chan struct{}, 1)}
}

// SetLogger attaches a scoped logger for SQLite lock-retry diagnostic warnings.
func (g *WriterGate) SetLogger(l *slog.Logger) {
	if g == nil {
		return
	}
	g.logger.Store(l)
}

func (g *WriterGate) log() *slog.Logger {
	if g != nil {
		if l := g.logger.Load(); l != nil {
			return l
		}
	}
	return slog.Default()
}

func (g *WriterGate) acquire(ctx context.Context) (context.Context, func(), error) {
	if g == nil || ctx.Value(gateHeldKey{gate: g}) != nil {
		return ctx, func() {}, nil
	}

	select {
	case g.sem <- struct{}{}:
		heldCtx := context.WithValue(ctx, gateHeldKey{gate: g}, true)
		return heldCtx, func() { <-g.sem }, nil
	case <-ctx.Done():
		return ctx, func() {}, ctx.Err()
	}
}

// Write runs fn inside a serialized BEGIN IMMEDIATE transaction with lock-timeout retries.
func (g *WriterGate) Write(ctx context.Context, fn func(ctx context.Context) error) error {
	return g.WriteWithPostCommit(ctx, fn, nil)
}

// WriteWithPostCommit runs fn inside a serialized BEGIN IMMEDIATE transaction with
// lock-timeout retries and, if the transaction commits cleanly, invokes afterCommit
// while still holding the WriterGate semaphore so in-memory mirrors observe committed
// mutations in strict commit order.
func (g *WriterGate) WriteWithPostCommit(ctx context.Context, fn func(ctx context.Context) error, afterCommit func()) error {
	heldCtx, release, err := g.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()

	attempt := 0
	if err := db.TransactionWithAttempts(heldCtx, DefaultWriteAttempts, func(txCtx context.Context) error {
		attempt++
		if attempt > 1 {
			g.log().WarnContext(txCtx, "retrying sqlite write transaction after lock contention", "attempt", attempt)
		}
		return fn(txCtx)
	}); err != nil {
		if attempt > 1 {
			g.log().ErrorContext(heldCtx, "sqlite write transaction failed after retries", "attempts", attempt, "error", err)
		}
		return err
	}
	if afterCommit != nil {
		afterCommit()
	}
	return nil
}

// WriteValue runs fn inside a serialized BEGIN IMMEDIATE transaction and returns its result.
func WriteValue[T any](ctx context.Context, g *WriterGate, fn func(ctx context.Context) (T, error)) (T, error) {
	heldCtx, release, err := g.acquire(ctx)
	if err != nil {
		var zero T
		return zero, err
	}
	defer release()

	attempt := 0
	val, err := db.TransactionValueWithAttempts(heldCtx, DefaultWriteAttempts, func(txCtx context.Context) (T, error) {
		attempt++
		if attempt > 1 {
			g.log().WarnContext(txCtx, "retrying sqlite write transaction after lock contention", "attempt", attempt)
		}
		return fn(txCtx)
	})
	if err != nil && attempt > 1 {
		g.log().ErrorContext(heldCtx, "sqlite write transaction failed after retries", "attempts", attempt, "error", err)
	}
	return val, err
}
