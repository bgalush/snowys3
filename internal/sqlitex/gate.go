package sqlitex

import (
	"context"

	"go.laravel.com/db"
)

const DefaultWriteAttempts = 3

type gateHeldKey struct {
	gate *WriterGate
}

// WriterGate serializes in-process SQLite write transactions so concurrent
// writers do not saturate the sql.DB connection pool and starve WAL readers.
type WriterGate struct {
	sem chan struct{}
}

func NewWriterGate() *WriterGate {
	return &WriterGate{sem: make(chan struct{}, 1)}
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
	heldCtx, release, err := g.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()

	return db.TransactionWithAttempts(heldCtx, DefaultWriteAttempts, fn)
}

// WriteValue runs fn inside a serialized BEGIN IMMEDIATE transaction and returns its result.
func WriteValue[T any](ctx context.Context, g *WriterGate, fn func(ctx context.Context) (T, error)) (T, error) {
	heldCtx, release, err := g.acquire(ctx)
	if err != nil {
		var zero T
		return zero, err
	}
	defer release()

	return db.TransactionValueWithAttempts(heldCtx, DefaultWriteAttempts, fn)
}
