package sqlitex_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/bootstrap"
	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/sqlitex"
)

func openGateTestContext(t *testing.T) context.Context {
	t.Helper()
	app, err := bootstrap.New(bootstrap.Config{
		Storage: snowycfg.StorageConfig{DataDir: t.TempDir()},
		Dev:     true,
	})
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app.Context(context.Background())
}

func runConcurrentGateWrites(t *testing.T, ctx context.Context, gate *sqlitex.WriterGate, workers int) int32 {
	t.Helper()
	var active, maxActive atomic.Int32
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := range workers {
		wg.Go(func() {
			errCh <- gate.Write(ctx, func(txCtx context.Context) error {
				cur := active.Add(1)
				defer active.Add(-1)
				for prev := maxActive.Load(); cur > prev && !maxActive.CompareAndSwap(prev, cur); prev = maxActive.Load() {
				}
				time.Sleep(2 * time.Millisecond)
				_, execErr := db.Exec(txCtx, "insert into gate_items (val) values (?)", i)
				return execErr
			})
		})
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Write error: %v", err)
		}
	}
	return maxActive.Load()
}

func TestWriterGateSerializesAndAllowsNestedSavepoints(t *testing.T) {
	t.Parallel()
	ctx := openGateTestContext(t)
	if _, err := db.Exec(ctx, "create table gate_items (id integer primary key autoincrement, val text not null)"); err != nil {
		t.Fatalf("create table: %v", err)
	}
	gate := sqlitex.NewWriterGate()

	const workers = 12
	if got := runConcurrentGateWrites(t, ctx, gate, workers); got != 1 {
		t.Fatalf("max concurrent writers = %d, want 1", got)
	}

	// Nested Write on the same context must not deadlock and rolls back only the inner savepoint on error.
	count, err := sqlitex.WriteValue(ctx, gate, func(outerCtx context.Context) (int, error) {
		if _, err := db.Exec(outerCtx, "insert into gate_items (val) values (?)", "outer"); err != nil {
			return 0, err
		}
		sentinel := errors.New("rollback inner")
		if err := gate.Write(outerCtx, func(innerCtx context.Context) error {
			if _, err := db.Exec(innerCtx, "insert into gate_items (val) values (?)", "inner-rolled-back"); err != nil {
				return err
			}
			return sentinel
		}); !errors.Is(err, sentinel) {
			return 0, err
		}
		return db.SelectOne[int](outerCtx, "select count(*) from gate_items")
	})
	if err != nil {
		t.Fatalf("nested WriteValue: %v", err)
	}
	if count != workers+1 {
		t.Fatalf("row count = %d, want %d", count, workers+1)
	}
}

func TestWriterGateHonorsContextCancellation(t *testing.T) {
	t.Parallel()
	ctx := openGateTestContext(t)
	gate := sqlitex.NewWriterGate()

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- gate.Write(ctx, func(context.Context) error {
			close(entered)
			<-release
			return nil
		})
	}()

	<-entered

	cancelCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()

	if err := gate.Write(cancelCtx, func(context.Context) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("canceled Write err = %v, want DeadlineExceeded", err)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first Write error: %v", err)
	}
}
