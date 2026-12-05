package server_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bgalush/snowys3/internal/server"
)

func TestServerSinglePortRoutingAndEnvIsolation(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://invalid:invalid@127.0.0.1:1/nonexistent")
	t.Setenv("APP_KEY", "not-a-valid-key")
	t.Setenv("QUEUE_CONNECTION", "redis")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := server.New(ctx, server.Config{
		DataDir:           t.TempDir(),
		WorkerConcurrency: 2,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()

	baseURL := "http://" + ln.Addr().String()

	resp, err := http.Get(baseURL + "/snowy/healthz")
	if err != nil {
		t.Fatalf("GET /snowy/healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /snowy/healthz status = %d, want 200", resp.StatusCode)
	}

	resp, err = http.Get(baseURL + "/snowy/readyz")
	if err != nil {
		t.Fatalf("GET /snowy/readyz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /snowy/readyz status = %d, want 200", resp.StatusCode)
	}

	resp, err = http.Get(baseURL + "/snowy/api/status")
	if err != nil {
		t.Fatalf("GET /snowy/api/status: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("GET /snowy/api/status = %d %s", resp.StatusCode, body)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServeListener shutdown: %v", err)
	}
}

func TestReadyzFailsWhenDatabaseClosed(t *testing.T) {
	srv, err := server.New(context.Background(), server.Config{
		DataDir:           t.TempDir(),
		WorkerConcurrency: 1,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	if err := srv.App.Close(); err != nil {
		t.Fatalf("App.Close: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/snowy/readyz", nil)
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /snowy/readyz after Close = %d, want 503", rec.Code)
	}
}
