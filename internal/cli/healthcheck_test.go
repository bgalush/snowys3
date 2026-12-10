package cli_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/cli"
)

func TestResolveHealthcheckConfig(t *testing.T) {
	t.Parallel()

	parse := func(args []string, env map[string]string) (cli.HealthcheckConfig, error) {
		root := cli.NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		cmd := findSubcommand(t, root, "healthcheck")
		if err := cmd.Flags().Parse(args); err != nil {
			return cli.HealthcheckConfig{}, err
		}
		fs := cmd.Flags()
		lookup := func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}
		// Ensure boundary: healthcheck must not advertise --data-dir or --token.
		if fs.Lookup("data-dir") != nil || fs.Lookup("token") != nil {
			t.Fatal("healthcheck must not expose --data-dir or --token")
		}
		return cli.ResolveHealthcheckConfigFromFlags(fs, lookup)
	}

	// 1. Default zero-flag config.
	cfg, err := parse(nil, map[string]string{})
	if err != nil {
		t.Fatalf("default config: %v", err)
	}
	if cfg.URL != "http://127.0.0.1:9000/snowy/readyz" || cfg.Probe != "readyz" || cfg.Timeout != 5*time.Second || cfg.Insecure {
		t.Fatalf("unexpected default config: %+v", cfg)
	}

	// 2. Wildcard SNOWY_SERVER_LISTEN and SNOWY_SERVER_TLS_CERT defaults.
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{
			name: "empty host :9000",
			env:  map[string]string{"SNOWY_SERVER_LISTEN": ":9000"},
			want: "http://127.0.0.1:9000/snowy/readyz",
		},
		{
			name: "0.0.0.0 with healthz",
			env:  map[string]string{"SNOWY_SERVER_LISTEN": "0.0.0.0:9001"},
			args: []string{"--probe=healthz"},
			want: "http://127.0.0.1:9001/snowy/healthz",
		},
		{
			name: "ipv6 wildcard",
			env:  map[string]string{"SNOWY_SERVER_LISTEN": "[::]:9002"},
			want: "http://[::1]:9002/snowy/readyz",
		},
		{
			name: "tls cert switches scheme to https",
			env:  map[string]string{"SNOWY_SERVER_LISTEN": ":9443", "SNOWY_SERVER_TLS_CERT": "/certs/tls.crt"},
			want: "https://127.0.0.1:9443/snowy/readyz",
		},
		{
			name: "explicit base url appends probe path",
			args: []string{"--url=https://s3.internal:9443", "--probe=healthz"},
			want: "https://s3.internal:9443/snowy/healthz",
		},
		{
			name: "explicit full url preserved",
			args: []string{"--url=http://127.0.0.1:9000/snowy/healthz"},
			want: "http://127.0.0.1:9000/snowy/healthz",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parse(tc.args, tc.env)
			if err != nil {
				t.Fatalf("parse(%s): %v", tc.name, err)
			}
			if got.URL != tc.want {
				t.Fatalf("URL = %q, want %q", got.URL, tc.want)
			}
		})
	}

	// 3. Invalid inputs fail fast.
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"invalid probe", []string{"--probe=metrics"}, nil},
		{"zero timeout", []string{"--timeout=0"}, nil},
		{"invalid url scheme", []string{"--url=ftp://127.0.0.1:9000"}, nil},
		{"invalid listen env", nil, map[string]string{"SNOWY_SERVER_LISTEN": "not-a-hostport"}},
	} {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			if _, err := parse(tc.args, tc.env); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestHealthcheckCommandLiveHTTPAndHTTPS(t *testing.T) {
	t.Parallel()

	var ready atomic.Bool
	ready.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/snowy/healthz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		case "/snowy/readyz":
			if !ready.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("draining\n"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	run := func(env map[string]string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		ctx := cli.WithEnvLookup(context.Background(), func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		})
		code := cli.ExecuteContext(ctx, args, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// 1. Zero-flag probe via SNOWY_SERVER_LISTEN succeeds when ready.
	listenAddr := strings.TrimPrefix(srv.URL, "http://")
	if code, _, errOut := run(map[string]string{"SNOWY_SERVER_LISTEN": listenAddr}, "healthcheck"); code != 0 {
		t.Fatalf("zero-flag healthcheck failed (%d): %s", code, errOut)
	}

	// 2. When /snowy/readyz returns 503 draining, readyz probe exits non-zero while healthz stays 0.
	ready.Store(false)
	if code, _, errOut := run(map[string]string{"SNOWY_SERVER_LISTEN": listenAddr}, "healthcheck"); code == 0 {
		t.Fatal("expected non-zero exit when readyz returns 503")
	} else if !strings.Contains(errOut, "503") || !strings.Contains(errOut, "draining") {
		t.Fatalf("unexpected error for 503 readyz: %q", errOut)
	}

	if code, _, errOut := run(nil, "healthcheck", "--url", srv.URL, "--probe", "healthz", "--timeout", "2s"); code != 0 {
		t.Fatalf("healthz probe failed (%d): %s", code, errOut)
	}

	// 3. HTTPS probe with custom CA cert and --insecure.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/snowy/readyz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer tlsSrv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	// Untrusted cert fails without --ca-cert or --insecure.
	if code, _, _ := run(nil, "healthcheck", "--url", tlsSrv.URL); code == 0 {
		t.Fatal("expected untrusted HTTPS probe without --ca-cert/--insecure to fail")
	}
	// Valid --ca-cert succeeds.
	if code, _, errOut := run(nil, "healthcheck", "--url", tlsSrv.URL, "--ca-cert", caPath); code != 0 {
		t.Fatalf("HTTPS probe with --ca-cert failed (%d): %s", code, errOut)
	}
	// --insecure succeeds.
	if code, _, errOut := run(nil, "healthcheck", "--url", tlsSrv.URL, "--insecure"); code != 0 {
		t.Fatalf("HTTPS probe with --insecure failed (%d): %s", code, errOut)
	}
}
