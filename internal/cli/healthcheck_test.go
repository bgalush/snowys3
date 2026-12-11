package cli

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseHealthcheckFlags(t testing.TB, args []string, env map[string]string) (HealthcheckConfig, error) {
	t.Helper()
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	cmd := findSubcommand(t, root, "healthcheck")
	if err := cmd.Flags().Parse(args); err != nil {
		return HealthcheckConfig{}, err
	}
	fs := cmd.Flags()
	if fs.Lookup("data-dir") != nil || fs.Lookup("token") != nil {
		t.Fatal("healthcheck must not expose --data-dir or --token")
	}
	return ResolveHealthcheckConfigFromFlags(fs, mapEnvLookup(env))
}

func TestResolveHealthcheckConfig(t *testing.T) {
	t.Parallel()

	cfg, err := parseHealthcheckFlags(t, nil, map[string]string{})
	if err != nil || cfg.URL != "http://127.0.0.1:9000/snowy/readyz" || cfg.Probe != "readyz" || cfg.Timeout != 5*time.Second || cfg.Insecure {
		t.Fatalf("unexpected default config: (%+v, %v)", cfg, err)
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"empty host :9000", map[string]string{"SNOWY_SERVER_LISTEN": ":9000"}, nil, "http://127.0.0.1:9000/snowy/readyz"},
		{"0.0.0.0 with healthz", map[string]string{"SNOWY_SERVER_LISTEN": "0.0.0.0:9001"}, []string{"--probe=healthz"}, "http://127.0.0.1:9001/snowy/healthz"},
		{"ipv6 wildcard", map[string]string{"SNOWY_SERVER_LISTEN": "[::]:9002"}, nil, "http://[::1]:9002/snowy/readyz"},
		{"tls cert switches scheme to https", map[string]string{"SNOWY_SERVER_LISTEN": ":9443", "SNOWY_SERVER_TLS_CERT": "/certs/tls.crt"}, nil, "https://127.0.0.1:9443/snowy/readyz"},
		{"explicit base url appends probe path", nil, []string{"--url=https://s3.internal:9443", "--probe=healthz"}, "https://s3.internal:9443/snowy/healthz"},
		{"explicit full url preserved", nil, []string{"--url=http://127.0.0.1:9000/snowy/healthz"}, "http://127.0.0.1:9000/snowy/healthz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseHealthcheckFlags(t, tc.args, tc.env)
			if err != nil || got.URL != tc.want {
				t.Fatalf("URL = (%q, %v), want %q", got.URL, err, tc.want)
			}
		})
	}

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
			if _, err := parseHealthcheckFlags(t, tc.args, tc.env); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestHealthcheckTLSAndDrainingEdgeCases(t *testing.T) {
	t.Parallel()

	// 1. 503 draining on readyz fails non-zero while healthz stays 0.
	drainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/snowy/healthz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		case "/snowy/readyz":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("draining\n"))
		case "/snowy/redirect":
			http.Redirect(w, r, "/snowy/healthz", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer drainSrv.Close()

	run := func(env map[string]string, args ...string) cliResult {
		ctx := WithEnvLookup(context.Background(), mapEnvLookup(env))
		return execCLIWithCtx(ctx, nil, args...)
	}

	res := run(map[string]string{"SNOWY_SERVER_LISTEN": strings.TrimPrefix(drainSrv.URL, "http://")}, "healthcheck")
	if res.Code == 0 || !strings.Contains(res.Stderr, "503") || !strings.Contains(res.Stderr, "draining") {
		t.Fatalf("503 readyz = (%d, %q), want non-zero with 503 draining", res.Code, res.Stderr)
	}
	if res := run(nil, "healthcheck", "--url", drainSrv.URL, "--probe", "healthz", "--timeout", "2s"); res.Code != 0 || !strings.Contains(res.Stdout, "STATUS") || !strings.Contains(res.Stdout, "ok") {
		t.Fatalf("healthz probe failed (%d): stdout=%q stderr=%q", res.Code, res.Stdout, res.Stderr)
	}
	if res := run(nil, "healthcheck", "--url", drainSrv.URL, "--probe", "healthz", "-q"); res.Code != 0 || res.Stdout != "" || res.Stderr != "" {
		t.Fatalf("healthz -q expected silent output: %+v", res)
	}
	if res := run(nil, "healthcheck", "--url", drainSrv.URL+"/snowy/redirect", "--timeout", "2s"); res.Code == 0 {
		t.Fatal("expected healthcheck to reject 302 redirect response")
	}

	// 2. HTTPS probe requires --ca-cert or --insecure for custom CA.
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

	if res := run(nil, "healthcheck", "--url", tlsSrv.URL); res.Code == 0 {
		t.Fatal("expected untrusted HTTPS probe without --ca-cert/--insecure to fail")
	}
	if res := run(nil, "healthcheck", "--url", tlsSrv.URL, "--ca-cert", caPath); res.Code != 0 {
		t.Fatalf("HTTPS probe with --ca-cert failed (%d): %s", res.Code, res.Stderr)
	}
	if res := run(nil, "healthcheck", "--url", tlsSrv.URL, "--insecure"); res.Code != 0 {
		t.Fatalf("HTTPS probe with --insecure failed (%d): %s", res.Code, res.Stderr)
	}
}
