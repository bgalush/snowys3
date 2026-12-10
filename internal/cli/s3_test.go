package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/spf13/cobra"
	"go.laravel.com/hash"
	"gopkg.in/yaml.v3"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
)

type s3TestEnv struct {
	t         *testing.T
	baseURL   string
	accessKey string
	secretKey string
	adminTok  string
	httpCli   *http.Client
}

func startS3TestServer(t *testing.T) *s3TestEnv {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()

	var bootBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())

	srv, err := server.New(ctx, server.Config{Storage: snowycfg.StorageConfig{DataDir: filepath.Join(t.TempDir(), "data"), SQLiteSyncOff: true, TemplateDB: testutil.MustTemplateDBBytes(t), DefaultBucketType: storage.StorageCAS}, HTTP: snowycfg.HTTPConfig{ListenAddr: addr, ShutdownTimeout: 5 * time.Second}, Security: snowycfg.SecurityConfig{HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 2, DisableBackgroundWorkers: true, DisableShutdownBackup: true}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &bootBuf})
	if err != nil {
		cancel()
		_ = ln.Close()
		t.Fatalf("server.New: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()

	hc := &http.Client{Timeout: 15 * time.Second}
	t.Cleanup(func() {
		hc.CloseIdleConnections()
		cancel()
		if runErr := <-done; runErr != nil {
			t.Errorf("ServeListener shutdown: %v", runErr)
		}
	})

	env := &s3TestEnv{
		t:       t,
		baseURL: "http://" + addr,
		httpCli: hc,
	}
	env.waitReady()

	setupToken := extractTestSetupToken(t, bootBuf.String())
	var bootResp struct {
		Token string `json:"token"`
	}
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/bootstrap", "", map[string]any{
		"setup_token": setupToken,
		"username":    "admin",
		"password":    "admin-pass-12345",
	}, http.StatusCreated, &bootResp)
	env.adminTok = bootResp.Token

	var keyResp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	env.doControlJSON(http.MethodPost, "/snowy/api/v1/keys", env.adminTok, map[string]any{
		"name":   "cli-s3-test",
		"grants": "inherit",
	}, http.StatusCreated, &keyResp)
	env.accessKey = keyResp.Credential.AccessKeyID
	env.secretKey = keyResp.SecretAccessKey

	return env
}

func (e *s3TestEnv) waitReady() {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.baseURL+"/snowy/readyz", nil)
		resp, err := e.httpCli.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	e.t.Fatalf("server %s not ready in time", e.baseURL)
}

func extractTestSetupToken(t *testing.T, stderr string) string {
	t.Helper()
	const prefix = "First-boot setup token (single-use): "
	for line := range strings.SplitSeq(stderr, "\n") {
		trimmed := strings.TrimSpace(line)
		if tok, ok := strings.CutPrefix(trimmed, prefix); ok && tok != "" {
			return strings.TrimSpace(tok)
		}
		if strings.HasPrefix(trimmed, "{") {
			var notice struct {
				SetupToken string `json:"setup_token"`
			}
			if err := json.Unmarshal([]byte(trimmed), &notice); err == nil && notice.SetupToken != "" {
				return notice.SetupToken
			}
		}
	}
	t.Fatalf("setup token missing from bootstrap stderr: %q", stderr)
	return ""
}

func (e *s3TestEnv) doControlJSON(method, path, token string, body any, wantStatus int, out any) {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, e.baseURL+path, r)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.httpCli.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		e.t.Fatalf("%s %s status=%d want=%d body=%s", method, path, resp.StatusCode, wantStatus, string(data))
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			e.t.Fatalf("unmarshal %s %s: %v", method, path, err)
		}
	}
}

func (e *s3TestEnv) createBucket(name string) {
	e.t.Helper()
	e.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", e.adminTok, map[string]any{
		"name":         name,
		"storage_type": "cas",
	}, http.StatusCreated, nil)
}

func (e *s3TestEnv) setS3Env(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("SNOWY_ADDR", e.baseURL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", e.accessKey)
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", e.secretKey)
	t.Setenv("SNOWY_SESSION_TOKEN", "")
	t.Setenv("SNOWY_PROFILE", "")
	t.Setenv("SNOWY_OUTPUT", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
}

func execS3Cmd(in io.Reader, args ...string) (stdout, stderr string, err error) {
	var outBuf, errBuf bytes.Buffer
	if in == nil {
		in = strings.NewReader("")
	}
	cmd := newS3Cmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetIn(in)
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)
	err = cmd.ExecuteContext(context.Background())
	return outBuf.String(), errBuf.String(), err
}

func TestParseS3URI(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		raw        string
		wantBucket string
		wantKey    string
	}{
		{"s3://docs", "docs", ""},
		{"s3://docs/", "docs", ""},
		{"s3://docs/guide.pdf", "docs", "guide.pdf"},
		{"s3://docs/a/b/c.txt", "docs", "a/b/c.txt"},
		{"s3://docs/dir/", "docs", "dir/"},
		{"s3://my.bucket/dir/file name.txt", "my.bucket", "dir/file name.txt"},
	}
	for _, tc := range validCases {
		got, err := ParseS3URI(tc.raw)
		if err != nil {
			t.Fatalf("ParseS3URI(%q) unexpected error: %v", tc.raw, err)
		}
		if got.Bucket != tc.wantBucket || got.Key != tc.wantKey {
			t.Fatalf("ParseS3URI(%q) = %+v, want bucket=%q key=%q", tc.raw, got, tc.wantBucket, tc.wantKey)
		}
	}

	invalidCases := []string{
		"",
		"docs/key.txt",
		"http://docs/key.txt",
		"s3://",
		"s3:///key.txt",
		"s3://./key.txt",
		"s3://../key.txt",
		"s3://bad bucket/key.txt",
	}
	for _, raw := range invalidCases {
		if _, err := ParseS3URI(raw); err == nil {
			t.Fatalf("ParseS3URI(%q) expected error, got nil", raw)
		}
	}

	if _, err := ParseS3ObjectURI("s3://docs"); err == nil {
		t.Fatal("ParseS3ObjectURI(s3://docs) expected error for missing key")
	}
	if _, err := ParseS3ObjectURI("s3://docs/"); err == nil {
		t.Fatal("ParseS3ObjectURI(s3://docs/) expected error for empty key")
	}
}

func TestFormatS3ErrorSingleSentence(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "api_error",
			err:  &smithy.GenericAPIError{Code: "NoSuchKey", Message: "The specified key\ndoes not exist"},
			want: "S3 error (NoSuchKey): The specified key does not exist.",
		},
		{
			name: "http_response_error",
			err: &awshttp.ResponseError{
				ResponseError: &smithyhttp.ResponseError{
					Response: &smithyhttp.Response{
						Response: &http.Response{StatusCode: http.StatusForbidden},
					},
					Err: errors.New("forbidden"),
				},
			},
			want: "S3 request failed with HTTP 403 Forbidden.",
		},
		{
			name: "operation_error_multiline",
			err: &smithy.OperationError{
				ServiceID:     "S3",
				OperationName: "GetObject",
				Err:           errors.New("dial tcp 127.0.0.1:9000:\nconnect: connection refused"),
			},
			want: "S3 request failed: dial tcp 127.0.0.1:9000: connect: connection refused.",
		},
		{
			name: "timeout",
			err:  context.DeadlineExceeded,
			want: "S3 request timed out.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatS3Error(tc.err)
			if strings.ContainsAny(got, "\r\n") {
				t.Fatalf("formatS3Error returned multi-line string: %q", got)
			}
			if got != tc.want {
				t.Fatalf("formatS3Error = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveS3ClientConfigPrecedenceAndAWSIsolation(t *testing.T) {
	// Plant fake ~/.aws/credentials and ~/.aws/config in an isolated temp HOME.
	fakeHome := t.TempDir()
	awsDir := filepath.Join(fakeHome, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	fakeCreds := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(fakeCreds, []byte("[default]\naws_access_key_id = FAKE_AWS_FILE_KEY\naws_secret_access_key = FAKE_AWS_FILE_SECRET\n"), 0o600); err != nil {
		t.Fatalf("write fake aws credentials: %v", err)
	}
	fakeCfg := filepath.Join(awsDir, "config")
	if err := os.WriteFile(fakeCfg, []byte("[default]\nregion = eu-central-1\n"), 0o600); err != nil {
		t.Fatalf("write fake aws config: %v", err)
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
	t.Setenv("SNOWY_PROFILE", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", fakeCreds)
	t.Setenv("AWS_CONFIG_FILE", fakeCfg)
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("SNOWY_ACCESS_KEY_ID", "")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "")
	t.Setenv("SNOWY_ADDR", "http://127.0.0.1:9000")

	// Missing credentials must fail with actionable hint and NEVER read ~/.aws/credentials.
	_, err := ResolveS3ClientConfig(nil, nil, os.LookupEnv)
	if err == nil {
		t.Fatal("expected missing credentials error even with ~/.aws/credentials planted")
	}
	if !strings.Contains(err.Error(), "snowy key create --save") || !strings.Contains(err.Error(), "SNOWY_ACCESS_KEY_ID") {
		t.Fatalf("missing credentials error = %q, want hint naming snowy key create --save and SNOWY_ACCESS_KEY_ID", err.Error())
	}

	// Verify profile < AWS_* < SNOWY_* < CLI flags precedence.
	origLoader := s3ProfileLoader
	t.Cleanup(func() { s3ProfileLoader = origLoader })
	s3ProfileLoader = func(profileName string, _ func(string) (string, bool)) (S3ClientConfig, error) {
		return S3ClientConfig{
			Addr:            "http://profile.local:9000",
			AccessKeyID:     "PROF_AK_" + profileName,
			SecretAccessKey: "PROF_SK",
			SessionToken:    "PROF_ST",
			CACert:          "/profile/ca.pem",
			Insecure:        false,
		}, nil
	}

	env := map[string]string{
		"SNOWY_PROFILE":         "prod",
		"SNOWY_ADDR":            "http://env.local:9000",
		"AWS_ACCESS_KEY_ID":     "AWS_AK",
		"SNOWY_ACCESS_KEY_ID":   "SNOWY_AK",
		"AWS_SECRET_ACCESS_KEY": "AWS_SK",
		"SNOWY_INSECURE":        "true",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	cmd := newS3Cmd()
	if err := cmd.PersistentFlags().Parse([]string{"--addr=https://flag.local:9443", "--insecure=false"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	flags := &s3FlagValues{
		addr:     "https://flag.local:9443",
		insecure: false,
	}

	cfg, err := ResolveS3ClientConfig(cmd.PersistentFlags(), flags, lookup)
	if err != nil {
		t.Fatalf("ResolveS3ClientConfig: %v", err)
	}
	if cfg.Addr != "https://flag.local:9443" {
		t.Fatalf("Addr = %q, want flag override", cfg.Addr)
	}
	if cfg.AccessKeyID != "SNOWY_AK" {
		t.Fatalf("AccessKeyID = %q, want SNOWY_AK", cfg.AccessKeyID)
	}
	if cfg.SecretAccessKey != "AWS_SK" {
		t.Fatalf("SecretAccessKey = %q, want AWS_SK fallback", cfg.SecretAccessKey)
	}
	if cfg.SessionToken != "PROF_ST" {
		t.Fatalf("SessionToken = %q, want profile fallback PROF_ST", cfg.SessionToken)
	}
	if cfg.CACert != "/profile/ca.pem" {
		t.Fatalf("CACert = %q, want profile fallback", cfg.CACert)
	}
	if cfg.Insecure {
		t.Fatal("Insecure = true, want flag override false")
	}

	// Verify constructed AWS SDK client ignores planted ~/.aws/credentials when signing requests.
	var seenAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
	}))
	defer ts.Close()

	client, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr:            ts.URL,
		AccessKeyID:     "SNOWY_EXPLICIT_KEY",
		SecretAccessKey: "SNOWY_EXPLICIT_SECRET",
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()

	if _, err := client.ListBuckets(context.Background(), nil); err != nil {
		t.Fatalf("ListBuckets: %v", err)
	}
	if !strings.Contains(seenAuth, "SNOWY_EXPLICIT_KEY") || strings.Contains(seenAuth, "FAKE_AWS_FILE_KEY") {
		t.Fatalf("unexpected Authorization header: %q", seenAuth)
	}
}

func TestS3CLILsStatRmPresign(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)

	// 1. Empty bucket list: stderr message + empty stdout for table, `[]` for json and yaml.
	out, errOut, err := execS3Cmd(nil, "ls")
	if err != nil {
		t.Fatalf("ls empty buckets: %v", err)
	}
	if out != "" || !strings.Contains(errOut, "No buckets found.") {
		t.Fatalf("ls empty table: out=%q err=%q", out, errOut)
	}

	out, _, err = execS3Cmd(nil, "ls", "-o", "json")
	if err != nil || strings.TrimSpace(out) != "[]" {
		t.Fatalf("ls empty json: out=%q err=%v", out, err)
	}

	out, _, err = execS3Cmd(nil, "ls", "-o", "yaml")
	if err != nil || strings.TrimSpace(out) != "[]" {
		t.Fatalf("ls empty yaml: out=%q err=%v", out, err)
	}

	// 2. Create bucket and verify ls buckets & empty objects.
	env.createBucket("docs")

	out, _, err = execS3Cmd(nil, "ls")
	if err != nil {
		t.Fatalf("ls buckets: %v", err)
	}
	if !strings.Contains(out, "NAME") || !strings.Contains(out, "docs") {
		t.Fatalf("ls buckets table = %q", out)
	}

	out, errOut, err = execS3Cmd(nil, "ls", "s3://docs")
	if err != nil {
		t.Fatalf("ls empty bucket: %v", err)
	}
	if out != "" || !strings.Contains(errOut, "No objects found.") {
		t.Fatalf("ls empty objects: out=%q err=%q", out, errOut)
	}

	// 3. Upload objects and verify delimiter vs --recursive ls + stat.
	if _, _, err := execS3Cmd(strings.NewReader("hello root"), "cp", "-", "s3://docs/readme.txt"); err != nil {
		t.Fatalf("cp stdin root: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("nested payload"), "cp", "-", "s3://docs/guides/intro.md"); err != nil {
		t.Fatalf("cp stdin nested: %v", err)
	}

	out, _, err = execS3Cmd(nil, "ls", "s3://docs")
	if err != nil {
		t.Fatalf("ls s3://docs: %v", err)
	}
	if !strings.Contains(out, "guides/") || !strings.Contains(out, "PRE") || !strings.Contains(out, "readme.txt") {
		t.Fatalf("ls non-recursive = %q", out)
	}
	if strings.Contains(out, "intro.md") {
		t.Fatalf("ls non-recursive should not list nested key: %q", out)
	}

	out, _, err = execS3Cmd(nil, "ls", "--recursive", "s3://docs")
	if err != nil {
		t.Fatalf("ls --recursive: %v", err)
	}
	if !strings.Contains(out, "guides/intro.md") || !strings.Contains(out, "readme.txt") {
		t.Fatalf("ls recursive = %q", out)
	}

	out, _, err = execS3Cmd(nil, "stat", "s3://docs/readme.txt")
	if err != nil {
		t.Fatalf("stat table: %v", err)
	}
	if !strings.Contains(out, "10 B") || !strings.Contains(out, "readme.txt") {
		t.Fatalf("stat table = %q", out)
	}

	out, _, err = execS3Cmd(nil, "stat", "s3://docs/readme.txt", "-o", "json")
	if err != nil {
		t.Fatalf("stat json: %v", err)
	}
	var statJSON map[string]any
	if err := json.Unmarshal([]byte(out), &statJSON); err != nil {
		t.Fatalf("unmarshal stat json: %v (raw=%q)", err, out)
	}
	if statJSON["size"] != float64(10) || statJSON["key"] != "readme.txt" {
		t.Fatalf("stat json = %+v", statJSON)
	}

	// 4. Presign GET and PUT URLs and execute them over plain HTTP.
	getURL, _, err := execS3Cmd(nil, "presign", "s3://docs/readme.txt", "--ttl", "10m", "--method", "GET")
	if err != nil {
		t.Fatalf("presign GET: %v", err)
	}
	resp, err := env.httpCli.Get(strings.TrimSpace(getURL))
	if err != nil {
		t.Fatalf("GET presigned URL: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotBody) != "hello root" {
		t.Fatalf("presigned GET status=%d body=%q", resp.StatusCode, string(gotBody))
	}

	putURL, _, err := execS3Cmd(nil, "presign", "s3://docs/uploaded-via-presign.txt", "--ttl", "5m", "--method", "PUT")
	if err != nil {
		t.Fatalf("presign PUT: %v", err)
	}
	putReq, err := http.NewRequestWithContext(context.Background(), http.MethodPut, strings.TrimSpace(putURL), strings.NewReader("presigned-body"))
	if err != nil {
		t.Fatalf("new presigned PUT req: %v", err)
	}
	putResp, err := env.httpCli.Do(putReq)
	if err != nil {
		t.Fatalf("PUT presigned URL: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT status=%d want 200", putResp.StatusCode)
	}

	// 5. rm single + rm --recursive non-TTY -y guard + rm --recursive -y.
	if _, _, err := execS3Cmd(nil, "rm", "s3://docs/readme.txt"); err != nil {
		t.Fatalf("rm single: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://docs/readme.txt"); err == nil {
		t.Fatal("expected stat after rm to fail")
	}

	if _, _, err := execS3Cmd(nil, "rm", "--recursive", "s3://docs/"); err == nil || !strings.Contains(err.Error(), "-y") {
		t.Fatalf("rm --recursive without -y err = %v, want error naming -y", err)
	}

	out, _, err = execS3Cmd(nil, "rm", "--recursive", "-y", "s3://docs/")
	if err != nil {
		t.Fatalf("rm --recursive -y: %v", err)
	}
	if !strings.Contains(out, "guides/intro.md") || !strings.Contains(out, "uploaded-via-presign.txt") {
		t.Fatalf("rm --recursive output = %q", out)
	}
}

func TestS3CLICpStdinMultipartAndRecursive(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("streams")
	env.createBucket("copy-dst")

	// 1. Stream > 5 MiB via stdin `-` to exercise real multipart upload path without buffering all into RAM.
	payload := make([]byte, 5*1024*1024+1234)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xff)
	}
	if _, _, err := execS3Cmd(bytes.NewReader(payload), "cp", "-", "s3://streams/large.bin"); err != nil {
		t.Fatalf("cp stdin multipart: %v", err)
	}

	statOut, _, err := execS3Cmd(nil, "stat", "s3://streams/large.bin", "-o", "json")
	if err != nil {
		t.Fatalf("stat large.bin: %v", err)
	}
	var st s3StatResult
	if err := json.Unmarshal([]byte(statOut), &st); err != nil {
		t.Fatalf("unmarshal stat: %v", err)
	}
	if st.Size != int64(len(payload)) {
		t.Fatalf("large.bin size = %d, want %d", st.Size, len(payload))
	}
	if !strings.HasSuffix(st.ETag, "-2") {
		t.Fatalf("expected 2-part multipart ETag ending in -2, got %q", st.ETag)
	}
	if st.PartsCount != 2 {
		t.Fatalf("large.bin PartsCount = %d, want 2", st.PartsCount)
	}

	// Stream back to stdout `-` and verify exact byte equality.
	dlOut, _, err := execS3Cmd(nil, "cp", "s3://streams/large.bin", "-")
	if err != nil {
		t.Fatalf("cp stdout: %v", err)
	}
	if !bytes.Equal([]byte(dlOut), payload) {
		t.Fatalf("downloaded multipart payload mismatch: len=%d want=%d", len(dlOut), len(payload))
	}

	// 2. Local dir -> S3 -> S3 -> Local dir recursive copy.
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o750); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("alpha"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "b.txt"), []byte("beta"), 0o600); err != nil {
		t.Fatalf("write b.txt: %v", err)
	}

	if _, _, err := execS3Cmd(nil, "cp", "--recursive", srcDir, "s3://streams/tree"); err != nil {
		t.Fatalf("cp --recursive local->s3: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://streams/tree", "s3://copy-dst/mirror"); err != nil {
		t.Fatalf("cp --recursive s3->s3: %v", err)
	}

	dstDir := filepath.Join(t.TempDir(), "out")
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://copy-dst/mirror", dstDir); err != nil {
		t.Fatalf("cp --recursive s3->local: %v", err)
	}
	gotA, err := os.ReadFile(filepath.Join(dstDir, "a.txt"))
	if err != nil || string(gotA) != "alpha" {
		t.Fatalf("downloaded a.txt = %q, err=%v", string(gotA), err)
	}
	gotB, err := os.ReadFile(filepath.Join(dstDir, "sub", "b.txt"))
	if err != nil || string(gotB) != "beta" {
		t.Fatalf("downloaded sub/b.txt = %q, err=%v", string(gotB), err)
	}
}

func TestS3CLIMvRenameObjectAndFallbacks(t *testing.T) {
	// 1. Spy server confirms same-bucket `mv` sends `PUT /{bucket}/{dst}?renameObject` with `x-amz-rename-source`.
	var sawRename atomic.Bool
	var seenSource string
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Query().Has("renameObject") {
			sawRename.Store(true)
			seenSource = r.Header.Get("x-amz-rename-source")
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Error(w, "unexpected request "+r.Method+" "+r.URL.String(), http.StatusBadRequest)
	}))
	defer spy.Close()

	t.Setenv("SNOWY_ADDR", spy.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "SPY_AK")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "SPY_SK")
	if _, _, err := execS3Cmd(nil, "mv", "s3://bkt/dir/src file.txt", "s3://bkt/dir/dst file.txt"); err != nil {
		t.Fatalf("mv spy RenameObject: %v", err)
	}
	if !sawRename.Load() || seenSource != "dir/src%20file.txt" {
		t.Fatalf("sawRename=%v seenSource=%q", sawRename.Load(), seenSource)
	}

	// 2. Real SnowyS3 server: same-bucket RenameObject, cross-bucket Copy+Delete, local<->S3 mv.
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("src-bkt")
	env.createBucket("dst-bkt")

	// Local -> S3 mv deletes local source after upload.
	localSrc := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(localSrc, []byte("quarterly report"), 0o600); err != nil {
		t.Fatalf("write localSrc: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "mv", localSrc, "s3://src-bkt/inbox/report 1.txt"); err != nil {
		t.Fatalf("mv local->s3: %v", err)
	}
	if _, err := os.Stat(localSrc); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected local source to be deleted after mv, stat err=%v", err)
	}

	// Same-bucket S3 -> S3 mv uses atomic RenameObject.
	if _, _, err := execS3Cmd(nil, "mv", "s3://src-bkt/inbox/report 1.txt", "s3://src-bkt/archive/final report.txt"); err != nil {
		t.Fatalf("mv same-bucket: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://src-bkt/inbox/report 1.txt"); err == nil {
		t.Fatal("expected old key to be absent after same-bucket mv")
	}

	// Cross-bucket S3 -> S3 mv uses CopyObject + DeleteObject.
	if _, _, err := execS3Cmd(nil, "mv", "s3://src-bkt/archive/final report.txt", "s3://dst-bkt/moved.txt"); err != nil {
		t.Fatalf("mv cross-bucket: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://src-bkt/archive/final report.txt"); err == nil {
		t.Fatal("expected source key to be deleted after cross-bucket mv")
	}

	// S3 -> Local mv downloads and deletes S3 source.
	localDst := filepath.Join(t.TempDir(), "final.txt")
	if _, _, err := execS3Cmd(nil, "mv", "s3://dst-bkt/moved.txt", localDst); err != nil {
		t.Fatalf("mv s3->local: %v", err)
	}
	got, err := os.ReadFile(localDst)
	if err != nil || string(got) != "quarterly report" {
		t.Fatalf("localDst = %q, err=%v", string(got), err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://dst-bkt/moved.txt"); err == nil {
		t.Fatal("expected S3 source to be deleted after s3->local mv")
	}
}

func TestS3CLIDynamicCompletionAndTimeout(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("alpha")
	env.createBucket("beta")

	if _, _, err := execS3Cmd(strings.NewReader("a"), "cp", "-", "s3://alpha/root.txt"); err != nil {
		t.Fatalf("seed root.txt: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("b"), "cp", "-", "s3://alpha/dir/nested.txt"); err != nil {
		t.Fatalf("seed nested.txt: %v", err)
	}

	s3Cmd := newS3Cmd()
	lsCmd, _, err := s3Cmd.Find([]string{"ls"})
	if err != nil {
		t.Fatalf("find ls subcmd: %v", err)
	}

	// Bucket completion on `s3://`.
	buckets, dir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://")
	if dir != (cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp) {
		t.Fatalf("bucket completion directive = %v", dir)
	}
	if strings.Join(buckets, ",") != "s3://alpha/,s3://beta/" {
		t.Fatalf("bucket completions = %v", buckets)
	}

	// Prefix + key completion on `s3://alpha/`.
	objs, _ := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/")
	if strings.Join(objs, ",") != "s3://alpha/dir/,s3://alpha/root.txt" {
		t.Fatalf("object completions = %v", objs)
	}

	// Nested key completion on `s3://alpha/dir/`.
	nested, _ := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/dir/")
	if strings.Join(nested, ",") != "s3://alpha/dir/nested.txt" {
		t.Fatalf("nested completions = %v", nested)
	}

	// Strict 1s timeout + silent error handling against an unresponsive endpoint.
	unblock := make(chan struct{})
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}))
	t.Cleanup(func() {
		close(unblock)
		hangSrv.Close()
	})

	t.Setenv("SNOWY_ADDR", hangSrv.URL)
	start := time.Now()
	got, gotDir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://")
	elapsed := time.Since(start)
	if len(got) != 0 || gotDir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("timeout completion = (%v, %v), want (nil, NoFileComp)", got, gotDir)
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("completion took %v, exceeded 1s timeout budget", elapsed)
	}
}

func TestS3FlagsNotOnServeOrRestore(t *testing.T) {
	t.Parallel()

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)

	for _, hostCmdName := range []string{"serve", "restore"} {
		cmd, _, err := root.Find([]string{hostCmdName})
		if err != nil {
			t.Fatalf("find %s: %v", hostCmdName, err)
		}
		forbidden := []string{"addr", "profile", "ca-cert", "insecure", "access-key", "secret-key", "session-token"}
		if hostCmdName == "serve" {
			forbidden = append(forbidden, "output")
		}
		for _, flagName := range forbidden {
			if cmd.Flags().Lookup(flagName) != nil || cmd.InheritedFlags().Lookup(flagName) != nil {
				t.Fatalf("host command %q must not advertise --%s", hostCmdName, flagName)
			}
		}
	}

	// Verify `s3` subcommands inherit --addr/--profile/--ca-cert/--insecure/--output.
	lsCmd, _, err := root.Find([]string{"s3", "ls"})
	if err != nil {
		t.Fatalf("find s3 ls: %v", err)
	}
	for _, want := range []string{"addr", "profile", "ca-cert", "insecure", "output"} {
		if lsCmd.InheritedFlags().Lookup(want) == nil {
			t.Fatalf("s3 ls missing inherited flag --%s", want)
		}
	}
	_ = fmt.Sprint(lsCmd.Use)
}

func TestS3PathSafetySymlinkEscapeAndLocalWalk(t *testing.T) {
	for _, bad := range []string{
		"",
		"/",
		"/report.txt",
		"//a.txt",
		".",
		"..",
		"a/..",
		"../escape",
		"a/./b",
		"a//b",
		`a\b`,
		"a\x00b",
		"C:foo",
		"C:/foo",
	} {
		if got, err := safeLocalRelPath(bad); err == nil {
			t.Errorf("safeLocalRelPath(%q) = %q, want error", bad, got)
		}
	}
	for _, good := range []string{"file.txt", "nested/dir/file.txt"} {
		if _, err := safeLocalRelPath(good); err != nil {
			t.Errorf("safeLocalRelPath(%q) unexpected error: %v", good, err)
		}
	}

	dstDir := t.TempDir()
	for _, badKey := range []string{".", "..", "a/..", "a/.", "dir/", `a/foo\bar`, "a/x\x00y", "C:evil"} {
		if got, err := resolveLocalTargetPath(dstDir+"/", badKey); err == nil {
			t.Errorf("resolveLocalTargetPath(dir/, %q) = %q, want error", badKey, got)
		}
		if got, err := resolveLocalTargetPath(dstDir, badKey); err == nil {
			t.Errorf("resolveLocalTargetPath(dir, %q) = %q, want error", badKey, got)
		}
	}
	gotPath, err := resolveLocalTargetPath(dstDir, "sub/ok.txt")
	if err != nil || gotPath != filepath.Join(dstDir, "ok.txt") {
		t.Fatalf("resolveLocalTargetPath(dir, sub/ok.txt) = (%q, %v)", gotPath, err)
	}

	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("safe-bkt")

	// 1. Recursive upload skips symlinks inside srcDir cleanly.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	srcDir := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "real.txt"), []byte("real-data"), 0o600); err != nil {
		t.Fatalf("write real.txt: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(srcDir, "sym.txt")); err != nil {
		t.Fatalf("symlink sym.txt: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(srcDir, "symdir")); err != nil {
		t.Fatalf("symlink symdir: %v", err)
	}

	if _, _, err := execS3Cmd(nil, "cp", "--recursive", srcDir, "s3://safe-bkt/up"); err != nil {
		t.Fatalf("recursive upload with symlinks failed: %v", err)
	}
	out, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://safe-bkt/up", "-o", "json")
	if err != nil {
		t.Fatalf("ls up: %v", err)
	}
	if !strings.Contains(out, `"up/real.txt"`) || strings.Contains(out, "sym.txt") || strings.Contains(out, "secret.txt") {
		t.Fatalf("unexpected uploaded keys: %s", out)
	}

	// 2. Recursive download refuses to write through pre-existing symlinks in dstDir.
	if _, _, err := execS3Cmd(strings.NewReader("pwn"), "cp", "-", "s3://safe-bkt/dl/escape/pwn.txt"); err != nil {
		t.Fatalf("seed dl/escape/pwn.txt: %v", err)
	}
	dlDir := filepath.Join(t.TempDir(), "dl")
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatalf("mkdir dlDir: %v", err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(dlDir, "escape")); err != nil {
		t.Fatalf("symlink dlDir/escape: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://safe-bkt/dl", dlDir); err == nil {
		t.Fatal("expected recursive download through symlinked subdir to fail")
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "pwn.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("symlink escape wrote outsideFile: statErr=%v", statErr)
	}

	// Also refuse to overwrite a direct file symlink inside dstDir.
	if _, _, err := execS3Cmd(strings.NewReader("overwrite"), "cp", "-", "s3://safe-bkt/dl2/link.txt"); err != nil {
		t.Fatalf("seed dl2/link.txt: %v", err)
	}
	dlDir2 := filepath.Join(t.TempDir(), "dl2")
	if err := os.MkdirAll(dlDir2, 0o700); err != nil {
		t.Fatalf("mkdir dlDir2: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(dlDir2, "link.txt")); err != nil {
		t.Fatalf("symlink dlDir2/link.txt: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://safe-bkt/dl2", dlDir2); err == nil {
		t.Fatal("expected recursive download over symlinked file to fail")
	}
	gotOutside, _ := os.ReadFile(outsideFile)
	if string(gotOutside) != "secret" {
		t.Fatalf("outsideFile modified through symlink: %q", string(gotOutside))
	}
}

func TestS3RecursivePrefixBoundaryReservedRenameAndDevNullRm(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("boundary-bkt")

	// Seed sibling prefixes "logs/a.txt" and "logs-archive/b.txt".
	if _, _, err := execS3Cmd(strings.NewReader("log-a"), "cp", "-", "s3://boundary-bkt/logs/a.txt"); err != nil {
		t.Fatalf("seed logs/a.txt: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("archive-b"), "cp", "-", "s3://boundary-bkt/logs-archive/b.txt"); err != nil {
		t.Fatalf("seed logs-archive/b.txt: %v", err)
	}

	// 1. Recursive download of s3://boundary-bkt/logs MUST NOT include logs-archive/b.txt.
	dlDir := filepath.Join(t.TempDir(), "logs-dl")
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://boundary-bkt/logs", dlDir); err != nil {
		t.Fatalf("cp --recursive logs: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dlDir, "a.txt")); err != nil || string(data) != "log-a" {
		t.Fatalf("downloaded a.txt = (%q, %v), want log-a", string(data), err)
	}
	if _, err := os.Stat(filepath.Join(dlDir, "logs-archive")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sibling prefix logs-archive leaked into logs download: err=%v", err)
	}

	// 2. Recursive S3->S3 mv of s3://boundary-bkt/logs MUST NOT move/delete logs-archive/b.txt.
	if _, _, err := execS3Cmd(nil, "mv", "--recursive", "s3://boundary-bkt/logs", "s3://boundary-bkt/moved"); err != nil {
		t.Fatalf("mv --recursive logs: %v", err)
	}
	if out, _, err := execS3Cmd(nil, "cp", "s3://boundary-bkt/moved/a.txt", "-"); err != nil || out != "log-a" {
		t.Fatalf("moved/a.txt = (%q, %v), want log-a", out, err)
	}
	if out, _, err := execS3Cmd(nil, "cp", "s3://boundary-bkt/logs-archive/b.txt", "-"); err != nil || out != "archive-b" {
		t.Fatalf("sibling logs-archive/b.txt must stay intact, got (%q, %v)", out, err)
	}

	// 3. Same-bucket `snowy s3 mv` (RenameObject SigV4) handles RFC 3986 reserved characters (:, +, @, spaces).
	srcSpecial := "s3://boundary-bkt/dir/report:2026+01@v1 (draft).txt"
	dstSpecial := "s3://boundary-bkt/dir/final:2026+02@v2 (ok).txt"
	if _, _, err := execS3Cmd(strings.NewReader("special-body"), "cp", "-", srcSpecial); err != nil {
		t.Fatalf("seed special key: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "mv", srcSpecial, dstSpecial); err != nil {
		t.Fatalf("mv special key failed: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", srcSpecial); err == nil {
		t.Fatal("expected old special key to be removed after mv")
	}
	if out, _, err := execS3Cmd(nil, "cp", dstSpecial, "-"); err != nil || out != "special-body" {
		t.Fatalf("renamed special key = (%q, %v), want special-body", out, err)
	}

	// 4. `snowy s3 rm --recursive` with /dev/null on stdin MUST NOT treat /dev/null as a TTY.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer func() { _ = devNull.Close() }()

	_, _, rmErr := execS3Cmd(devNull, "rm", "--recursive", "s3://boundary-bkt/moved")
	if rmErr == nil || !strings.Contains(rmErr.Error(), "-y") {
		t.Fatalf("rm --recursive </dev/null err = %v, want non-interactive error naming -y", rmErr)
	}
}

func TestS3OverlapGuardDirMarkersAndControlCharSanitization(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("src-bkt")
	env.createBucket("root-dst-bkt")

	// Seed a trailing-slash directory marker ("tree/") via PutObject and child object ("tree/item.txt").
	s3Cli, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr:            env.baseURL,
		AccessKeyID:     env.accessKey,
		SecretAccessKey: env.secretKey,
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()
	if _, err := s3Cli.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String("src-bkt"),
		Key:    aws.String("tree/"),
		Body:   bytes.NewReader(nil),
	}); err != nil {
		t.Fatalf("seed tree/ marker: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("leaf"), "cp", "-", "s3://src-bkt/tree/item.txt"); err != nil {
		t.Fatalf("seed tree/item.txt: %v", err)
	}

	// 1. Overlapping same-bucket recursive transfers are rejected before pagination.
	for _, tc := range [][2]string{
		{"s3://src-bkt", "s3://src-bkt/sub"},
		{"s3://src-bkt/tree", "s3://src-bkt/tree"},
		{"s3://src-bkt/tree", "s3://src-bkt/tree/nested"},
	} {
		if _, _, err := execS3Cmd(nil, "cp", "--recursive", tc[0], tc[1]); err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("cp --recursive %s %s err = %v, want overlapping error", tc[0], tc[1], err)
		}
		if _, _, err := execS3Cmd(nil, "mv", "--recursive", tc[0], tc[1]); err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("mv --recursive %s %s err = %v, want overlapping error", tc[0], tc[1], err)
		}
	}

	// 2. Trailing-slash directory marker preserves trailing slash at dstPrefix (not dest/tree),
	//    and skips empty marker when copying into bucket root.
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://src-bkt/tree", "s3://src-bkt/dest"); err != nil {
		t.Fatalf("cp --recursive tree -> dest: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://src-bkt/dest/"); err != nil {
		t.Fatalf("expected trailing-slash marker at s3://src-bkt/dest/: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://src-bkt/dest/tree"); err == nil {
		t.Fatal("marker tree/ was wrongly flattened into dest/tree")
	}
	if out, _, err := execS3Cmd(nil, "cp", "s3://src-bkt/dest/item.txt", "-"); err != nil || out != "leaf" {
		t.Fatalf("dest/item.txt = (%q, %v), want leaf", out, err)
	}

	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://src-bkt/tree", "s3://root-dst-bkt"); err != nil {
		t.Fatalf("cp --recursive tree -> bucket root: %v", err)
	}
	if out, _, err := execS3Cmd(nil, "cp", "s3://root-dst-bkt/item.txt", "-"); err != nil || out != "leaf" {
		t.Fatalf("root-dst-bkt/item.txt = (%q, %v), want leaf", out, err)
	}

	// 3. Control characters in object keys and metadata are escaped in table/text output
	//    but preserved verbatim in JSON/YAML output.
	if got := sanitizeDisplayText("a\x1b[31m\u009b\x00\x7f\r\n\tb"); got != `a\x1b[31m\x9b\x00\x7f\r\n\tb` {
		t.Fatalf("sanitizeDisplayText = %q", got)
	}
	var statBuf bytes.Buffer
	statCmd := &cobra.Command{}
	statCmd.SetOut(&statBuf)
	if err := writeS3StatTable(statCmd, s3StatResult{
		Bucket:      "src-bkt",
		Key:         "esc\x1b[31m.txt",
		ContentType: "text/plain\r\nX-Injected: 1",
		Metadata:    map[string]string{"note": "val\x1b[0m\t1"},
	}); err != nil {
		t.Fatalf("writeS3StatTable: %v", err)
	}
	if strings.ContainsRune(statBuf.String(), '\x1b') || !strings.Contains(statBuf.String(), `esc\x1b[31m.txt`) || !strings.Contains(statBuf.String(), `val\x1b[0m\t1`) {
		t.Fatalf("writeS3StatTable did not escape control chars: %q", statBuf.String())
	}

	rawKey := "ctrl/bad\nline\tkey.txt"
	uri := "s3://src-bkt/" + rawKey
	if _, _, err := execS3Cmd(strings.NewReader("esc"), "cp", "-", uri); err != nil {
		t.Fatalf("seed control-char key: %v", err)
	}

	lsTable, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://src-bkt/ctrl")
	if err != nil {
		t.Fatalf("ls table ctrl: %v", err)
	}
	if !strings.Contains(lsTable, `ctrl/bad\nline\tkey.txt`) {
		t.Fatalf("ls table did not sanitize control chars: %q", lsTable)
	}

	lsJSON, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://src-bkt/ctrl", "-o", "json")
	if err != nil {
		t.Fatalf("ls json ctrl: %v", err)
	}
	var listed []s3ObjectListItem
	if err := json.Unmarshal([]byte(lsJSON), &listed); err != nil || len(listed) != 1 || listed[0].Key != rawKey {
		t.Fatalf("ls json altered raw key: err=%v listed=%+v", err, listed)
	}

	lsYAML, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://src-bkt/ctrl", "-o", "yaml")
	if err != nil {
		t.Fatalf("ls yaml ctrl: %v", err)
	}
	var listedYAML []s3ObjectListItem
	if err := yaml.Unmarshal([]byte(lsYAML), &listedYAML); err != nil || len(listedYAML) != 1 || listedYAML[0].Key != rawKey {
		t.Fatalf("ls yaml altered raw key: err=%v listed=%+v", err, listedYAML)
	}

	statTable, _, err := execS3Cmd(nil, "stat", uri)
	if err != nil {
		t.Fatalf("stat table ctrl: %v", err)
	}
	if !strings.Contains(statTable, `ctrl/bad\nline\tkey.txt`) {
		t.Fatalf("stat table did not sanitize control chars: %q", statTable)
	}

	statJSON, _, err := execS3Cmd(nil, "stat", uri, "-o", "json")
	if err != nil {
		t.Fatalf("stat json ctrl: %v", err)
	}
	var st s3StatResult
	if err := json.Unmarshal([]byte(statJSON), &st); err != nil || st.Key != rawKey {
		t.Fatalf("stat json altered raw key: err=%v st=%+v", err, st)
	}

	rmOut, _, err := execS3Cmd(nil, "rm", uri)
	if err != nil {
		t.Fatalf("rm ctrl: %v", err)
	}
	if !strings.Contains(rmOut, `ctrl/bad\nline\tkey.txt`) {
		t.Fatalf("rm text output did not sanitize control chars: %q", rmOut)
	}
}
