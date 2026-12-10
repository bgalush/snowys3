package cli

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: S3 SSE-C test helper computes expected key MD5
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"go.laravel.com/hash"
	"gopkg.in/yaml.v3"

	snowycfg "github.com/bgalush/snowys3/internal/config"
	"github.com/bgalush/snowys3/internal/server"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/testutil"
)

func testPersistentKey(seed byte) string {
	raw := bytes.Repeat([]byte{seed}, 32)
	return "base64:" + base64.StdEncoding.EncodeToString(raw)
}

func testCustomerKeyMaterial(seed byte) (raw []byte, b64, md5B64 string) {
	raw = make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	b64 = base64.StdEncoding.EncodeToString(raw)
	sum := md5.Sum(raw) //nolint:gosec // G401: S3 SSE-C protocol uses MD5
	md5B64 = base64.StdEncoding.EncodeToString(sum[:])
	return raw, b64, md5B64
}

type managedTestServer struct {
	t         *testing.T
	dataDir   string
	baseURL   string
	bootOut   string
	cancel    context.CancelFunc
	done      chan error
	httpCli   *http.Client
	stopped   bool
	adminTok  string
	accessKey string
	secretKey string
}

func startManagedServer(t *testing.T, dataDir string, dev bool, secretKey string, prevKeys []string, bootstrapAdmin bool) *managedTestServer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()

	var bootBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())

	cfg := server.Config{

		Dev: dev, Storage: snowycfg.StorageConfig{DataDir: dataDir, SQLiteSyncOff: true, TemplateDB: testutil.MustTemplateDBBytes(t), DefaultBucketType: storage.StorageCAS}, HTTP: snowycfg.HTTPConfig{ListenAddr: addr, ShutdownTimeout: 5 * time.Second}, Security: snowycfg.SecurityConfig{SecretKey: secretKey, PreviousSecretKeys: prevKeys, HashingRounds: hash.MinRounds}, Maintenance: snowycfg.MaintenanceConfig{WorkerConcurrency: 2, DisableBackgroundWorkers: true, DisableShutdownBackup: true}, Telemetry: snowycfg.TelemetryConfig{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, BootstrapStderr: &bootBuf,
	}
	if bootstrapAdmin {
		cfg.Security.BootstrapAdminUsername = "admin"
		cfg.Security.BootstrapAdminPassword = "admin-pass-12345"
	}

	srv, err := server.New(ctx, cfg)
	if err != nil {
		cancel()
		_ = ln.Close()
		t.Fatalf("server.New: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- srv.ServeListener(ctx, ln)
	}()

	ms := &managedTestServer{
		t:       t,
		dataDir: dataDir,
		baseURL: "http://" + addr,
		cancel:  cancel,
		done:    done,
		httpCli: &http.Client{Timeout: 15 * time.Second},
	}
	t.Cleanup(func() {
		ms.stop()
	})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := ms.httpCli.Get(ms.baseURL + "/snowy/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ms.bootOut = bootBuf.String()
				return ms
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("server at %s did not become ready in time", ms.baseURL)
	return nil
}

func (ms *managedTestServer) stop() {
	if ms.stopped {
		return
	}
	ms.stopped = true
	ms.httpCli.CloseIdleConnections()
	ms.cancel()
	if err := <-ms.done; err != nil {
		ms.t.Errorf("ServeListener shutdown: %v", err)
	}
}

func (ms *managedTestServer) loginAdmin() {
	ms.t.Helper()
	out, errOut, code := execRootCmd(nil, "login",
		"--addr", ms.baseURL,
		"--username", "admin",
		"--password", "admin-pass-12345",
		"-o", "json",
	)
	if code != 0 {
		ms.t.Fatalf("snowy login exited %d: %s", code, errOut)
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		ms.t.Fatalf("unmarshal login response: %v\n%s", err, out)
	}
	ms.adminTok = resp.Token
}

func (ms *managedTestServer) createAndSaveS3Key(name string) {
	ms.t.Helper()
	out, errOut, code := execRootCmd(nil, "key", "create", name,
		"--addr", ms.baseURL,
		"--token", ms.adminTok,
		"--grants", "inherit",
		"--save",
		"-o", "json",
	)
	if code != 0 {
		ms.t.Fatalf("snowy key create exited %d: %s", code, errOut)
	}
	var resp struct {
		Credential struct {
			AccessKeyID string `json:"access_key_id"`
		} `json:"credential"`
		SecretAccessKey string `json:"secret_access_key"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		ms.t.Fatalf("unmarshal key create: %v\n%s", err, out)
	}
	ms.accessKey = resp.Credential.AccessKeyID
	ms.secretKey = resp.SecretAccessKey
}

func TestEncryptionFlagValidationAndRedaction(t *testing.T) {
	isolateCLITestHome(t)

	key1 := testPersistentKey(0x11)
	key2 := testPersistentKey(0x22)
	missingDataDir := filepath.Join(t.TempDir(), "does-not-exist")

	// 1. Offline rotate-key validation & redaction.
	secretLeak := "top-secret-invalid-master-key-do-not-echo"
	prevLeak := "top-secret-invalid-prev-key-do-not-echo"

	for _, tc := range []struct {
		name      string
		args      []string
		want      string
		mustNotBe string
	}{
		{
			name: "missing master-key",
			args: []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--previous-master-keys", key1},
			want: "--master-key",
		},
		{
			name: "missing previous-master-keys",
			args: []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2},
			want: "--previous-master-keys",
		},
		{
			name:      "invalid master-key redacts value",
			args:      []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", secretLeak, "--previous-master-keys", key1},
			want:      "invalid --master-key",
			mustNotBe: secretLeak,
		},
		{
			name:      "invalid previous-master-keys redacts value",
			args:      []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--previous-master-keys", prevLeak},
			want:      "invalid --previous-master-keys",
			mustNotBe: prevLeak,
		},
		{
			name: "mutually exclusive master-key and master-key-file",
			args: []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--master-key-file", "/tmp/k", "--previous-master-keys", key1},
			want: "cannot be set together",
		},
		{
			name: "invalid output format",
			args: []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--previous-master-keys", key1, "-o", "xml"},
			want: "invalid output format",
		},
		{
			name: "missing database fails closed",
			args: []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--previous-master-keys", key1},
			want: "SQLite database not found",
		},
		{
			name: "mixing offline and addr fails",
			args: []string{"encryption", "rotate", "--offline", "--addr", "http://127.0.0.1:9000", "--data-dir", missingDataDir},
			want: "cannot be used with --offline",
		},
		{
			name: "offline flag without --offline fails",
			args: []string{"encryption", "rotate", "--data-dir", missingDataDir},
			want: "requires --offline",
		},
	} {
		t.Run("rotate-key/"+tc.name, func(t *testing.T) {
			_, errOut, code := execRootCmd(nil, tc.args...)
			if code == 0 || !strings.Contains(errOut, tc.want) {
				t.Fatalf("execRootCmd(%v) = (%d, %q), want substring %q", tc.args, code, errOut, tc.want)
			}
			if tc.mustNotBe != "" && strings.Contains(errOut, tc.mustNotBe) {
				t.Fatalf("error output leaked secret material %q: %q", tc.mustNotBe, errOut)
			}
		})
	}
	if _, err := os.Stat(missingDataDir); !os.IsNotExist(err) {
		t.Fatalf("rotate-key must not create missing data-dir %s", missingDataDir)
	}

	// Verify flag > env > _FILE precedence for rotate-key config resolution.
	secretDir := t.TempDir()
	keyFile := filepath.Join(secretDir, "cur.key")
	prevFile := filepath.Join(secretDir, "prev.keys")
	if err := os.WriteFile(keyFile, []byte("  "+key2+"\n"), 0o600); err != nil {
		t.Fatalf("write keyFile: %v", err)
	}
	if err := os.WriteFile(prevFile, []byte(" "+key1+"\n"), 0o600); err != nil {
		t.Fatalf("write prevFile: %v", err)
	}
	root := NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	rkCmd, _, err := root.Find([]string{"encryption", "rotate"})
	if err != nil {
		t.Fatalf("Find(encryption rotate): %v", err)
	}
	if err := rkCmd.Flags().Parse([]string{"--offline", "--output", "json"}); err != nil {
		t.Fatalf("Parse encryption rotate flags: %v", err)
	}
	envMap := map[string]string{
		"SNOWY_SERVER_DB_DIR":                    filepath.Join(secretDir, "custom-db"),
		"SNOWY_SERVER_MASTER_KEY_FILE":           keyFile,
		"SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE": prevFile,
		"SNOWY_OUTPUT":                           "yaml",
	}
	rkCfg, err := ResolveRotateKeyConfigFromFlags(rkCmd.Flags(), func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("ResolveRotateKeyConfigFromFlags: %v", err)
	}
	if rkCfg.SecretKey != key2 || len(rkCfg.PreviousSecretKeys) != 1 || rkCfg.PreviousSecretKeys[0] != key1 ||
		rkCfg.Output != OutputJSON || rkCfg.Dirs.DBDir != filepath.Join(secretDir, "custom-db") {
		t.Fatalf("unexpected RotateKeyConfig: %+v", rkCfg)
	}

	// Symmetric --master-key-file and --previous-master-keys-file CLI flags.
	root2 := NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	rkCmd2, _, err := root2.Find([]string{"encryption", "rotate"})
	if err != nil {
		t.Fatalf("Find(encryption rotate): %v", err)
	}
	if err := rkCmd2.Flags().Parse([]string{"--offline", "--master-key-file", keyFile, "--previous-master-keys-file", prevFile}); err != nil {
		t.Fatalf("Parse encryption rotate file flags: %v", err)
	}
	rkCfg2, err := ResolveRotateKeyConfigFromFlags(rkCmd2.Flags(), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("ResolveRotateKeyConfigFromFlags(file flags): %v", err)
	}
	if rkCfg2.SecretKey != key2 || len(rkCfg2.PreviousSecretKeys) != 1 || rkCfg2.PreviousSecretKeys[0] != key1 {
		t.Fatalf("unexpected RotateKeyConfig from file flags: %+v", rkCfg2)
	}

	// Legacy SNOWY_SERVER_SECRET_KEY_FILE env var fails fast with rename error.
	if _, err := ResolveRotateKeyConfigFromFlags(rkCmd2.Flags(), func(k string) (string, bool) {
		if k == "SNOWY_SERVER_SECRET_KEY_FILE" {
			return keyFile, true
		}
		return "", false
	}); err == nil || !strings.Contains(err.Error(), "SNOWY_SERVER_MASTER_KEY_FILE") {
		t.Fatalf("expected legacy env rename error on rotate-key, got: %v", err)
	}

	// 2. SSE-C key file parser (raw 32 bytes & base64 + newline) and Clear().
	rawKey, b64Key, wantMD5 := testCustomerKeyMaterial(0x41)
	rawFile := filepath.Join(secretDir, "ssec-raw.bin")
	b64File := filepath.Join(secretDir, "ssec-b64.txt")
	badFile := filepath.Join(secretDir, "ssec-bad.txt")
	if err := os.WriteFile(rawFile, rawKey, 0o600); err != nil {
		t.Fatalf("write rawFile: %v", err)
	}
	if err := os.WriteFile(b64File, []byte("  "+b64Key+"\n"), 0o600); err != nil {
		t.Fatalf("write b64File: %v", err)
	}
	if err := os.WriteFile(badFile, []byte("not-a-32-byte-secret-content"), 0o600); err != nil {
		t.Fatalf("write badFile: %v", err)
	}

	kRaw, err := loadSSECKeyFile("--sse-c-key-file", rawFile)
	if err != nil {
		t.Fatalf("loadSSECKeyFile(raw): %v", err)
	}
	if kRaw.keyMD5 != wantMD5 || kRaw.Base64() != b64Key {
		t.Fatalf("raw key mismatch: md5=%q want=%q", kRaw.keyMD5, wantMD5)
	}
	kB64, err := loadSSECKeyFile("--sse-c-key-file", b64File)
	if err != nil {
		t.Fatalf("loadSSECKeyFile(b64): %v", err)
	}
	if kB64.keyMD5 != wantMD5 || kB64.Base64() != b64Key {
		t.Fatalf("b64 key mismatch: md5=%q want=%q", kB64.keyMD5, wantMD5)
	}
	rawRef := kRaw.raw
	kRaw.Clear()
	for i, b := range rawRef {
		if b != 0 {
			t.Fatalf("Clear() did not zero byte %d", i)
		}
	}
	kB64.Clear()

	if _, err := loadSSECKeyFile("--sse-c-key-file", badFile); err == nil || strings.Contains(err.Error(), "not-a-32-byte-secret-content") {
		t.Fatalf("badFile err = %v (must fail without leaking content)", err)
	}

	// 3. `snowy s3 cp` and `snowy s3 stat` SSE flag validation & redaction.
	localFile := filepath.Join(secretDir, "payload.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}
	ssecLeak := "super-secret-bad-customer-key-value"
	for _, tc := range []struct {
		name      string
		args      []string
		want      string
		mustNotBe string
	}{
		{
			name: "cp invalid sse aws:kms",
			args: []string{"s3", "cp", "--sse", "aws:kms", localFile, "s3://bkt/a"},
			want: "only AES256 is supported",
		},
		{
			name: "cp sse on download",
			args: []string{"s3", "cp", "--sse", "AES256", "s3://bkt/a", localFile},
			want: "--sse requires an s3:// destination URI",
		},
		{
			name: "cp sse and sse-c-key mutually exclusive",
			args: []string{"s3", "cp", "--sse", "AES256", "--sse-c-key", b64Key, localFile, "s3://bkt/a"},
			want: "cannot be combined",
		},
		{
			name: "cp sse and sse-c-key-file mutually exclusive",
			args: []string{"s3", "cp", "--sse", "AES256", "--sse-c-key-file", rawFile, localFile, "s3://bkt/a"},
			want: "cannot be combined",
		},
		{
			name: "cp sse-c-key and sse-c-key-file mutually exclusive",
			args: []string{"s3", "cp", "--sse-c-key", b64Key, "--sse-c-key-file", rawFile, localFile, "s3://bkt/a"},
			want: "mutually exclusive",
		},
		{
			name: "cp sse-c-copy-source-key on upload rejected",
			args: []string{"s3", "cp", "--sse-c-copy-source-key", b64Key, localFile, "s3://bkt/a"},
			want: "require both source and destination to be s3:// URIs",
		},
		{
			name: "cp sse-c-copy-source-key and file mutually exclusive",
			args: []string{"s3", "cp", "--sse-c-copy-source-key", b64Key, "--sse-c-copy-source-key-file", rawFile, "s3://bkt/a", "s3://bkt/b"},
			want: "mutually exclusive",
		},
		{
			name:      "cp invalid sse-c-key redacts value",
			args:      []string{"s3", "cp", "--sse-c-key", ssecLeak, localFile, "s3://bkt/a"},
			want:      "invalid --sse-c-key",
			mustNotBe: ssecLeak,
		},
		{
			name: "stat sse-c-key and file mutually exclusive",
			args: []string{"s3", "stat", "--sse-c-key", b64Key, "--sse-c-key-file", rawFile, "s3://bkt/a"},
			want: "mutually exclusive",
		},
		{
			name:      "stat invalid sse-c-key redacts value",
			args:      []string{"s3", "stat", "--sse-c-key", ssecLeak, "s3://bkt/a"},
			want:      "invalid --sse-c-key",
			mustNotBe: ssecLeak,
		},
		{
			name: "bucket encryption delete non-TTY without -y",
			args: []string{"bucket", "encryption", "delete", "bkt"},
			want: "-y",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, errOut, code := execRootCmd(nil, tc.args...)
			if code == 0 || !strings.Contains(errOut, tc.want) {
				t.Fatalf("execRootCmd(%v) = (%d, %q), want substring %q", tc.args, code, errOut, tc.want)
			}
			if tc.mustNotBe != "" && strings.Contains(errOut, tc.mustNotBe) {
				t.Fatalf("error output leaked secret material %q: %q", tc.mustNotBe, errOut)
			}
		})
	}

	// 4. Verify --sse completion on `s3 cp`.
	cpCmd, _, err := root.Find([]string{"s3", "cp"})
	if err != nil {
		t.Fatalf("Find(s3 cp): %v", err)
	}
	fn, ok := cpCmd.GetFlagCompletionFunc("sse")
	if !ok {
		t.Fatal("s3 cp missing flag completion for --sse")
	}
	comps, dir := fn(cpCmd, nil, "")
	if dir != cobra.ShellCompDirectiveNoFileComp || strings.Join(comps, ",") != "AES256" {
		t.Fatalf("--sse completion = (%v, %v), want ([AES256], NoFileComp)", comps, dir)
	}

	// 5. Verify writeS3StatTable escapes control characters and omits empty SSE fields.
	var tbl bytes.Buffer
	tblCmd := &cobra.Command{}
	tblCmd.SetOut(&tbl)
	if err := writeS3StatTable(tblCmd, s3StatResult{
		Bucket:       "bkt",
		Key:          "plain.txt",
		Size:         12,
		ETag:         "abc",
		ContentType:  "text/plain",
		LastModified: "2026-12-08T00:00:00Z",
	}); err != nil {
		t.Fatalf("writeS3StatTable plain: %v", err)
	}
	if strings.Contains(tbl.String(), "SSE") {
		t.Fatalf("plain stat table should omit empty SSE fields:\n%s", tbl.String())
	}

	tbl.Reset()
	if err := writeS3StatTable(tblCmd, s3StatResult{
		Bucket:               "bkt",
		Key:                  "ssec.txt",
		Size:                 12,
		ETag:                 "abc",
		ContentType:          "text/plain",
		LastModified:         "2026-12-08T00:00:00Z",
		SSECustomerAlgorithm: "AES256\x1b[31m",
		SSECustomerKeyMD5:    "md5\nval",
	}); err != nil {
		t.Fatalf("writeS3StatTable ssec: %v", err)
	}
	if !strings.Contains(tbl.String(), `AES256\x1b[31m`) || !strings.Contains(tbl.String(), `md5\nval`) {
		t.Fatalf("stat table did not escape control characters:\n%s", tbl.String())
	}
}

func TestOfflineRotateKeyEndToEnd(t *testing.T) {
	isolateCLITestHome(t)

	dataDir := filepath.Join(t.TempDir(), "data")
	key1 := testPersistentKey(0x31)
	key2 := strings.Repeat("42", 32) // bare 64-char hex key
	wrongKey := testPersistentKey(0x99)

	// 1. Boot persistent server with key1, upload an SSE-S3 object, and create an S3 key.
	srv1 := startManagedServer(t, dataDir, false, key1, nil, true)
	srv1.loginAdmin()
	srv1.createAndSaveS3Key("rot-key")

	t.Setenv("SNOWY_ADDR", srv1.baseURL)
	t.Setenv("SNOWY_TOKEN", srv1.adminTok)
	t.Setenv("SNOWY_ACCESS_KEY_ID", srv1.accessKey)
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", srv1.secretKey)

	if _, errOut, code := execRootCmd(nil, "bucket", "create", "vault", "--type", "cas"); code != 0 {
		t.Fatalf("bucket create vault exited %d: %s", code, errOut)
	}
	payload := "confidential-payload-rotated-offline"
	if _, errOut, code := execRootCmd(strings.NewReader(payload), "s3", "cp", "--sse", "AES256", "-", "s3://vault/secret.txt"); code != 0 {
		t.Fatalf("s3 cp --sse AES256 exited %d: %s", code, errOut)
	}

	// 2. While server is running, offline `snowy encryption rotate --offline` MUST fail fast on snowy.lock!
	_, errOut, code := execRootCmd(nil, "encryption", "rotate", "--offline", "--data-dir", dataDir, "--master-key", key2, "--previous-master-keys", key1)
	if code != ExitConflict || !strings.Contains(strings.ToLower(errOut), "locked") {
		t.Fatalf("encryption rotate --offline while server running = (%d, %q), want lock error (exit 5)", code, errOut)
	}

	// 3. Stop server cleanly.
	srv1.stop()

	// 4. Wrong previous key fails cleanly without leaking keys.
	_, errOut, code = execRootCmd(nil, "encryption", "rotate", "--offline", "--data-dir", dataDir, "--master-key", key2, "--previous-master-keys", wrongKey)
	if code == 0 || !strings.Contains(errOut, "unable to decrypt") {
		t.Fatalf("encryption rotate --offline with wrong previous key = (%d, %q), want decrypt error", code, errOut)
	}
	if strings.Contains(errOut, key2) || strings.Contains(errOut, wrongKey) {
		t.Fatalf("encryption rotate --offline error leaked key material: %q", errOut)
	}

	// 5. Offline rotate key1 -> key2 (-o json).
	out, errOut, code := execRootCmd(nil, "encryption", "rotate", "--offline", "--data-dir", dataDir, "--master-key", key2, "--previous-master-keys", key1, "-o", "json")
	if code != 0 {
		t.Fatalf("offline encryption rotate exited %d: %s", code, errOut)
	}
	var rotRes encryptionRotateResult
	if err := json.Unmarshal([]byte(out), &rotRes); err != nil {
		t.Fatalf("unmarshal encryption rotate json: %v\n%s", err, out)
	}
	if rotRes.RewrappedBlobs < 1 || rotRes.RewrappedCredentials < 1 || rotRes.SkippedCurrent != 0 {
		t.Fatalf("unexpected first offline rotate result: %+v", rotRes)
	}

	// 6. Second run is idempotent (-o yaml and table).
	out, errOut, code = execRootCmd(nil, "encryption", "rotate", "--offline", "--data-dir", dataDir, "--master-key", key2, "--previous-master-keys", key1, "-o", "yaml")
	if code != 0 {
		t.Fatalf("second encryption rotate yaml exited %d: %s", code, errOut)
	}
	var yamlRes encryptionRotateResult
	if err := yaml.Unmarshal([]byte(out), &yamlRes); err != nil {
		t.Fatalf("unmarshal encryption rotate yaml: %v\n%s", err, out)
	}
	if yamlRes.RewrappedBlobs != 0 || yamlRes.RewrappedCredentials != 0 || yamlRes.SkippedCurrent < 2 {
		t.Fatalf("unexpected second offline rotate yaml result: %+v", yamlRes)
	}
	if !strings.Contains(out, "rewrapped_blobs: 0") || !strings.Contains(out, "rewrapped_credentials: 0") || !strings.Contains(out, "skipped_current:") {
		t.Fatalf("expected snake_case YAML keys, got:\n%s", out)
	}

	out, errOut, code = execRootCmd(nil, "encryption", "rotate", "--offline", "--data-dir", dataDir, "--master-key", key2, "--previous-master-keys", key1)
	if code != 0 {
		t.Fatalf("third encryption rotate table exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "REWRAPPED_BLOBS") || !strings.Contains(out, "REWRAPPED_CREDENTIALS") || !strings.Contains(out, "SKIPPED_CURRENT") {
		t.Fatalf("unexpected table output:\n%s", out)
	}

	// 7. Reboot server with ONLY key2 (no previous-secret-keys!) and verify BOTH S3 key and SSE-S3 object work!
	srv2 := startManagedServer(t, dataDir, false, key2, nil, false)
	t.Setenv("SNOWY_ADDR", srv2.baseURL)

	out, errOut, code = execRootCmd(nil, "s3", "cp", "s3://vault/secret.txt", "-")
	if code != 0 {
		t.Fatalf("download SSE-S3 object after offline rotation exited %d: %s", code, errOut)
	}
	if out != payload {
		t.Fatalf("downloaded payload = %q, want %q", out, payload)
	}

	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://vault/secret.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat after offline rotation exited %d: %s", code, errOut)
	}
	var st s3StatResult
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("unmarshal stat: %v", err)
	}
	if st.SSEAlgorithm != "AES256" {
		t.Fatalf("stat SSEAlgorithm = %q, want AES256", st.SSEAlgorithm)
	}
}

func TestOnlineEncryptionRotateAndBucketEncryptionEndToEnd(t *testing.T) {
	isolateCLITestHome(t)

	dataDir := filepath.Join(t.TempDir(), "data")
	key1 := testPersistentKey(0x51)
	key2 := testPersistentKey(0x62)

	srv1 := startManagedServer(t, dataDir, false, key1, nil, true)
	srv1.loginAdmin()
	srv1.createAndSaveS3Key("online-rot")

	t.Setenv("SNOWY_ADDR", srv1.baseURL)
	t.Setenv("SNOWY_TOKEN", srv1.adminTok)
	t.Setenv("SNOWY_ACCESS_KEY_ID", srv1.accessKey)
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", srv1.secretKey)

	if _, errOut, code := execRootCmd(nil, "bucket", "create", "vault", "--type", "cas"); code != 0 {
		t.Fatalf("bucket create vault exited %d: %s", code, errOut)
	}
	if _, errOut, code := execRootCmd(nil, "bucket", "create", "ft-bkt", "--type", "filetree"); code != 0 {
		t.Fatalf("bucket create ft-bkt exited %d: %s", code, errOut)
	}

	// 1. bucket encryption get on unconfigured bucket -> 404 Not Found (exit 4).
	_, errOut, code := execRootCmd(nil, "bucket", "encryption", "get", "vault")
	if code != ExitNotFound || !strings.Contains(strings.ToLower(errOut), "not found") {
		t.Fatalf("bucket encryption get unset = (%d, %q), want exit 4 not found", code, errOut)
	}

	// 2. bucket encryption enable on filetree -> 409 Conflict (exit 5).
	_, errOut, code = execRootCmd(nil, "bucket", "encryption", "enable", "ft-bkt")
	if code != ExitConflict {
		t.Fatalf("bucket encryption enable filetree = (%d, %q), want exit 5", code, errOut)
	}
	if strings.Count(strings.TrimSpace(errOut), "\n") != 0 {
		t.Fatalf("expected single-line error for filetree bucket encryption, got %q", errOut)
	}

	// 3. bucket encryption enable & get across table / json / yaml.
	out, errOut, code := execRootCmd(nil, "bucket", "encryption", "enable", "vault")
	if code != 0 {
		t.Fatalf("bucket encryption enable vault exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "BUCKET") || !strings.Contains(out, "vault") || !strings.Contains(out, "AES256") {
		t.Fatalf("unexpected bucket encryption enable table:\n%s", out)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "encryption", "get", "vault", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket encryption get json exited %d: %s", code, errOut)
	}
	var bktEnc apiBucketEncryption
	if err := json.Unmarshal([]byte(out), &bktEnc); err != nil {
		t.Fatalf("unmarshal bucket encryption json: %v", err)
	}
	if bktEnc.Bucket != "vault" || bktEnc.SSEAlgorithm != "AES256" {
		t.Fatalf("unexpected bucket encryption json: %+v", bktEnc)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "encryption", "get", "vault", "-o", "yaml")
	if code != 0 {
		t.Fatalf("bucket encryption get yaml exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "bucket: vault") || !strings.Contains(out, "sse_algorithm: AES256") {
		t.Fatalf("unexpected bucket encryption yaml:\n%s", out)
	}

	// Upload object with NO --sse flag: bucket default encryption encrypts it automatically!
	defaultPayload := "encrypted-by-bucket-default"
	if _, errOut, code := execRootCmd(strings.NewReader(defaultPayload), "s3", "cp", "-", "s3://vault/auto.txt"); code != 0 {
		t.Fatalf("s3 cp auto.txt exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://vault/auto.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat auto.txt exited %d: %s", code, errOut)
	}
	var autoStat s3StatResult
	if err := json.Unmarshal([]byte(out), &autoStat); err != nil {
		t.Fatalf("unmarshal autoStat: %v", err)
	}
	if autoStat.SSEAlgorithm != "AES256" {
		t.Fatalf("expected bucket default SSEAlgorithm=AES256, got %+v", autoStat)
	}

	// Disable bucket encryption configuration (also aliased as delete/rm).
	out, errOut, code = execRootCmd(nil, "bucket", "encryption", "disable", "vault", "-y", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket encryption disable -y exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, `"bucket": "vault"`) || !strings.Contains(out, `"disabled": true`) {
		t.Fatalf("unexpected bucket encryption disable json:\n%s", out)
	}
	_, errOut, code = execRootCmd(nil, "bucket", "encryption", "get", "vault")
	if code != ExitNotFound || !strings.Contains(strings.ToLower(errOut), "not found") {
		t.Fatalf("expected 404 after disable, got (%d, %q)", code, errOut)
	}

	// 4. Restart server with key2 + previous key1 and run online `snowy encryption rotate`.
	srv1.stop()
	srv2 := startManagedServer(t, dataDir, false, key2, []string{key1}, false)
	t.Setenv("SNOWY_ADDR", srv2.baseURL)

	out, errOut, code = execRootCmd(nil, "encryption", "rotate", "-o", "json")
	if code != 0 {
		t.Fatalf("online encryption rotate json exited %d: %s", code, errOut)
	}
	var onlineRes encryptionRotateResult
	if err := json.Unmarshal([]byte(out), &onlineRes); err != nil {
		t.Fatalf("unmarshal online rotate json: %v\n%s", err, out)
	}
	if onlineRes.RewrappedBlobs < 1 || onlineRes.RewrappedCredentials < 1 || onlineRes.SkippedCurrent != 0 {
		t.Fatalf("unexpected online rotate result: %+v", onlineRes)
	}

	// Second online rotate is idempotent (table + yaml).
	out, errOut, code = execRootCmd(nil, "encryption", "rotate")
	if code != 0 {
		t.Fatalf("online encryption rotate table exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "REWRAPPED_BLOBS") || !strings.Contains(out, "REWRAPPED_CREDENTIALS") || !strings.Contains(out, "SKIPPED_CURRENT") {
		t.Fatalf("unexpected online rotate table:\n%s", out)
	}
	out, errOut, code = execRootCmd(nil, "encryption", "rotate", "-o", "yaml")
	if code != 0 {
		t.Fatalf("online encryption rotate yaml exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "rewrapped_blobs: 0") || !strings.Contains(out, "rewrapped_credentials: 0") {
		t.Fatalf("unexpected online rotate yaml:\n%s", out)
	}

	// 5. Restart server with ONLY key2 (no previous keys) and verify credential + object work!
	srv2.stop()
	srv3 := startManagedServer(t, dataDir, false, key2, nil, false)
	t.Setenv("SNOWY_ADDR", srv3.baseURL)

	out, errOut, code = execRootCmd(nil, "s3", "cp", "s3://vault/auto.txt", "-")
	if code != 0 {
		t.Fatalf("download after online rotation exited %d: %s", code, errOut)
	}
	if out != defaultPayload {
		t.Fatalf("downloaded payload = %q, want %q", out, defaultPayload)
	}
}

func TestS3CpAndStatSSEEndToEnd(t *testing.T) {
	isolateCLITestHome(t)

	dataDir := filepath.Join(t.TempDir(), "data")
	// Use --dev so plaintext HTTP SSE-C requests are permitted in local test.
	srv := startManagedServer(t, dataDir, true, testPersistentKey(0x71), nil, true)
	srv.loginAdmin()
	srv.createAndSaveS3Key("s3-sse")

	t.Setenv("SNOWY_ADDR", srv.baseURL)
	t.Setenv("SNOWY_TOKEN", srv.adminTok)
	t.Setenv("SNOWY_ACCESS_KEY_ID", srv.accessKey)
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", srv.secretKey)

	if _, errOut, code := execRootCmd(nil, "bucket", "create", "enc", "--type", "cas"); code != 0 {
		t.Fatalf("bucket create enc exited %d: %s", code, errOut)
	}

	work := t.TempDir()
	localPath := filepath.Join(work, "hello.bin")
	payload := "hello-sse-world-0123456789"
	if err := os.WriteFile(localPath, []byte(payload), 0o600); err != nil {
		t.Fatalf("write localPath: %v", err)
	}

	rawKey1, b64Key1, md5Key1 := testCustomerKeyMaterial(0x10)
	rawKey2, b64Key2, md5Key2 := testCustomerKeyMaterial(0x80)
	rawKeyFile1 := filepath.Join(work, "key1.raw")
	b64KeyFile1 := filepath.Join(work, "key1.b64")
	rawKeyFile2 := filepath.Join(work, "key2.raw")
	if err := os.WriteFile(rawKeyFile1, rawKey1, 0o600); err != nil {
		t.Fatalf("write rawKeyFile1: %v", err)
	}
	if err := os.WriteFile(b64KeyFile1, []byte(b64Key1+"\n"), 0o600); err != nil {
		t.Fatalf("write b64KeyFile1: %v", err)
	}
	if err := os.WriteFile(rawKeyFile2, rawKey2, 0o600); err != nil {
		t.Fatalf("write rawKeyFile2: %v", err)
	}

	// 1. SSE-S3 upload, stat (table/json/yaml), and download.
	if _, errOut, code := execRootCmd(nil, "s3", "cp", "--sse", "AES256", localPath, "s3://enc/sses3.bin"); code != 0 {
		t.Fatalf("s3 cp --sse AES256 exited %d: %s", code, errOut)
	}
	out, errOut, code := execRootCmd(nil, "s3", "stat", "s3://enc/sses3.bin")
	if code != 0 {
		t.Fatalf("s3 stat sses3 table exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "SSE_ALGORITHM") || !strings.Contains(out, "AES256") || strings.Contains(out, "SSE_CUSTOMER") {
		t.Fatalf("unexpected sses3 stat table:\n%s", out)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://enc/sses3.bin", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat sses3 json exited %d: %s", code, errOut)
	}
	var stS3 s3StatResult
	if err := json.Unmarshal([]byte(out), &stS3); err != nil {
		t.Fatalf("unmarshal sses3 stat: %v", err)
	}
	if stS3.SSEAlgorithm != "AES256" || stS3.SSECustomerAlgorithm != "" || stS3.SSECustomerKeyMD5 != "" {
		t.Fatalf("unexpected sses3 stat json: %+v", stS3)
	}

	// 2. SSE-C upload via raw key file, stat (missing key / wrong key / b64 file / inline key), and download (file & stdout & recursive).
	if _, errOut, code := execRootCmd(nil, "s3", "cp", "--sse-c-key-file", rawKeyFile1, localPath, "s3://enc/dir/ssec.bin"); code != 0 {
		t.Fatalf("s3 cp --sse-c-key-file exited %d: %s", code, errOut)
	}
	if _, _, code := execRootCmd(nil, "s3", "stat", "s3://enc/dir/ssec.bin"); code == 0 {
		t.Fatal("expected s3 stat without SSE-C key to fail")
	}
	if _, _, code := execRootCmd(nil, "s3", "stat", "--sse-c-key", b64Key2, "s3://enc/dir/ssec.bin"); code == 0 {
		t.Fatal("expected s3 stat with wrong SSE-C key to fail")
	}

	out, errOut, code = execRootCmd(nil, "s3", "stat", "--sse-c-key-file", b64KeyFile1, "s3://enc/dir/ssec.bin", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat --sse-c-key-file json exited %d: %s", code, errOut)
	}
	var stC s3StatResult
	if err := json.Unmarshal([]byte(out), &stC); err != nil {
		t.Fatalf("unmarshal ssec stat: %v", err)
	}
	if stC.SSEAlgorithm != "" || stC.SSECustomerAlgorithm != "AES256" || stC.SSECustomerKeyMD5 != md5Key1 {
		t.Fatalf("unexpected ssec stat json: %+v (want md5=%q)", stC, md5Key1)
	}

	out, errOut, code = execRootCmd(nil, "s3", "stat", "--sse-c-key", b64Key1, "s3://enc/dir/ssec.bin")
	if code != 0 {
		t.Fatalf("s3 stat --sse-c-key table exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "SSE_CUSTOMER_ALGORITHM") || !strings.Contains(out, "SSE_CUSTOMER_KEY_MD5") || !strings.Contains(out, md5Key1) {
		t.Fatalf("unexpected ssec stat table:\n%s", out)
	}

	out, errOut, code = execRootCmd(nil, "s3", "stat", "--sse-c-key-file", rawKeyFile1, "s3://enc/dir/ssec.bin", "-o", "yaml")
	if code != 0 {
		t.Fatalf("s3 stat --sse-c-key-file yaml exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "sse_customer_algorithm: AES256") || !strings.Contains(out, "sse_customer_key_md5: "+md5Key1) {
		t.Fatalf("unexpected ssec stat yaml:\n%s", out)
	}

	dlPath := filepath.Join(work, "downloaded.bin")
	if _, errOut, code := execRootCmd(nil, "s3", "cp", "--sse-c-key-file", rawKeyFile1, "s3://enc/dir/ssec.bin", dlPath); code != 0 {
		t.Fatalf("s3 cp download --sse-c-key-file exited %d: %s", code, errOut)
	}
	gotBytes, err := os.ReadFile(dlPath)
	if err != nil || string(gotBytes) != payload {
		t.Fatalf("downloaded file = (%q, %v), want %q", string(gotBytes), err, payload)
	}

	out, errOut, code = execRootCmd(nil, "s3", "cp", "--sse-c-key", b64Key1, "s3://enc/dir/ssec.bin", "-")
	if code != 0 || out != payload {
		t.Fatalf("s3 cp stdout --sse-c-key = (%d, %q, %q), want %q", code, out, errOut, payload)
	}

	recDir := filepath.Join(work, "rec-dl")
	if _, errOut, code := execRootCmd(nil, "s3", "cp", "-r", "--sse-c-key-file", rawKeyFile1, "s3://enc/dir/", recDir); code != 0 {
		t.Fatalf("s3 cp -r download --sse-c-key-file exited %d: %s", code, errOut)
	}
	gotRec, err := os.ReadFile(filepath.Join(recDir, "ssec.bin"))
	if err != nil || string(gotRec) != payload {
		t.Fatalf("recursive downloaded file = (%q, %v), want %q", string(gotRec), err, payload)
	}

	// 3. S3-to-S3 CopyObject: SSE-C (key1) -> SSE-C (key2), and SSE-C (key1) -> SSE-S3.
	if _, errOut, code := execRootCmd(nil, "s3", "cp",
		"--sse-c-copy-source-key-file", rawKeyFile1,
		"--sse-c-key-file", rawKeyFile2,
		"s3://enc/dir/ssec.bin", "s3://enc/ssec-rekeyed.bin",
	); code != 0 {
		t.Fatalf("s3 cp SSE-C->SSE-C exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "--sse-c-key-file", rawKeyFile2, "s3://enc/ssec-rekeyed.bin", "-o", "json")
	if code != 0 {
		t.Fatalf("stat rekeyed exited %d: %s", code, errOut)
	}
	var stRekeyed s3StatResult
	if err := json.Unmarshal([]byte(out), &stRekeyed); err != nil {
		t.Fatalf("unmarshal rekeyed stat: %v", err)
	}
	if stRekeyed.SSECustomerKeyMD5 != md5Key2 {
		t.Fatalf("rekeyed md5 = %q, want %q", stRekeyed.SSECustomerKeyMD5, md5Key2)
	}
	out, errOut, code = execRootCmd(nil, "s3", "cp", "--sse-c-key", b64Key2, "s3://enc/ssec-rekeyed.bin", "-")
	if code != 0 || out != payload {
		t.Fatalf("download rekeyed = (%d, %q, %q), want %q", code, out, errOut, payload)
	}

	if _, errOut, code := execRootCmd(nil, "s3", "cp",
		"--sse-c-copy-source-key", b64Key1,
		"--sse", "AES256",
		"s3://enc/dir/ssec.bin", "s3://enc/ssec-to-sses3.bin",
	); code != 0 {
		t.Fatalf("s3 cp SSE-C->SSE-S3 exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "cp", "s3://enc/ssec-to-sses3.bin", "-")
	if code != 0 || out != payload {
		t.Fatalf("download ssec-to-sses3 = (%d, %q, %q), want %q", code, out, errOut, payload)
	}

	// 4. Stdin `-` multipart SSE-C upload (5 MiB + 256 bytes -> 2 real S3 parts)
	// and verify `s3 stat --sse-c-key-file` probes HeadObject(PartNumber: 1) with customer key!
	mpuData := bytes.Repeat([]byte("ABCDEFGH"), (5*1024*1024+256)/8)
	if _, errOut, code := execRootCmd(bytes.NewReader(mpuData), "s3", "cp", "--sse-c-key-file", rawKeyFile1, "-", "s3://enc/ssec-mpu.bin"); code != 0 {
		t.Fatalf("s3 cp stdin multipart SSE-C exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "--sse-c-key-file", rawKeyFile1, "s3://enc/ssec-mpu.bin", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat stdin multipart SSE-C exited %d: %s", code, errOut)
	}
	var mpuStat s3StatResult
	if err := json.Unmarshal([]byte(out), &mpuStat); err != nil {
		t.Fatalf("unmarshal mpuStat: %v", err)
	}
	if mpuStat.PartsCount != 2 || mpuStat.SSECustomerAlgorithm != "AES256" || mpuStat.SSECustomerKeyMD5 != md5Key1 || mpuStat.Size != int64(len(mpuData)) {
		t.Fatalf("unexpected mpuStat: %+v", mpuStat)
	}

	mpuDlPath := filepath.Join(work, "ssec-mpu-dl.bin")
	if _, errOut, code := execRootCmd(nil, "s3", "cp", "--sse-c-key-file", rawKeyFile1, "s3://enc/ssec-mpu.bin", mpuDlPath); code != 0 {
		t.Fatalf("download ssec-mpu exited %d: %s", code, errOut)
	}
	gotMPU, err := os.ReadFile(mpuDlPath)
	if err != nil || !bytes.Equal(gotMPU, mpuData) {
		t.Fatalf("downloaded multipart SSE-C mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotMPU), len(mpuData))
	}
}

func TestOfflineRotateKeyPropagatesTightenPermissionsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TightenFileIfExists symlink/mode enforcement is Unix-only")
	}
	isolateCLITestHome(t)

	// 1. Direct helper check with symlink WAL sidecar.
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "snowy.sqlite")
	if err := os.WriteFile(dbFile, []byte("db"), 0o600); err != nil {
		t.Fatalf("write dbFile: %v", err)
	}
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("wal"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, dbFile+"-wal"); err != nil {
		t.Fatalf("symlink -wal: %v", err)
	}
	if err := tightenOfflineSQLiteSidecars(dbFile); err == nil || !strings.Contains(err.Error(), "refusing to modify symlink") {
		t.Fatalf("tightenOfflineSQLiteSidecars(symlink -wal) = %v, want symlink refusal error", err)
	}

	// 2. End-to-end `snowy rotate-key` must fail non-zero in pre-flight when SQLite DB is a symlink
	// AND must leave the target DB completely UNMODIFIED (Finding #2).
	key1 := testPersistentKey(0x61)
	key2 := testPersistentKey(0x62)
	srcDataDir := filepath.Join(t.TempDir(), "src-data")
	ms := startManagedServer(t, srcDataDir, false, key1, nil, true)
	ms.loginAdmin()
	if _, errOut, code := execRootCmd(nil, "key", "create", "sym-key", "--grants", "inherit", "--save"); code != 0 {
		t.Fatalf("key create failed (%d): %s", code, errOut)
	}
	ms.stop()

	srcDBPath := filepath.Join(srcDataDir, "db", "snowy.sqlite")
	beforeBytes, err := os.ReadFile(srcDBPath)
	if err != nil {
		t.Fatalf("read src DB before symlink rotate-key: %v", err)
	}

	symlinkDataDir := filepath.Join(t.TempDir(), "sym-data")
	symlinkDBDir := filepath.Join(symlinkDataDir, "db")
	if err := os.MkdirAll(symlinkDBDir, 0o700); err != nil {
		t.Fatalf("mkdir symlinkDBDir: %v", err)
	}
	if err := os.Symlink(srcDBPath, filepath.Join(symlinkDBDir, "snowy.sqlite")); err != nil {
		t.Fatalf("symlink snowy.sqlite: %v", err)
	}

	_, errOut, code := execRootCmd(nil,
		"encryption", "rotate", "--offline",
		"--data-dir", symlinkDataDir,
		"--master-key", key2,
		"--previous-master-keys", key1,
	)
	if code == 0 || !strings.Contains(errOut, "refusing to modify symlink") {
		t.Fatalf("encryption rotate --offline on symlink DB = (%d, %q), want non-zero with symlink refusal", code, errOut)
	}

	afterBytes, err := os.ReadFile(srcDBPath)
	if err != nil {
		t.Fatalf("read src DB after symlink encryption rotate: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("symlink pre-flight failure modified target SQLite database bytes!")
	}

	// 3. Copy-paste guard: --master-key matching --previous-master-keys must fail validation.
	_, errOut, code = execRootCmd(nil,
		"encryption", "rotate", "--offline",
		"--data-dir", srcDataDir,
		"--master-key", key1,
		"--previous-master-keys", key1,
	)
	if code == 0 || !strings.Contains(errOut, "must differ") {
		t.Fatalf("encryption rotate --offline duplicate key = (%d, %q), want non-zero error", code, errOut)
	}

	// 4. --dry-run counts rotatable credentials without mutating SQLite bytes OR file permissions.
	if err := os.Chmod(srcDBPath, 0o644); err != nil {
		t.Fatalf("chmod srcDBPath 0644: %v", err)
	}
	dryOut, errOut, code := execRootCmd(nil,
		"encryption", "rotate", "--offline",
		"--data-dir", srcDataDir,
		"--master-key", key2,
		"--previous-master-keys", key1,
		"--dry-run",
		"-o", "json",
	)
	if code != 0 {
		t.Fatalf("rotate-key --dry-run = (%d, %q): %s", code, dryOut, errOut)
	}
	var dryRes encryptionRotateResult
	if err := json.Unmarshal([]byte(dryOut), &dryRes); err != nil {
		t.Fatalf("decode dry-run json: %v (%s)", err, dryOut)
	}
	if !dryRes.DryRun || dryRes.RewrappedCredentials != 1 {
		t.Fatalf("dry-run result = %+v, want DryRun=true RewrappedCredentials=1", dryRes)
	}
	afterDryBytes, _ := os.ReadFile(srcDBPath)
	if !bytes.Equal(beforeBytes, afterDryBytes) {
		t.Fatalf("rotate-key --dry-run modified SQLite database!")
	}
	dryInfo, err := os.Lstat(srcDBPath)
	if err != nil {
		t.Fatalf("lstat srcDBPath after dry-run: %v", err)
	}
	if dryInfo.Mode().Perm() != 0o644 {
		t.Fatalf("rotate-key --dry-run mutated SQLite file mode from 0644 to %#o", dryInfo.Mode().Perm())
	}
	_ = os.Chmod(srcDBPath, 0o600)
}
