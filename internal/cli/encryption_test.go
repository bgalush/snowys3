package cli

import (
	"bytes"
	"crypto/md5" //nolint:gosec // G501: S3 SSE-C test helper computes expected key MD5
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/tests"
)

func testPersistentKey(seed byte) string {
	return "base64:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 32))
}

func testCustomerKeyMaterial(seed byte) (raw []byte, b64, md5B64 string) {
	raw = make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	b64 = base64.StdEncoding.EncodeToString(raw)
	sum := md5.Sum(raw) //nolint:gosec // G401: S3 SSE-C protocol uses MD5
	return raw, b64, base64.StdEncoding.EncodeToString(sum[:])
}

func TestEncryptionFlagValidationAndRedaction(t *testing.T) {
	isolateHome(t)

	key1 := testPersistentKey(0x11)
	key2 := testPersistentKey(0x22)
	missingDataDir := filepath.Join(t.TempDir(), "does-not-exist")
	work := t.TempDir()
	localFile := filepath.Join(work, "payload.txt")
	rawKey, b64Key, _ := testCustomerKeyMaterial(0x41)
	rawFile := filepath.Join(work, "ssec-raw.bin")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}
	if err := os.WriteFile(rawFile, rawKey, 0o600); err != nil {
		t.Fatalf("write rawFile: %v", err)
	}

	const (
		secretLeak = "top-secret-invalid-master-key-do-not-echo"
		prevLeak   = "top-secret-invalid-prev-key-do-not-echo"
		ssecLeak   = "super-secret-bad-customer-key-value"
	)

	cases := []struct {
		name      string
		args      []string
		want      string
		mustNotBe string
	}{
		{"rotate missing master-key", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--previous-master-keys", key1}, "--master-key", ""},
		{"rotate missing previous-master-keys", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2}, "--previous-master-keys", ""},
		{"rotate invalid master-key redacts", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", secretLeak, "--previous-master-keys", key1}, "invalid --master-key", secretLeak},
		{"rotate invalid prev-key redacts", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--previous-master-keys", prevLeak}, "invalid --previous-master-keys", prevLeak},
		{"rotate master-key and file conflict", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--master-key-file", "/tmp/k", "--previous-master-keys", key1}, "cannot be set together", ""},
		{"rotate invalid output", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--previous-master-keys", key1, "-o", "xml"}, "invalid output format", ""},
		{"rotate missing db fails closed", []string{"encryption", "rotate", "--offline", "--data-dir", missingDataDir, "--master-key", key2, "--previous-master-keys", key1}, "SQLite database not found", ""},
		{"rotate offline and addr conflict", []string{"encryption", "rotate", "--offline", "--addr", "http://127.0.0.1:9000", "--data-dir", missingDataDir}, "cannot be used with --offline", ""},
		{"rotate offline flag without --offline", []string{"encryption", "rotate", "--data-dir", missingDataDir}, "requires --offline", ""},
		{"cp invalid sse aws:kms", []string{"s3", "cp", "--sse", "aws:kms", localFile, "s3://bkt/a"}, "only AES256 is supported", ""},
		{"cp sse on download", []string{"s3", "cp", "--sse", "AES256", "s3://bkt/a", localFile}, "--sse requires an s3:// destination URI", ""},
		{"cp sse and sse-c-key conflict", []string{"s3", "cp", "--sse", "AES256", "--sse-c-key", b64Key, localFile, "s3://bkt/a"}, "cannot be combined", ""},
		{"cp sse and sse-c-key-file conflict", []string{"s3", "cp", "--sse", "AES256", "--sse-c-key-file", rawFile, localFile, "s3://bkt/a"}, "cannot be combined", ""},
		{"cp sse-c-key and file conflict", []string{"s3", "cp", "--sse-c-key", b64Key, "--sse-c-key-file", rawFile, localFile, "s3://bkt/a"}, "mutually exclusive", ""},
		{"cp sse-c-copy-source-key on upload", []string{"s3", "cp", "--sse-c-copy-source-key", b64Key, localFile, "s3://bkt/a"}, "require both source and destination to be s3:// URIs", ""},
		{"cp sse-c-copy-source conflict", []string{"s3", "cp", "--sse-c-copy-source-key", b64Key, "--sse-c-copy-source-key-file", rawFile, "s3://bkt/a", "s3://bkt/b"}, "mutually exclusive", ""},
		{"cp invalid sse-c-key redacts", []string{"s3", "cp", "--sse-c-key", ssecLeak, localFile, "s3://bkt/a"}, "invalid --sse-c-key", ssecLeak},
		{"stat sse-c-key and file conflict", []string{"s3", "stat", "--sse-c-key", b64Key, "--sse-c-key-file", rawFile, "s3://bkt/a"}, "mutually exclusive", ""},
		{"stat invalid sse-c-key redacts", []string{"s3", "stat", "--sse-c-key", ssecLeak, "s3://bkt/a"}, "invalid --sse-c-key", ssecLeak},
		{"bucket encryption delete auth before confirm", []string{"bucket", "encryption", "delete", "bkt"}, "authentication token", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLI(nil, tc.args...)
			if res.Code == 0 || !strings.Contains(res.Stderr, tc.want) {
				t.Fatalf("execCLI(%v) = (%d, %q), want substring %q", tc.args, res.Code, res.Stderr, tc.want)
			}
			if tc.mustNotBe != "" {
				assertNoSecretLeak(t, tc.name, res.Stderr, tc.mustNotBe)
			}
		})
	}
	if _, err := os.Stat(missingDataDir); !os.IsNotExist(err) {
		t.Fatalf("rotate-key must not create missing data-dir %s", missingDataDir)
	}
}

func TestEncryptionConfigPrecedenceSSECKeyFileAndStatFormatting(t *testing.T) {
	t.Parallel()

	key1 := testPersistentKey(0x11)
	key2 := testPersistentKey(0x22)
	secretDir := t.TempDir()
	keyFile := filepath.Join(secretDir, "cur.key")
	prevFile := filepath.Join(secretDir, "prev.keys")
	if err := os.WriteFile(keyFile, []byte("  "+key2+"\n"), 0o600); err != nil {
		t.Fatalf("write keyFile: %v", err)
	}
	if err := os.WriteFile(prevFile, []byte(" "+key1+"\n"), 0o600); err != nil {
		t.Fatalf("write prevFile: %v", err)
	}

	parseRotate := func(args []string, env map[string]string) (RotateKeyConfig, error) {
		root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
		cmd, _, err := root.Find([]string{"encryption", "rotate"})
		if err != nil {
			t.Fatalf("Find(encryption rotate): %v", err)
		}
		if err := cmd.Flags().Parse(args); err != nil {
			t.Fatalf("Parse flags: %v", err)
		}
		return ResolveRotateKeyConfigFromFlags(cmd.Flags(), mapEnvLookup(env))
	}

	// 1. Flag > env > _FILE precedence + symmetric file flags + legacy env rejection.
	rkCfg, err := parseRotate([]string{"--offline", "--output", "json"}, map[string]string{
		"SNOWY_SERVER_DB_DIR":                    filepath.Join(secretDir, "custom-db"),
		"SNOWY_SERVER_MASTER_KEY_FILE":           keyFile,
		"SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE": prevFile,
		"SNOWY_OUTPUT":                           "yaml",
	})
	if err != nil || rkCfg.SecretKey != key2 || len(rkCfg.PreviousSecretKeys) != 1 || rkCfg.PreviousSecretKeys[0] != key1 ||
		rkCfg.Output != OutputJSON || rkCfg.Dirs.DBDir != filepath.Join(secretDir, "custom-db") {
		t.Fatalf("unexpected RotateKeyConfig: (%+v, %v)", rkCfg, err)
	}
	rkFileCfg, err := parseRotate([]string{"--offline", "--master-key-file", keyFile, "--previous-master-keys-file", prevFile}, nil)
	if err != nil || rkFileCfg.SecretKey != key2 || len(rkFileCfg.PreviousSecretKeys) != 1 || rkFileCfg.PreviousSecretKeys[0] != key1 {
		t.Fatalf("unexpected file-flag RotateKeyConfig: (%+v, %v)", rkFileCfg, err)
	}
	if _, err := parseRotate([]string{"--offline", "--master-key-file", keyFile, "--previous-master-keys-file", prevFile}, map[string]string{
		"SNOWY_SERVER_SECRET_KEY_FILE": keyFile,
	}); err == nil || !strings.Contains(err.Error(), "SNOWY_SERVER_MASTER_KEY_FILE") {
		t.Fatalf("expected legacy env rename error, got: %v", err)
	}

	// 2. SSE-C key file parser (raw 32 bytes & base64 + newline), Clear(), and redaction on bad content.
	rawKey, b64Key, wantMD5 := testCustomerKeyMaterial(0x41)
	rawFile := filepath.Join(secretDir, "ssec-raw.bin")
	b64File := filepath.Join(secretDir, "ssec-b64.txt")
	badFile := filepath.Join(secretDir, "ssec-bad.txt")
	_ = os.WriteFile(rawFile, rawKey, 0o600)
	_ = os.WriteFile(b64File, []byte("  "+b64Key+"\n"), 0o600)
	_ = os.WriteFile(badFile, []byte("not-a-32-byte-secret-content"), 0o600)

	kRaw, err := loadSSECKeyFile("--sse-c-key-file", rawFile)
	if err != nil || kRaw.keyMD5 != wantMD5 || kRaw.Base64() != b64Key {
		t.Fatalf("loadSSECKeyFile(raw) = (%+v, %v)", kRaw, err)
	}
	kB64, err := loadSSECKeyFile("--sse-c-key-file", b64File)
	if err != nil || kB64.keyMD5 != wantMD5 || kB64.Base64() != b64Key {
		t.Fatalf("loadSSECKeyFile(b64) = (%+v, %v)", kB64, err)
	}
	rawRef := kRaw.raw
	kRaw.Clear()
	kB64.Clear()
	if !bytes.Equal(rawRef, make([]byte, len(rawRef))) {
		t.Fatal("Clear() did not zero SSE-C key buffer")
	}
	if _, err := loadSSECKeyFile("--sse-c-key-file", badFile); err == nil || strings.Contains(err.Error(), "not-a-32-byte-secret-content") {
		t.Fatalf("badFile err = %v (must fail without leaking content)", err)
	}

	// 3. --sse completion and writeS3StatTable escaping/omission.
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	cpCmd, _, _ := root.Find([]string{"s3", "cp"})
	fn, ok := cpCmd.GetFlagCompletionFunc("sse")
	if !ok {
		t.Fatal("s3 cp missing --sse completion")
	}
	if comps, dir := fn(cpCmd, nil, ""); dir != cobra.ShellCompDirectiveNoFileComp || strings.Join(comps, ",") != "AES256" {
		t.Fatalf("--sse completion = (%v, %v)", comps, dir)
	}

	var tbl bytes.Buffer
	tblCmd := &cobra.Command{}
	tblCmd.SetOut(&tbl)
	_ = writeS3StatTable(tblCmd, s3StatResult{Bucket: "bkt", Key: "plain.txt", Size: 12, ETag: "abc", ContentType: "text/plain", LastModified: "2026-12-08T00:00:00Z"})
	if strings.Contains(tbl.String(), "SSE") {
		t.Fatalf("plain stat table should omit empty SSE fields:\n%s", tbl.String())
	}
	tbl.Reset()
	_ = writeS3StatTable(tblCmd, s3StatResult{Bucket: "bkt", Key: "ssec.txt", Size: 12, ETag: "abc", ContentType: "text/plain", LastModified: "2026-12-08T00:00:00Z", SSECustomerAlgorithm: "AES256\x1b[31m", SSECustomerKeyMD5: "md5\nval"})
	if !strings.Contains(tbl.String(), `AES256\x1b[31m`) || !strings.Contains(tbl.String(), `md5\nval`) {
		t.Fatalf("stat table did not escape control chars:\n%s", tbl.String())
	}
}

func TestS3CpStdinMultipartSSECEndToEnd(t *testing.T) {
	// Use --dev so plaintext HTTP SSE-C requests are permitted locally.
	env := startLiveCLIEnv(t, tests.WithDev(true), tests.WithMasterKey(testPersistentKey(0x71))).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "enc", "cas")

	work := t.TempDir()
	rawKey, _, md5Key := testCustomerKeyMaterial(0x10)
	rawKeyFile := filepath.Join(work, "key1.raw")
	if err := os.WriteFile(rawKeyFile, rawKey, 0o600); err != nil {
		t.Fatalf("write rawKeyFile: %v", err)
	}

	// Stream > 5 MiB via stdin `-` with SSE-C to verify multipart UploadPart + HeadObject(PartNumber: 1) probe.
	mpuData := bytes.Repeat([]byte("ABCDEFGH"), (5*1024*1024+256)/8)
	if res := execCLI(bytes.NewReader(mpuData), "s3", "cp", "--sse-c-key-file", rawKeyFile, "-", "s3://enc/ssec-mpu.bin"); res.Code != 0 {
		t.Fatalf("s3 cp stdin multipart SSE-C exited %d: %s", res.Code, res.Stderr)
	}

	res := execCLI(nil, "s3", "stat", "--sse-c-key-file", rawKeyFile, "s3://enc/ssec-mpu.bin", "-o", "json")
	if res.Code != 0 {
		t.Fatalf("s3 stat stdin multipart SSE-C exited %d: %s", res.Code, res.Stderr)
	}
	var mpuStat s3StatResult
	if err := json.Unmarshal([]byte(res.Stdout), &mpuStat); err != nil {
		t.Fatalf("unmarshal mpuStat: %v", err)
	}
	if mpuStat.PartsCount != 2 || mpuStat.SSECustomerAlgorithm != "AES256" || mpuStat.SSECustomerKeyMD5 != md5Key || mpuStat.Size != int64(len(mpuData)) {
		t.Fatalf("unexpected mpuStat: %+v", mpuStat)
	}

	dlPath := filepath.Join(work, "ssec-mpu-dl.bin")
	if res := execCLI(nil, "s3", "cp", "--sse-c-key-file", rawKeyFile, "s3://enc/ssec-mpu.bin", dlPath); res.Code != 0 {
		t.Fatalf("download ssec-mpu exited %d: %s", res.Code, res.Stderr)
	}
	if gotMPU, err := os.ReadFile(dlPath); err != nil || !bytes.Equal(gotMPU, mpuData) {
		t.Fatalf("downloaded multipart SSE-C mismatch: err=%v gotLen=%d wantLen=%d", err, len(gotMPU), len(mpuData))
	}
}

func TestOfflineRotateKeyPropagatesTightenPermissionsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("TightenFileIfExists symlink/mode enforcement is Unix-only")
	}
	isolateHome(t)

	// 1. Direct helper refuses symlink WAL sidecar.
	dir := t.TempDir()
	dbFile := filepath.Join(dir, "snowy.sqlite")
	target := filepath.Join(dir, "elsewhere")
	_ = os.WriteFile(dbFile, []byte("db"), 0o600)
	_ = os.WriteFile(target, []byte("wal"), 0o600)
	if err := os.Symlink(target, dbFile+"-wal"); err != nil {
		t.Fatalf("symlink -wal: %v", err)
	}
	if err := tightenOfflineSQLiteSidecars(dbFile); err == nil || !strings.Contains(err.Error(), "refusing to modify symlink") {
		t.Fatalf("tightenOfflineSQLiteSidecars(symlink -wal) = %v, want symlink refusal", err)
	}

	// 2. Pre-flight symlink check leaves target SQLite completely unmodified.
	key1, key2 := testPersistentKey(0x61), testPersistentKey(0x62)
	srcDataDir := filepath.Join(t.TempDir(), "src-data")
	env := startLiveCLIEnv(t, tests.WithDataDir(srcDataDir), tests.WithMasterKey(key1)).WithS3Key(t)
	env.Stop()

	srcDBPath := filepath.Join(srcDataDir, "db", "snowy.sqlite")
	beforeBytes, err := os.ReadFile(srcDBPath)
	if err != nil {
		t.Fatalf("read src DB: %v", err)
	}

	symlinkDataDir := filepath.Join(t.TempDir(), "sym-data")
	if err := os.MkdirAll(filepath.Join(symlinkDataDir, "db"), 0o700); err != nil {
		t.Fatalf("mkdir symlink db: %v", err)
	}
	if err := os.Symlink(srcDBPath, filepath.Join(symlinkDataDir, "db", "snowy.sqlite")); err != nil {
		t.Fatalf("symlink snowy.sqlite: %v", err)
	}

	res := execCLI(nil, "encryption", "rotate", "--offline", "--data-dir", symlinkDataDir, "--master-key", key2, "--previous-master-keys", key1)
	if res.Code == 0 || !strings.Contains(res.Stderr, "refusing to modify symlink") {
		t.Fatalf("rotate on symlink DB = %+v, want symlink refusal", res)
	}
	if afterBytes, err := os.ReadFile(srcDBPath); err != nil || !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("symlink pre-flight failure modified target SQLite bytes (err=%v)", err)
	}

	// 3. Copy-paste guard: --master-key matching --previous-master-keys rejected.
	if res := execCLI(nil, "encryption", "rotate", "--offline", "--data-dir", srcDataDir, "--master-key", key1, "--previous-master-keys", key1); res.Code == 0 || !strings.Contains(res.Stderr, "must differ") {
		t.Fatalf("duplicate key rotate = %+v, want 'must differ'", res)
	}

	// 4. --dry-run counts rotatable credentials without mutating SQLite bytes or permissions.
	if err := os.Chmod(srcDBPath, 0o644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	defer func() { _ = os.Chmod(srcDBPath, 0o600) }()

	dry := execCLI(nil, "encryption", "rotate", "--offline", "--data-dir", srcDataDir, "--master-key", key2, "--previous-master-keys", key1, "--dry-run", "-o", "json")
	var dryRes encryptionRotateResult
	if dry.Code != 0 || json.Unmarshal([]byte(dry.Stdout), &dryRes) != nil || !dryRes.DryRun || dryRes.RewrappedCredentials != 1 {
		t.Fatalf("dry-run = (%+v, parsed=%+v)", dry, dryRes)
	}
	if afterDry, _ := os.ReadFile(srcDBPath); !bytes.Equal(beforeBytes, afterDry) {
		t.Fatal("--dry-run modified SQLite database")
	}
	if info, err := os.Lstat(srcDBPath); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("--dry-run mutated file mode: err=%v perm=%#o", err, info.Mode().Perm())
	}
}

func TestBucketEncryptionDisableAuthOrderingAndDeleteJSON(t *testing.T) {
	isolateHome(t)

	var deleteCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/snowy/api/v1/buckets/vault/encryption" {
			deleteCalls++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// 1. Unauthenticated disable fails with ExitAuth before ConfirmDestructive.
	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "")
	if res := execCLI(nil, "bucket", "encryption", "disable", "vault"); res.Code != ExitAuth {
		t.Fatalf("unauthenticated disable = %+v, want ExitAuth", res)
	}

	// 2. Authenticated disable without -y fails with ExitUsage naming -y and sends no DELETE.
	t.Setenv("SNOWY_TOKEN", "test-token")
	if res := execCLI(nil, "bucket", "encryption", "disable", "vault"); res.Code != ExitUsage || !strings.Contains(res.Stderr, "-y") || deleteCalls != 0 {
		t.Fatalf("authenticated disable without -y = (%+v, deleteCalls=%d)", res, deleteCalls)
	}

	// 3. Authenticated disable -y -o json emits uniform {"deleted": true, "disabled": true, "bucket": "vault"}.
	res := execCLI(nil, "bucket", "encryption", "disable", "vault", "-y", "-o", "json")
	var payload map[string]any
	if res.Code != ExitOK || json.Unmarshal([]byte(res.Stdout), &payload) != nil ||
		payload["deleted"] != true || payload["disabled"] != true || payload["bucket"] != "vault" {
		t.Fatalf("disable json = (%+v, %+v)", res, payload)
	}

	// 4. disable -y -q is silent.
	if res := execCLI(nil, "bucket", "encryption", "disable", "vault", "-y", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("disable -y -q = %+v", res)
	}
}

func TestOnlineEncryptionRotateDryRunModesAndNonMutation(t *testing.T) {
	isolateHome(t)

	key1 := testPersistentKey(0x31)
	key2 := testPersistentKey(0x32)
	dataDir := t.TempDir()

	// Phase 1: Start server with key1, seed an encrypted SSE-S3 object, S3 credential, and webhook secret.
	env1 := startLiveCLIEnv(t, tests.WithDataDir(dataDir), tests.WithMasterKey(key1)).WithS3Key(t)
	env1.SetEnv(t)
	env1.CreateBucket(t, "rot-dry", "cas")
	if res := execCLI(strings.NewReader("payload-k1"), "s3", "cp", "--sse", "AES256", "-", "s3://rot-dry/k1.txt"); res.Code != ExitOK {
		t.Fatalf("seed SSE-S3 object = %+v", res)
	}
	if res := execCLI(nil, "webhook", "create", "rot-dry-hook", "--url", "https://hooks.example.com/rot", "--secret", "whsec-rot-k1"); res.Code != ExitOK {
		t.Fatalf("seed webhook = %+v", res)
	}
	env1.Stop()

	// Phase 2: Restart with key2 + previous=[key1] and re-authenticate admin.
	env2 := startLiveCLIEnv(t, tests.WithDataDir(dataDir), tests.WithMasterKey(key2), tests.WithPreviousMasterKeys(key1))
	env2.SetEnv(t)

	// 1. Table output includes DRY_RUN true and exact candidate counts.
	tblRes := execCLI(nil, "encryption", "rotate", "--dry-run")
	if tblRes.Code != ExitOK ||
		!strings.Contains(tblRes.Stdout, "REWRAPPED_BLOBS") ||
		!strings.Contains(tblRes.Stdout, "REWRAPPED_CREDENTIALS") ||
		!strings.Contains(tblRes.Stdout, "REWRAPPED_WEBHOOKS") ||
		!strings.Contains(tblRes.Stdout, "DRY_RUN") ||
		!strings.Contains(tblRes.Stdout, "true") {
		t.Fatalf("online rotate --dry-run table = %+v", tblRes)
	}

	// 2. JSON output emits dry_run: true and identical counts (proving table dry-run did not mutate).
	jsonRes := execCLI(nil, "encryption", "rotate", "--dry-run", "-o", "json")
	var gotJSON encryptionRotateResult
	if jsonRes.Code != ExitOK || json.Unmarshal([]byte(jsonRes.Stdout), &gotJSON) != nil ||
		!gotJSON.DryRun || gotJSON.RewrappedBlobs != 1 || gotJSON.RewrappedCredentials != 1 || gotJSON.RewrappedWebhooks != 1 {
		t.Fatalf("online rotate --dry-run -o json = (%+v, parsed=%+v)", jsonRes, gotJSON)
	}

	// 3. YAML output emits dry_run: true and identical counts.
	yamlRes := execCLI(nil, "encryption", "rotate", "--dry-run", "-o", "yaml")
	var gotYAML encryptionRotateResult
	if yamlRes.Code != ExitOK || yaml.Unmarshal([]byte(yamlRes.Stdout), &gotYAML) != nil ||
		!gotYAML.DryRun || gotYAML.RewrappedBlobs != 1 || gotYAML.RewrappedCredentials != 1 || gotYAML.RewrappedWebhooks != 1 {
		t.Fatalf("online rotate --dry-run -o yaml = (%+v, parsed=%+v)", yamlRes, gotYAML)
	}

	// 4. Quiet mode succeeds silently without mutating.
	quietRes := execCLI(nil, "encryption", "rotate", "--dry-run", "-q")
	if quietRes.Code != ExitOK || quietRes.Stdout != "" {
		t.Fatalf("online rotate --dry-run -q = %+v", quietRes)
	}

	// 5. Live rotation now rewraps the exact same counts and reports dry_run: false.
	liveRes := execCLI(nil, "encryption", "rotate", "-o", "json")
	var gotLive encryptionRotateResult
	if liveRes.Code != ExitOK || json.Unmarshal([]byte(liveRes.Stdout), &gotLive) != nil ||
		!strings.Contains(liveRes.Stdout, `"dry_run": false`) ||
		gotLive.DryRun || gotLive.RewrappedBlobs != 1 || gotLive.RewrappedCredentials != 1 || gotLive.RewrappedWebhooks != 1 {
		t.Fatalf("online live rotate -o json = (%+v, parsed=%+v)", liveRes, gotLive)
	}

	// 6. Post-rotation dry-run confirms 0 remaining candidates and 3 skipped_current.
	afterRes := execCLI(nil, "encryption", "rotate", "--dry-run", "-o", "json")
	var gotAfter encryptionRotateResult
	if afterRes.Code != ExitOK || json.Unmarshal([]byte(afterRes.Stdout), &gotAfter) != nil ||
		!gotAfter.DryRun || gotAfter.RewrappedBlobs != 0 || gotAfter.RewrappedCredentials != 0 ||
		gotAfter.RewrappedWebhooks != 0 || gotAfter.SkippedCurrent != 3 {
		t.Fatalf("post-rotate dry-run -o json = (%+v, parsed=%+v)", afterRes, gotAfter)
	}
}

func TestOnlineEncryptionRotateDryRunPartial422AndFlagUsage(t *testing.T) {
	t.Parallel()

	// Verify --dry-run usage text reflects both online and offline support.
	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	rotCmd, _, err := root.Find([]string{"encryption", "rotate"})
	if err != nil {
		t.Fatalf("Find(encryption rotate): %v", err)
	}
	dryFlag := rotCmd.Flags().Lookup("dry-run")
	if dryFlag == nil || strings.Contains(dryFlag.Usage, "--offline mode") {
		t.Fatalf("unexpected --dry-run flag: %+v", dryFlag)
	}

	// Mock server verifying {"dry_run": true} request body and returning 422 partial details.
	var sawDryRunBody int
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/snowy/api/v1/encryption/rotate" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			DryRun bool `json:"dry_run"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.DryRun {
			sawDryRunBody++
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"1 blob failed","rewrapped_blobs":2,"rewrapped_credentials":1,"rewrapped_webhooks":0,"skipped_current":0,"failed_blobs":1,"failed_blob_ids":[9],"dry_run":true}`))
	}))
	defer partialSrv.Close()

	_, lookup := isolatedEnv(t)
	ctx := WithEnvLookup(t.Context(), lookup)

	resJSON := execCLIWithCtx(ctx, nil, "encryption", "rotate", "--dry-run", "--addr", partialSrv.URL, "--token", "tok", "-o", "json")
	var jsonErr struct {
		Error struct {
			Status  int                    `json:"status"`
			Details encryptionRotateResult `json:"details"`
		} `json:"error"`
	}
	if resJSON.Code != ExitUsage || resJSON.Stdout != "" || json.Unmarshal([]byte(resJSON.Stderr), &jsonErr) != nil ||
		jsonErr.Error.Status != http.StatusUnprocessableEntity || !jsonErr.Error.Details.DryRun || jsonErr.Error.Details.FailedBlobs != 1 {
		t.Fatalf("online partial --dry-run -o json = (%+v, parsed=%+v)", resJSON, jsonErr)
	}

	resTable := execCLIWithCtx(ctx, nil, "encryption", "rotate", "--dry-run", "--addr", partialSrv.URL, "--token", "tok")
	if resTable.Code != ExitUsage || !strings.Contains(resTable.Stderr, "DRY_RUN") || !strings.Contains(resTable.Stderr, "FAILED_BLOBS") {
		t.Fatalf("online partial --dry-run table = %+v", resTable)
	}

	if sawDryRunBody != 2 {
		t.Fatalf("mock server saw dry_run=true body %d times, want 2", sawDryRunBody)
	}
}
