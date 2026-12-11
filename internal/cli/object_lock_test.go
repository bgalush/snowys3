package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestObjectLockParsers(t *testing.T) {
	t.Parallel()

	if m, err := parseObjectLockRetentionMode("--mode", " governance "); err != nil || m != "GOVERNANCE" {
		t.Fatalf("parseObjectLockRetentionMode(governance) = (%q, %v)", m, err)
	}
	if m, err := parseObjectLockMode("--lock-mode", "Compliance"); err != nil || m != "COMPLIANCE" {
		t.Fatalf("parseObjectLockMode(Compliance) = (%q, %v)", m, err)
	}
	if _, err := parseObjectLockRetentionMode("--mode", "INVALID"); err == nil || !strings.Contains(err.Error(), "GOVERNANCE or COMPLIANCE") {
		t.Fatalf("expected invalid mode error, got %v", err)
	}
	if _, err := parseObjectLockMode("--lock-mode", ""); err == nil || !strings.Contains(err.Error(), "GOVERNANCE or COMPLIANCE") {
		t.Fatalf("expected invalid lock-mode error, got %v", err)
	}

	if s, err := parseObjectLockLegalHoldStatus("--status", "on"); err != nil || s != "ON" {
		t.Fatalf("parseObjectLockLegalHoldStatus(on) = (%q, %v)", s, err)
	}
	if s, err := parseObjectLockLegalHoldStatus("--lock-legal-hold", " off "); err != nil || s != "OFF" {
		t.Fatalf("parseObjectLockLegalHoldStatus(off) = (%q, %v)", s, err)
	}
	if _, err := parseObjectLockLegalHoldStatus("--status", "MAYBE"); err == nil || !strings.Contains(err.Error(), "ON or OFF") {
		t.Fatalf("expected invalid legal hold error, got %v", err)
	}

	ts, err := parseObjectLockRetainUntil("--retain-until", "2030-05-06T02:00:00+02:00")
	if err != nil || ts.Format(time.RFC3339) != "2030-05-06T00:00:00Z" {
		t.Fatalf("parseObjectLockRetainUntil = (%v, %v)", ts, err)
	}
	if _, err := parseObjectLockRetainUntil("--retain-until", "not-a-date"); err == nil || !strings.Contains(err.Error(), "RFC3339") {
		t.Fatalf("expected RFC3339 error, got %v", err)
	}
}

func TestObjectLockFlagValidation(t *testing.T) {
	isolateHome(t)

	localFile := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"bucket", "delete", "bkt", "--bypass-governance", "-y"}, "--bypass-governance requires --force"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--days", "10"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "BAD", "--days", "10"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "GOVERNANCE"}, "exactly one of --days or --years"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "GOVERNANCE", "--days", "10", "--years", "1"}, "mutually exclusive"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "GOVERNANCE", "--days", "0"}, "--days must be greater than 0"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "COMPLIANCE", "--years", "-1"}, "--years must be greater than 0"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k"}, "specify --mode and --retain-until"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--mode", "GOVERNANCE"}, "specified together"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--retain-until", "2030-01-01T00:00:00Z"}, "specified together"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--clear"}, "--clear requires --bypass-governance"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--clear", "--bypass-governance", "--mode", "GOVERNANCE"}, "cannot be combined"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--mode", "NOPE", "--retain-until", "2030-01-01T00:00:00Z"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--mode", "GOVERNANCE", "--retain-until", "bad-ts"}, "RFC3339"},
		{[]string{"s3", "lock", "set-legal-hold", "s3://bkt/k"}, "ON or OFF"},
		{[]string{"s3", "lock", "set-legal-hold", "s3://bkt/k", "--status", "MAYBE"}, "ON or OFF"},
		{[]string{"s3", "cp", "--lock-mode", "GOVERNANCE", localFile, "s3://bkt/k"}, "specified together"},
		{[]string{"s3", "cp", "--lock-retain-until", "2030-01-01T00:00:00Z", localFile, "s3://bkt/k"}, "specified together"},
		{[]string{"s3", "cp", "--lock-mode", "BAD", "--lock-retain-until", "2030-01-01T00:00:00Z", localFile, "s3://bkt/k"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"s3", "cp", "--lock-mode", "GOVERNANCE", "--lock-retain-until", "bad", localFile, "s3://bkt/k"}, "RFC3339"},
		{[]string{"s3", "cp", "--lock-legal-hold", "BAD", localFile, "s3://bkt/k"}, "ON or OFF"},
		{[]string{"s3", "cp", "--lock-legal-hold", "ON", "s3://bkt/k", filepath.Join(t.TempDir(), "dl.txt")}, "s3:// destination"},
		{[]string{"s3", "cp", "--lock-mode", "GOVERNANCE", "--lock-retain-until", "2030-01-01T00:00:00Z", "s3://bkt/k", "-"}, "s3:// destination"},
	}

	for _, tc := range cases {
		res := execCLI(nil, tc.args...)
		if res.Code == 0 || !strings.Contains(res.Stderr, tc.want) {
			t.Errorf("execCLI(%v) = (%d, %q), want substring %q", tc.args, res.Code, res.Stderr, tc.want)
		}
	}
}

func TestS3StatLockTableSanitizationAndOmission(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)

	plain := s3StatResult{Bucket: "docs", Key: "plain.txt", Size: 5, ETag: "abc", ContentType: "text/plain", LastModified: "2026-01-01T00:00:00Z"}
	if err := writeS3StatTable(cmd, plain); err != nil {
		t.Fatalf("writeS3StatTable plain: %v", err)
	}
	if strings.Contains(buf.String(), "OBJECT_LOCK_") {
		t.Fatalf("plain stat table leaked lock fields:\n%s", buf.String())
	}
	if rawJSON, err := json.Marshal(plain); err != nil || strings.Contains(string(rawJSON), "object_lock_") {
		t.Fatalf("plain stat JSON = (%s, %v)", rawJSON, err)
	}

	buf.Reset()
	locked := s3StatResult{
		Bucket: "vault", Key: "snap.tar", Size: 12, ETag: "def", ContentType: "application/octet-stream", LastModified: "2026-01-01T00:00:00Z",
		ObjectLockMode: "GOVERNANCE\x1b[31m", ObjectLockRetainUntilDate: "2030-01-01T00:00:00Z\n", ObjectLockLegalHoldStatus: "ON\t",
	}
	if err := writeS3StatTable(cmd, locked); err != nil {
		t.Fatalf("writeS3StatTable locked: %v", err)
	}
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("stat table leaked raw ESC: %q", out)
	}
	for _, want := range []string{`GOVERNANCE\x1b[31m`, `2030-01-01T00:00:00Z\n`, `ON\t`} {
		if !strings.Contains(out, want) {
			t.Fatalf("locked stat table missing %q:\n%s", want, out)
		}
	}
}

func TestBucketLifecycleRunSkippedLockedVersionsRendering(t *testing.T) {
	isolateHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/worm-bkt/lifecycle/run" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"bucket":"worm-bkt","dry_run":true,"rules_evaluated":1,"expired_noncurrent_versions":1,"skipped_locked_versions":3,"bytes_reclaimed":1024}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	if res := execCLI(nil, "bucket", "lifecycle", "run", "worm-bkt", "--dry-run"); res.Code != 0 || !strings.Contains(res.Stdout, "SKIPPED_LOCKED_VERSIONS") {
		t.Fatalf("table = %+v", res)
	}
	var jsonRes, yamlRes apiLifecycleRunResult
	if res := execCLI(nil, "bucket", "lifecycle", "run", "worm-bkt", "--dry-run", "-o", "json"); res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &jsonRes) != nil || jsonRes.SkippedLockedVersions != 3 {
		t.Fatalf("json = (%+v, %+v)", res, jsonRes)
	}
	if res := execCLI(nil, "bucket", "lifecycle", "run", "worm-bkt", "--dry-run", "-o", "yaml"); res.Code != 0 || yaml.Unmarshal([]byte(res.Stdout), &yamlRes) != nil || yamlRes.SkippedLockedVersions != 3 {
		t.Fatalf("yaml = (%+v, %+v)", res, yamlRes)
	}
}

func TestS3ObjectLockStdinMultipartCopyAndUnsetGet(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)

	if res := execCLI(nil, "bucket", "create", "worm-cas", "--type", "cas", "--object-lock"); res.Code != 0 {
		t.Fatalf("bucket create --object-lock exited %d: %s", res.Code, res.Stderr)
	}

	// 1. Unlocked object in WORM bucket: `s3 lock get` handles 404 NoSuchObjectLockConfiguration gracefully, while missing key returns NoSuchKey.
	if res := execCLI(strings.NewReader("unlocked"), "s3", "cp", "-", "s3://worm-cas/plain.txt"); res.Code != 0 {
		t.Fatalf("s3 cp plain exited %d: %s", res.Code, res.Stderr)
	}
	res := execCLI(nil, "s3", "lock", "get", "s3://worm-cas/plain.txt", "-o", "json")
	var unsetLock s3ObjectLockResult
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &unsetLock) != nil || unsetLock.Mode != "" || unsetLock.LegalHoldStatus != "" {
		t.Fatalf("s3 lock get unset = (%+v, parsed=%+v)", res, unsetLock)
	}
	if res := execCLI(nil, "s3", "lock", "get", "s3://worm-cas/does-not-exist.txt"); res.Code == 0 || !strings.Contains(res.Stderr, "NoSuchKey") {
		t.Fatalf("s3 lock get missing key = %+v, want NoSuchKey", res)
	}

	// 2. Stdin multipart upload (>5 MiB) with --lock-* stamps retention & legal hold across 2 real parts.
	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	bigBody := bytes.NewReader(make([]byte, 5*1024*1024+128))
	if res := execCLI(bigBody, "s3", "cp", "--lock-mode", "GOVERNANCE", "--lock-retain-until", future2h, "--lock-legal-hold", "ON", "-", "s3://worm-cas/stdin-mpu.bin"); res.Code != 0 {
		t.Fatalf("s3 cp stdin multipart --lock-* exited %d: %s", res.Code, res.Stderr)
	}
	res = execCLI(nil, "s3", "stat", "s3://worm-cas/stdin-mpu.bin", "-o", "json")
	var mpuStat s3StatResult
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &mpuStat) != nil || mpuStat.ObjectLockMode != "GOVERNANCE" || mpuStat.ObjectLockLegalHoldStatus != "ON" || mpuStat.PartsCount != 2 {
		t.Fatalf("unexpected mpuStat: (%+v, parsed=%+v)", res, mpuStat)
	}

	// 3. S3-to-S3 copy with explicit --lock-* and explicit --checksum-algorithm SHA256.
	if res := execCLI(nil, "s3", "cp", "--lock-mode", "GOVERNANCE", "--lock-retain-until", future2h, "--checksum-algorithm", "SHA256", "s3://worm-cas/plain.txt", "s3://worm-cas/copied-locked.txt"); res.Code != 0 {
		t.Fatalf("s3 cp S3->S3 --lock-* exited %d: %s", res.Code, res.Stderr)
	}
	res = execCLI(nil, "s3", "stat", "s3://worm-cas/copied-locked.txt", "-o", "json")
	var cpStat s3StatResult
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &cpStat) != nil || cpStat.ObjectLockMode != "GOVERNANCE" || cpStat.ChecksumAlgorithm != "SHA256" {
		t.Fatalf("unexpected cpStat: (%+v, parsed=%+v)", res, cpStat)
	}
}

func TestS3LockDynamicAndFlagCompletions(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)

	if res := execCLI(nil, "bucket", "create", "comp-lock", "--type", "cas", "--object-lock"); res.Code != 0 {
		t.Fatalf("bucket create comp-lock exited %d: %s", res.Code, res.Stderr)
	}
	if res := execCLI(strings.NewReader("hi"), "s3", "cp", "-", "s3://comp-lock/item.txt"); res.Code != 0 {
		t.Fatalf("s3 cp item.txt exited %d: %s", res.Code, res.Stderr)
	}

	for _, sub := range []string{"get", "set-retention", "set-legal-hold"} {
		res := execCLI(nil, "__complete", "s3", "lock", sub, "s3://comp-lock/")
		if res.Code != 0 || !strings.Contains(res.Stdout, "s3://comp-lock/item.txt") {
			t.Fatalf("__complete s3 lock %s = %+v", sub, res)
		}
	}

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	for _, tc := range []struct {
		path []string
		flag string
		want string
	}{
		{[]string{"bucket", "lock", "set-default"}, "mode", "GOVERNANCE,COMPLIANCE"},
		{[]string{"s3", "lock", "set-retention"}, "mode", "GOVERNANCE,COMPLIANCE"},
		{[]string{"s3", "lock", "set-legal-hold"}, "status", "ON,OFF"},
		{[]string{"s3", "cp"}, "lock-mode", "GOVERNANCE,COMPLIANCE"},
		{[]string{"s3", "cp"}, "lock-legal-hold", "ON,OFF"},
	} {
		cmd, _, err := root.Find(tc.path)
		if err != nil {
			t.Fatalf("Find(%v): %v", tc.path, err)
		}
		fn, ok := cmd.GetFlagCompletionFunc(tc.flag)
		if !ok {
			t.Fatalf("%v missing flag completion for --%s", tc.path, tc.flag)
		}
		if comps, dir := fn(cmd, nil, ""); dir != cobra.ShellCompDirectiveNoFileComp || strings.Join(comps, ",") != tc.want {
			t.Fatalf("%v --%s completion = (%v, %v), want (%q, NoFileComp)", tc.path, tc.flag, comps, dir, tc.want)
		}
	}
}

func TestBucketLockSafeEnableClearDefaultComplianceAndFormatting(t *testing.T) {
	isolateHome(t)

	var lastPut map[string]any
	state := apiBucketLock{
		Bucket:           "vault",
		Enabled:          true,
		DefaultRetention: &apiBucketLockDefaultRetention{Mode: "GOVERNANCE", Days: 30},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/snowy/api/v1/buckets/vault/lock" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(state)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			lastPut = nil
			_ = json.Unmarshal(body, &lastPut)
			var in struct {
				Enabled          bool                           `json:"enabled"`
				DefaultRetention *apiBucketLockDefaultRetention `json:"default_retention"`
			}
			_ = json.Unmarshal(body, &in)
			state.Enabled = in.Enabled
			state.DefaultRetention = in.DefaultRetention
			_ = json.NewEncoder(w).Encode(state)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	// 1. bucket lock enable on an already-locked bucket returns idempotently without a redundant PUT.
	res := execCLI(nil, "bucket", "lock", "enable", "vault")
	if res.Code != ExitOK || !strings.Contains(res.Stdout, "OBJECT_LOCK") || !strings.Contains(res.Stdout, "true") ||
		!strings.Contains(res.Stdout, "GOVERNANCE") || lastPut != nil {
		t.Fatalf("lock enable = (%+v, lastPut=%+v)", res, lastPut)
	}

	// 2. bucket lock clear-default clears default_retention and formats DEFAULT_RETENTION as "-".
	res = execCLI(nil, "bucket", "lock", "clear-default", "vault")
	if res.Code != ExitOK || lastPut["default_retention"] != nil || !strings.Contains(res.Stdout, "DEFAULT_RETENTION  -") {
		t.Fatalf("lock clear-default = (%+v, lastPut=%+v)", res, lastPut)
	}

	// 3. set-default --mode COMPLIANCE requires -y on non-TTY (exit 2, no PUT sent).
	lastPut = nil
	res = execCLI(nil, "bucket", "lock", "set-default", "vault", "--mode", "COMPLIANCE", "--days", "7")
	if res.Code != ExitUsage || !strings.Contains(res.Stderr, "-y") || lastPut != nil {
		t.Fatalf("COMPLIANCE without -y = (%+v, lastPut=%+v)", res, lastPut)
	}
	res = execCLI(nil, "bucket", "lock", "set-default", "vault", "--mode", "COMPLIANCE", "--days", "7", "-y", "-q")
	if res.Code != ExitOK || res.Stdout != "" || state.DefaultRetention == nil || state.DefaultRetention.Mode != "COMPLIANCE" {
		t.Fatalf("COMPLIANCE with -y -q = (%+v, state=%+v)", res, state)
	}

	// 4. get -q prints boolean; enable/clear-default -q are silent.
	if res := execCLI(nil, "bucket", "lock", "get", "vault", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "true" {
		t.Fatalf("lock get -q = %+v", res)
	}
	if res := execCLI(nil, "bucket", "lock", "clear-default", "vault", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("lock clear-default -q = %+v", res)
	}

	// 5. clear-default refuses when Object Lock is disabled (never silently enables irreversible WORM).
	state.Enabled = false
	state.DefaultRetention = nil
	lastPut = nil
	if res := execCLI(nil, "bucket", "lock", "clear-default", "vault"); res.Code != ExitUsage || lastPut != nil {
		t.Fatalf("lock clear-default on non-locked bucket = (%+v, lastPut=%+v)", res, lastPut)
	}
}

func TestBucketLifecycleSetTableEmptyFilterAndQuiet(t *testing.T) {
	isolateHome(t)

	const rulesResp = `{"bucket":"artifacts","rules":[{"id":"expire-all","status":"Enabled","filter":{},"expiration":{"days":30}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/snowy/api/v1/buckets/artifacts/lifecycle" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet, http.MethodPut:
			_, _ = w.Write([]byte(rulesResp))
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	// lifecycle set renders structured table with "-" empty filter (not "(all)") and is silent with -q.
	const lcJSON = `{"rules":[{"id":"expire-all","status":"Enabled","filter":{},"expiration":{"days":30}}]}`
	res := execCLI(strings.NewReader(lcJSON), "bucket", "lifecycle", "set", "artifacts", "-f", "-")
	if res.Code != ExitOK || !strings.Contains(res.Stdout, "ID") || !strings.Contains(res.Stdout, "expire-all") ||
		strings.Contains(res.Stdout, "(all)") || !strings.Contains(res.Stdout, "  -  ") {
		t.Fatalf("lifecycle set table = %+v", res)
	}
	if res := execCLI(strings.NewReader(lcJSON), "bucket", "lifecycle", "set", "artifacts", "-f", "-", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("lifecycle set -q = %+v", res)
	}

	// lifecycle get -q prints rule IDs; delete emits uniform delete JSON and is silent with -q.
	if res := execCLI(nil, "bucket", "lifecycle", "get", "artifacts", "-q"); res.Code != ExitOK || strings.TrimSpace(res.Stdout) != "expire-all" {
		t.Fatalf("lifecycle get -q = %+v", res)
	}
	var delRes map[string]any
	if res := execCLI(nil, "bucket", "lifecycle", "delete", "artifacts", "-y", "-o", "json"); res.Code != ExitOK ||
		json.Unmarshal([]byte(res.Stdout), &delRes) != nil || delRes["deleted"] != true || delRes["bucket"] != "artifacts" {
		t.Fatalf("lifecycle delete json = (%+v, %+v)", res, delRes)
	}
	if res := execCLI(nil, "bucket", "lifecycle", "delete", "artifacts", "-y", "-q"); res.Code != ExitOK || res.Stdout != "" {
		t.Fatalf("lifecycle delete -y -q = %+v", res)
	}
}
