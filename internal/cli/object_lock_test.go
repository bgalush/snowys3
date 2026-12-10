package cli

import (
	"bytes"
	"encoding/json"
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

func isolateCLITestHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

func TestObjectLockFlagValidationAndParsers(t *testing.T) {
	isolateCLITestHome(t)

	// Mode parsers (case-insensitive).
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

	// Legal hold parser.
	if s, err := parseObjectLockLegalHoldStatus("--status", "on"); err != nil || s != "ON" {
		t.Fatalf("parseObjectLockLegalHoldStatus(on) = (%q, %v)", s, err)
	}
	if s, err := parseObjectLockLegalHoldStatus("--lock-legal-hold", " off "); err != nil || s != "OFF" {
		t.Fatalf("parseObjectLockLegalHoldStatus(off) = (%q, %v)", s, err)
	}
	if _, err := parseObjectLockLegalHoldStatus("--status", "MAYBE"); err == nil || !strings.Contains(err.Error(), "ON or OFF") {
		t.Fatalf("expected invalid legal hold error, got %v", err)
	}

	// Timestamp parser normalizes to UTC.
	ts, err := parseObjectLockRetainUntil("--retain-until", "2030-05-06T02:00:00+02:00")
	if err != nil {
		t.Fatalf("parseObjectLockRetainUntil valid: %v", err)
	}
	if got := ts.Format(time.RFC3339); got != "2030-05-06T00:00:00Z" {
		t.Fatalf("normalized retain-until = %q, want 2030-05-06T00:00:00Z", got)
	}
	if _, err := parseObjectLockRetainUntil("--retain-until", "not-a-date"); err == nil || !strings.Contains(err.Error(), "RFC3339") {
		t.Fatalf("expected RFC3339 error, got %v", err)
	}

	// bucket delete --bypass-governance without --force fails cleanly before contacting server.
	_, errOut, code := execRootCmd(nil, "bucket", "delete", "bkt", "--bypass-governance", "-y")
	if code == 0 || !strings.Contains(errOut, "--bypass-governance requires --force") {
		t.Fatalf("bucket delete --bypass-governance without --force = (%d, %q)", code, errOut)
	}
	if strings.Count(strings.TrimSpace(errOut), "\n") != 0 {
		t.Fatalf("expected single-line error, got %q", errOut)
	}

	// bucket lock set-default validation.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"bucket", "lock", "set-default", "bkt", "--days", "10"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "BAD", "--days", "10"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "GOVERNANCE"}, "exactly one of --days or --years"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "GOVERNANCE", "--days", "10", "--years", "1"}, "mutually exclusive"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "GOVERNANCE", "--days", "0"}, "--days must be greater than 0"},
		{[]string{"bucket", "lock", "set-default", "bkt", "--mode", "COMPLIANCE", "--years", "-1"}, "--years must be greater than 0"},
	} {
		_, errOut, code := execRootCmd(nil, tc.args...)
		if code == 0 || !strings.Contains(errOut, tc.want) {
			t.Errorf("execRootCmd(%v) = (%d, %q), want substring %q", tc.args, code, errOut, tc.want)
		}
	}

	// s3 lock set-retention validation.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k"}, "specify --mode and --retain-until"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--mode", "GOVERNANCE"}, "specified together"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--retain-until", "2030-01-01T00:00:00Z"}, "specified together"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--clear"}, "--clear requires --bypass-governance"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--clear", "--bypass-governance", "--mode", "GOVERNANCE"}, "cannot be combined"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--mode", "NOPE", "--retain-until", "2030-01-01T00:00:00Z"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"s3", "lock", "set-retention", "s3://bkt/k", "--mode", "GOVERNANCE", "--retain-until", "bad-ts"}, "RFC3339"},
		{[]string{"s3", "lock", "set-legal-hold", "s3://bkt/k"}, "ON or OFF"},
		{[]string{"s3", "lock", "set-legal-hold", "s3://bkt/k", "--status", "MAYBE"}, "ON or OFF"},
	} {
		_, errOut, code := execRootCmd(nil, tc.args...)
		if code == 0 || !strings.Contains(errOut, tc.want) {
			t.Errorf("execRootCmd(%v) = (%d, %q), want substring %q", tc.args, code, errOut, tc.want)
		}
	}

	// s3 cp --lock-* validation.
	localFile := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"s3", "cp", "--lock-mode", "GOVERNANCE", localFile, "s3://bkt/k"}, "specified together"},
		{[]string{"s3", "cp", "--lock-retain-until", "2030-01-01T00:00:00Z", localFile, "s3://bkt/k"}, "specified together"},
		{[]string{"s3", "cp", "--lock-mode", "BAD", "--lock-retain-until", "2030-01-01T00:00:00Z", localFile, "s3://bkt/k"}, "GOVERNANCE or COMPLIANCE"},
		{[]string{"s3", "cp", "--lock-mode", "GOVERNANCE", "--lock-retain-until", "bad", localFile, "s3://bkt/k"}, "RFC3339"},
		{[]string{"s3", "cp", "--lock-legal-hold", "BAD", localFile, "s3://bkt/k"}, "ON or OFF"},
		{[]string{"s3", "cp", "--lock-legal-hold", "ON", "s3://bkt/k", filepath.Join(t.TempDir(), "dl.txt")}, "s3:// destination"},
		{[]string{"s3", "cp", "--lock-mode", "GOVERNANCE", "--lock-retain-until", "2030-01-01T00:00:00Z", "s3://bkt/k", "-"}, "s3:// destination"},
	} {
		_, errOut, code := execRootCmd(nil, tc.args...)
		if code == 0 || !strings.Contains(errOut, tc.want) {
			t.Errorf("execRootCmd(%v) = (%d, %q), want substring %q", tc.args, code, errOut, tc.want)
		}
	}
}

func TestS3StatLockTableSanitizationAndOmission(t *testing.T) {
	t.Parallel()

	// Empty lock fields are omitted from both table and JSON.
	var plainBuf bytes.Buffer
	plainCmd := &cobra.Command{}
	plainCmd.SetOut(&plainBuf)
	plain := s3StatResult{
		Bucket:       "docs",
		Key:          "plain.txt",
		Size:         5,
		ETag:         "abc",
		ContentType:  "text/plain",
		LastModified: "2026-01-01T00:00:00Z",
	}
	if err := writeS3StatTable(plainCmd, plain); err != nil {
		t.Fatalf("writeS3StatTable plain: %v", err)
	}
	for _, forbidden := range []string{"OBJECT_LOCK_MODE", "OBJECT_LOCK_RETAIN_UNTIL", "OBJECT_LOCK_LEGAL_HOLD"} {
		if strings.Contains(plainBuf.String(), forbidden) {
			t.Fatalf("plain stat table unexpectedly contained %q:\n%s", forbidden, plainBuf.String())
		}
	}
	plainJSON, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal plain: %v", err)
	}
	if strings.Contains(string(plainJSON), "object_lock_") {
		t.Fatalf("plain stat JSON unexpectedly contained object_lock_*: %s", plainJSON)
	}

	// Populated lock fields render cleanly with control characters escaped.
	var lockedBuf bytes.Buffer
	lockedCmd := &cobra.Command{}
	lockedCmd.SetOut(&lockedBuf)
	locked := s3StatResult{
		Bucket:                    "vault",
		Key:                       "snap.tar",
		Size:                      12,
		ETag:                      "def",
		ContentType:               "application/octet-stream",
		LastModified:              "2026-01-01T00:00:00Z",
		ObjectLockMode:            "GOVERNANCE\x1b[31m",
		ObjectLockRetainUntilDate: "2030-01-01T00:00:00Z\n",
		ObjectLockLegalHoldStatus: "ON\t",
	}
	if err := writeS3StatTable(lockedCmd, locked); err != nil {
		t.Fatalf("writeS3StatTable locked: %v", err)
	}
	out := lockedBuf.String()
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("stat table leaked raw ESC control char: %q", out)
	}
	for _, want := range []string{
		`OBJECT_LOCK_MODE`,
		`GOVERNANCE\x1b[31m`,
		`OBJECT_LOCK_RETAIN_UNTIL`,
		`2030-01-01T00:00:00Z\n`,
		`OBJECT_LOCK_LEGAL_HOLD`,
		`ON\t`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("locked stat table missing %q:\n%s", want, out)
		}
	}
}

func TestBucketLifecycleRunSkippedLockedVersionsRendering(t *testing.T) {
	isolateCLITestHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/snowy/api/v1/buckets/worm-bkt/lifecycle/run" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"bucket": "worm-bkt",
				"dry_run": true,
				"rules_evaluated": 1,
				"expired_objects": 0,
				"expired_delete_markers": 0,
				"expired_noncurrent_versions": 1,
				"skipped_locked_versions": 3,
				"aborted_multiparts": 0,
				"bytes_reclaimed": 1024
			}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_TOKEN", "test-token")

	out, errOut, code := execRootCmd(nil, "bucket", "lifecycle", "run", "worm-bkt", "--dry-run")
	if code != 0 {
		t.Fatalf("lifecycle run table exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "SKIPPED_LOCKED_VERSIONS") || !strings.Contains(out, "3") {
		t.Fatalf("lifecycle run table missing SKIPPED_LOCKED_VERSIONS=3:\n%s", out)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "run", "worm-bkt", "--dry-run", "-o", "json")
	if code != 0 {
		t.Fatalf("lifecycle run json exited %d: %s", code, errOut)
	}
	var res apiLifecycleRunResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal lifecycle run json: %v", err)
	}
	if res.SkippedLockedVersions != 3 {
		t.Fatalf("SkippedLockedVersions = %d, want 3", res.SkippedLockedVersions)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "run", "worm-bkt", "--dry-run", "-o", "yaml")
	if code != 0 {
		t.Fatalf("lifecycle run yaml exited %d: %s", code, errOut)
	}
	var yamlRes apiLifecycleRunResult
	if err := yaml.Unmarshal([]byte(out), &yamlRes); err != nil {
		t.Fatalf("unmarshal lifecycle run yaml: %v", err)
	}
	if yamlRes.SkippedLockedVersions != 3 {
		t.Fatalf("YAML SkippedLockedVersions = %d, want 3", yamlRes.SkippedLockedVersions)
	}
}

func TestBucketAndS3ObjectLockCommandsLiveServer(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)

	// 1. `bucket create --object-lock` succeeds on CAS and fails on filetree; `bucket get`/`bucket list` surface fields.
	out, errOut, code := execRootCmd(nil, "bucket", "create", "worm-cas", "--type", "cas", "--object-lock")
	if code != 0 {
		t.Fatalf("bucket create --object-lock exited %d: %s", code, errOut)
	}
	for _, want := range []string{"VERSIONING", "enabled", "OBJECT_LOCK", "true"} {
		if !strings.Contains(out, want) {
			t.Fatalf("bucket create table missing %q:\n%s", want, out)
		}
	}

	_, errOut, code = execRootCmd(nil, "bucket", "create", "worm-ft", "--type", "filetree", "--object-lock")
	if code == 0 {
		t.Fatal("expected bucket create --object-lock on filetree to fail")
	}
	if !strings.Contains(strings.ToLower(errOut), "filetree") && !strings.Contains(strings.ToLower(errOut), "object lock") {
		t.Fatalf("unexpected filetree error: %q", errOut)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "get", "worm-cas", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket get json exited %d: %s", code, errOut)
	}
	var gotBucket apiBucket
	if err := json.Unmarshal([]byte(out), &gotBucket); err != nil {
		t.Fatalf("unmarshal bucket get json: %v", err)
	}
	if !gotBucket.ObjectLockEnabled || gotBucket.VersioningStatus != "enabled" {
		t.Fatalf("bucket get json = (lock=%v, ver=%q), want (true, enabled)", gotBucket.ObjectLockEnabled, gotBucket.VersioningStatus)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "list", "-o", "yaml")
	if code != 0 {
		t.Fatalf("bucket list yaml exited %d: %s", code, errOut)
	}
	var listed []apiBucket
	if err := yaml.Unmarshal([]byte(out), &listed); err != nil {
		t.Fatalf("unmarshal bucket list yaml: %v", err)
	}
	foundLocked := false
	for _, b := range listed {
		if b.Name == "worm-cas" && b.ObjectLockEnabled && b.VersioningStatus == "enabled" {
			foundLocked = true
		}
	}
	if !foundLocked {
		t.Fatalf("bucket list yaml missing object_lock_enabled=true/versioning_status=enabled: %+v", listed)
	}

	// 2. `bucket lock get|enable|set-default` on existing buckets.
	env.createBucketWithType("exist-bkt", "cas")

	// Before enabling: Control-Plane returns 200 OK with enabled=false.
	out, errOut, code = execRootCmd(nil, "bucket", "lock", "get", "exist-bkt", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket lock get on non-locked bucket = (%d, %q)", code, errOut)
	}
	var unlockedCfg apiBucketLock
	if err := json.Unmarshal([]byte(out), &unlockedCfg); err != nil || unlockedCfg.Enabled {
		t.Fatalf("bucket lock get on non-locked bucket = %q (err=%v), want enabled=false", out, err)
	}

	// Enabling on unversioned bucket fails with 409 Conflict (versioning required).
	_, errOut, code = execRootCmd(nil, "bucket", "lock", "enable", "exist-bkt")
	if code != ExitConflict || !strings.Contains(strings.ToLower(errOut), "versioning") {
		t.Fatalf("bucket lock enable on unversioned bucket = (%d, %q), want ExitConflict + versioning", code, errOut)
	}

	// Enable versioning, then enable Object Lock.
	if _, errOut, code := execRootCmd(nil, "bucket", "versioning", "enable", "exist-bkt"); code != 0 {
		t.Fatalf("bucket versioning enable exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "lock", "enable", "exist-bkt")
	if code != 0 {
		t.Fatalf("bucket lock enable exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "OBJECT_LOCK") || !strings.Contains(out, "enabled") || !strings.Contains(out, "DEFAULT_RETENTION") {
		t.Fatalf("unexpected bucket lock enable output:\n%s", out)
	}

	// Set default retention (days) and read back in table, json, yaml.
	out, errOut, code = execRootCmd(nil, "bucket", "lock", "set-default", "exist-bkt", "--mode", "GOVERNANCE", "--days", "15", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket lock set-default days exited %d: %s", code, errOut)
	}
	var lockCfg apiBucketLock
	if err := json.Unmarshal([]byte(out), &lockCfg); err != nil {
		t.Fatalf("unmarshal set-default json: %v", err)
	}
	if !lockCfg.Enabled || lockCfg.DefaultRetention == nil || lockCfg.DefaultRetention.Mode != "GOVERNANCE" || lockCfg.DefaultRetention.Days != 15 || lockCfg.DefaultRetention.Years != 0 {
		t.Fatalf("unexpected set-default json: %+v", lockCfg)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lock", "get", "exist-bkt")
	if code != 0 {
		t.Fatalf("bucket lock get table exited %d: %s", code, errOut)
	}
	for _, want := range []string{"BUCKET", "exist-bkt", "OBJECT_LOCK", "enabled", "DEFAULT_MODE", "GOVERNANCE", "DEFAULT_DAYS", "15"} {
		if !strings.Contains(out, want) {
			t.Fatalf("bucket lock get table missing %q:\n%s", want, out)
		}
	}

	// Uploading WITHOUT --lock-* or --checksum-algorithm to a DefaultRetention bucket auto-retries with CRC32 and stamps retention!
	autoFile := filepath.Join(t.TempDir(), "auto.txt")
	if err := os.WriteFile(autoFile, []byte("default-retention-payload"), 0o600); err != nil {
		t.Fatalf("write autoFile: %v", err)
	}
	if _, errOut, code := execRootCmd(nil, "s3", "cp", autoFile, "s3://exist-bkt/auto.txt"); code != 0 {
		t.Fatalf("s3 cp to DefaultRetention bucket exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://exist-bkt/auto.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat default-retained exited %d: %s", code, errOut)
	}
	var autoStat s3StatResult
	if err := json.Unmarshal([]byte(out), &autoStat); err != nil {
		t.Fatalf("unmarshal autoStat: %v", err)
	}
	if autoStat.ObjectLockMode != "GOVERNANCE" || autoStat.ObjectLockRetainUntilDate == "" {
		t.Fatalf("expected default GOVERNANCE retention stamped on auto.txt, got %+v", autoStat)
	}

	// Update default retention to years and verify YAML.
	if _, errOut, code := execRootCmd(nil, "bucket", "lock", "set-default", "exist-bkt", "--mode", "COMPLIANCE", "--years", "1"); code != 0 {
		t.Fatalf("bucket lock set-default years exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "lock", "get", "exist-bkt", "-o", "yaml")
	if code != 0 {
		t.Fatalf("bucket lock get yaml exited %d: %s", code, errOut)
	}
	var lockYAML apiBucketLock
	if err := yaml.Unmarshal([]byte(out), &lockYAML); err != nil {
		t.Fatalf("unmarshal lock yaml: %v", err)
	}
	if !lockYAML.Enabled || lockYAML.DefaultRetention == nil || lockYAML.DefaultRetention.Mode != "COMPLIANCE" || lockYAML.DefaultRetention.Years != 1 || lockYAML.DefaultRetention.Days != 0 {
		t.Fatalf("unexpected lock yaml: %+v", lockYAML)
	}

	// 3. `s3 cp --lock-*` (file, stdin single-shot, stdin multipart, S3-to-S3 copy) + `s3 stat` + `s3 lock` + `s3 rm --bypass-governance`.
	future2h := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	future4h := time.Now().UTC().Add(4 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	future1h := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second).Format(time.RFC3339)

	// Upload plain object in worm-cas (no lock set) -> `s3 lock get` handles 404 NoSuchObjectLockConfiguration gracefully!
	plainFile := filepath.Join(t.TempDir(), "plain.txt")
	if err := os.WriteFile(plainFile, []byte("unlocked-in-worm-bucket"), 0o600); err != nil {
		t.Fatalf("write plainFile: %v", err)
	}
	if _, errOut, code := execRootCmd(nil, "s3", "cp", plainFile, "s3://worm-cas/plain.txt"); code != 0 {
		t.Fatalf("s3 cp plain exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "lock", "get", "s3://worm-cas/plain.txt")
	if code != 0 {
		t.Fatalf("s3 lock get unset exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "RETENTION_MODE") || !strings.Contains(out, "LEGAL_HOLD") {
		t.Fatalf("unexpected s3 lock get unset table:\n%s", out)
	}
	out, errOut, code = execRootCmd(nil, "s3", "lock", "get", "s3://worm-cas/plain.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 lock get unset json exited %d: %s", code, errOut)
	}
	var unsetLock s3ObjectLockResult
	if err := json.Unmarshal([]byte(out), &unsetLock); err != nil {
		t.Fatalf("unmarshal unsetLock: %v", err)
	}
	if unsetLock.Mode != "" || unsetLock.RetainUntilDate != "" || unsetLock.LegalHoldStatus != "" {
		t.Fatalf("expected empty lock fields for unlocked object, got %+v", unsetLock)
	}

	// Non-existent object still returns NoSuchKey (does NOT get swallowed!).
	_, errOut, code = execRootCmd(nil, "s3", "lock", "get", "s3://worm-cas/does-not-exist.txt")
	if code == 0 || !strings.Contains(errOut, "NoSuchKey") {
		t.Fatalf("s3 lock get missing key = (%d, %q), want NoSuchKey", code, errOut)
	}

	// Upload with explicit --lock-mode, --lock-retain-until, --lock-legal-hold (auto CRC32).
	snapFile := filepath.Join(t.TempDir(), "snap.bin")
	if err := os.WriteFile(snapFile, []byte("snapshot-v1"), 0o600); err != nil {
		t.Fatalf("write snapFile: %v", err)
	}
	if _, errOut, code := execRootCmd(nil, "s3", "cp",
		"--lock-mode", "GOVERNANCE",
		"--lock-retain-until", future2h,
		"--lock-legal-hold", "ON",
		snapFile, "s3://worm-cas/snap.bin",
	); code != 0 {
		t.Fatalf("s3 cp --lock-* exited %d: %s", code, errOut)
	}

	// Verify `s3 stat` in table, json, yaml.
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://worm-cas/snap.bin")
	if code != 0 {
		t.Fatalf("s3 stat table exited %d: %s", code, errOut)
	}
	for _, want := range []string{"OBJECT_LOCK_MODE", "GOVERNANCE", "OBJECT_LOCK_RETAIN_UNTIL", future2h, "OBJECT_LOCK_LEGAL_HOLD", "ON"} {
		if !strings.Contains(out, want) {
			t.Fatalf("s3 stat table missing %q:\n%s", want, out)
		}
	}

	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://worm-cas/snap.bin", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat json exited %d: %s", code, errOut)
	}
	var snapStat s3StatResult
	if err := json.Unmarshal([]byte(out), &snapStat); err != nil {
		t.Fatalf("unmarshal snapStat: %v", err)
	}
	if snapStat.ObjectLockMode != "GOVERNANCE" || snapStat.ObjectLockRetainUntilDate != future2h || snapStat.ObjectLockLegalHoldStatus != "ON" || snapStat.VersionID == "" {
		t.Fatalf("unexpected snapStat: %+v", snapStat)
	}
	v1ID := snapStat.VersionID

	// Verify `s3 lock get` in table, json, yaml.
	out, errOut, code = execRootCmd(nil, "s3", "lock", "get", "s3://worm-cas/snap.bin", "--version-id", v1ID, "-o", "yaml")
	if code != 0 {
		t.Fatalf("s3 lock get yaml exited %d: %s", code, errOut)
	}
	var gotLock s3ObjectLockResult
	if err := yaml.Unmarshal([]byte(out), &gotLock); err != nil {
		t.Fatalf("unmarshal gotLock yaml: %v", err)
	}
	if gotLock.Mode != "GOVERNANCE" || gotLock.RetainUntilDate != future2h || gotLock.LegalHoldStatus != "ON" || gotLock.VersionID != v1ID {
		t.Fatalf("unexpected s3 lock get yaml: %+v", gotLock)
	}

	// Extend retention without bypass -> succeeds.
	out, errOut, code = execRootCmd(nil, "s3", "lock", "set-retention", "s3://worm-cas/snap.bin",
		"--version-id", v1ID, "--mode", "GOVERNANCE", "--retain-until", future4h, "-o", "json")
	if code != 0 {
		t.Fatalf("s3 lock set-retention extend exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, future4h) {
		t.Fatalf("expected extended timestamp in output: %s", out)
	}

	// Shorten retention without bypass -> fails (AccessDenied).
	_, errOut, code = execRootCmd(nil, "s3", "lock", "set-retention", "s3://worm-cas/snap.bin",
		"--version-id", v1ID, "--mode", "GOVERNANCE", "--retain-until", future1h)
	if code == 0 || !strings.Contains(errOut, "AccessDenied") {
		t.Fatalf("shorten without bypass = (%d, %q), want AccessDenied", code, errOut)
	}

	// Shorten retention WITH --bypass-governance -> succeeds.
	if _, errOut, code := execRootCmd(nil, "s3", "lock", "set-retention", "s3://worm-cas/snap.bin",
		"--version-id", v1ID, "--mode", "GOVERNANCE", "--retain-until", future1h, "--bypass-governance"); code != 0 {
		t.Fatalf("shorten with bypass exited %d: %s", code, errOut)
	}

	// Clear retention with --clear --bypass-governance -> succeeds, retention becomes unset while legal hold stays ON!
	out, errOut, code = execRootCmd(nil, "s3", "lock", "set-retention", "s3://worm-cas/snap.bin",
		"--version-id", v1ID, "--clear", "--bypass-governance")
	if code != 0 {
		t.Fatalf("set-retention --clear exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "cleared retention") {
		t.Fatalf("unexpected clear output: %q", out)
	}

	out, errOut, code = execRootCmd(nil, "s3", "lock", "get", "s3://worm-cas/snap.bin", "--version-id", v1ID, "-o", "json")
	if code != 0 {
		t.Fatalf("s3 lock get after clear exited %d: %s", code, errOut)
	}
	var afterClear s3ObjectLockResult
	if err := json.Unmarshal([]byte(out), &afterClear); err != nil {
		t.Fatalf("unmarshal afterClear: %v", err)
	}
	if afterClear.Mode != "" || afterClear.RetainUntilDate != "" || afterClear.LegalHoldStatus != "ON" {
		t.Fatalf("after clear expected only LegalHold=ON, got %+v", afterClear)
	}

	// Re-apply GOVERNANCE retention and test `s3 lock set-legal-hold --status OFF` + `s3 rm --bypass-governance`.
	if _, errOut, code := execRootCmd(nil, "s3", "lock", "set-retention", "s3://worm-cas/snap.bin",
		"--version-id", v1ID, "--mode", "GOVERNANCE", "--retain-until", future2h); code != 0 {
		t.Fatalf("re-apply retention exited %d: %s", code, errOut)
	}
	// LegalHold ON blocks even `s3 rm --version-id --bypass-governance`.
	_, errOut, code = execRootCmd(nil, "s3", "rm", "s3://worm-cas/snap.bin", "--version-id", v1ID, "--bypass-governance")
	if code == 0 || !strings.Contains(errOut, "AccessDenied") {
		t.Fatalf("rm with LegalHold ON = (%d, %q), want AccessDenied", code, errOut)
	}

	// Lift LegalHold OFF.
	out, errOut, code = execRootCmd(nil, "s3", "lock", "set-legal-hold", "s3://worm-cas/snap.bin", "--version-id", v1ID, "--status", "OFF")
	if code != 0 {
		t.Fatalf("set-legal-hold OFF exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "LEGAL_HOLD") || !strings.Contains(out, "OFF") {
		t.Fatalf("unexpected set-legal-hold table:\n%s", out)
	}

	// Without --bypass-governance, versioned delete still fails (GOVERNANCE retention active).
	_, errOut, code = execRootCmd(nil, "s3", "rm", "s3://worm-cas/snap.bin", "--version-id", v1ID)
	if code == 0 || !strings.Contains(errOut, "AccessDenied") {
		t.Fatalf("rm without bypass = (%d, %q), want AccessDenied", code, errOut)
	}

	// With --bypass-governance, versioned delete succeeds!
	out, errOut, code = execRootCmd(nil, "s3", "rm", "s3://worm-cas/snap.bin", "--version-id", v1ID, "--bypass-governance")
	if code != 0 {
		t.Fatalf("rm --version-id --bypass-governance exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "deleted s3://worm-cas/snap.bin (version "+v1ID+")") {
		t.Fatalf("unexpected rm output: %q", out)
	}

	// 4. Stdin single-shot, stdin multipart, and S3-to-S3 copy with --lock-*.
	if _, errOut, code := execRootCmd(strings.NewReader("stdin-small"), "s3", "cp",
		"--lock-mode", "GOVERNANCE", "--lock-retain-until", future2h, "--lock-legal-hold", "OFF",
		"-", "s3://worm-cas/stdin-small.txt",
	); code != 0 {
		t.Fatalf("s3 cp stdin small --lock-* exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://worm-cas/stdin-small.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat stdin-small exited %d: %s", code, errOut)
	}
	var stdinSmallStat s3StatResult
	if err := json.Unmarshal([]byte(out), &stdinSmallStat); err != nil {
		t.Fatalf("unmarshal stdinSmallStat: %v", err)
	}
	if stdinSmallStat.ObjectLockMode != "GOVERNANCE" || stdinSmallStat.ObjectLockLegalHoldStatus != "OFF" {
		t.Fatalf("unexpected stdinSmallStat: %+v", stdinSmallStat)
	}

	// Stdin multipart upload with --lock-* (5 MiB + 128 bytes -> 2 real S3 parts).
	bigBody := bytes.NewReader(make([]byte, 5*1024*1024+128))
	if _, errOut, code := execRootCmd(bigBody, "s3", "cp",
		"--lock-mode", "GOVERNANCE", "--lock-retain-until", future2h, "--lock-legal-hold", "ON",
		"-", "s3://worm-cas/stdin-mpu.bin",
	); code != 0 {
		t.Fatalf("s3 cp stdin multipart --lock-* exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://worm-cas/stdin-mpu.bin", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat stdin-mpu exited %d: %s", code, errOut)
	}
	var mpuStat s3StatResult
	if err := json.Unmarshal([]byte(out), &mpuStat); err != nil {
		t.Fatalf("unmarshal mpuStat: %v", err)
	}
	if mpuStat.ObjectLockMode != "GOVERNANCE" || mpuStat.ObjectLockLegalHoldStatus != "ON" || mpuStat.PartsCount != 2 {
		t.Fatalf("unexpected mpuStat: %+v", mpuStat)
	}

	// Lift legal hold on stdin-mpu.bin so we can purge it via --all-versions --bypass-governance later.
	if _, errOut, code := execRootCmd(nil, "s3", "lock", "set-legal-hold", "s3://worm-cas/stdin-mpu.bin", "--status", "OFF"); code != 0 {
		t.Fatalf("lift legal hold on stdin-mpu exited %d: %s", code, errOut)
	}

	// S3-to-S3 copy with explicit --lock-* and explicit --checksum-algorithm SHA256.
	if _, errOut, code := execRootCmd(nil, "s3", "cp",
		"--lock-mode", "GOVERNANCE", "--lock-retain-until", future2h, "--checksum-algorithm", "SHA256",
		"s3://worm-cas/plain.txt", "s3://worm-cas/copied-locked.txt",
	); code != 0 {
		t.Fatalf("s3 cp S3->S3 --lock-* exited %d: %s", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "s3", "stat", "s3://worm-cas/copied-locked.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat copied-locked exited %d: %s", code, errOut)
	}
	var cpStat s3StatResult
	if err := json.Unmarshal([]byte(out), &cpStat); err != nil {
		t.Fatalf("unmarshal cpStat: %v", err)
	}
	if cpStat.ObjectLockMode != "GOVERNANCE" || cpStat.ChecksumAlgorithm != "SHA256" {
		t.Fatalf("unexpected cpStat: %+v", cpStat)
	}

	// 5. `s3 rm --all-versions --bypass-governance -y` deletes GOVERNANCE-locked versions.
	_, errOut, code = execRootCmd(nil, "s3", "rm", "--all-versions", "-y", "s3://worm-cas/copied-locked.txt")
	if code == 0 || !strings.Contains(errOut, "AccessDenied") {
		t.Fatalf("rm --all-versions without bypass = (%d, %q), want AccessDenied", code, errOut)
	}
	if _, errOut, code := execRootCmd(nil, "s3", "rm", "--all-versions", "--bypass-governance", "-y", "s3://worm-cas/copied-locked.txt"); code != 0 {
		t.Fatalf("rm --all-versions --bypass-governance exited %d: %s", code, errOut)
	}

	// 6. Control-Plane `bucket delete --force --bypass-governance -y`:
	// Plain --force fails (409 Conflict) while GOVERNANCE objects remain, whereas --force --bypass-governance succeeds!
	_, errOut, code = execRootCmd(nil, "bucket", "delete", "worm-cas", "--force", "-y")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "locked") {
		t.Fatalf("bucket delete --force without --bypass-governance = (%d, %q), want non-zero locked error", code, errOut)
	}
	out, errOut, code = execRootCmd(nil, "bucket", "delete", "worm-cas", "--force", "--bypass-governance", "-y", "-o", "json")
	if code != 0 {
		t.Fatalf("bucket delete --force --bypass-governance exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, `"deleted": "worm-cas"`) || !strings.Contains(out, `"bypass_governance": true`) {
		t.Fatalf("unexpected bucket delete json: %s", out)
	}
}

func TestS3LockDynamicAndFlagCompletions(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)

	if _, errOut, code := execRootCmd(nil, "bucket", "create", "comp-lock", "--type", "cas", "--object-lock"); code != 0 {
		t.Fatalf("bucket create comp-lock exited %d: %s", code, errOut)
	}
	if _, errOut, code := execRootCmd(strings.NewReader("hi"), "s3", "cp", "-", "s3://comp-lock/item.txt"); code != 0 {
		t.Fatalf("s3 cp item.txt exited %d: %s", code, errOut)
	}

	// Dynamic s3:// completion on all `s3 lock` subcommands.
	for _, sub := range []string{"get", "set-retention", "set-legal-hold"} {
		out, errOut, code := execRootCmd(nil, "__complete", "s3", "lock", sub, "s3://comp-lock/")
		if code != 0 {
			t.Fatalf("__complete s3 lock %s exited %d: %s", sub, code, errOut)
		}
		if !strings.Contains(out, "s3://comp-lock/item.txt") {
			t.Fatalf("__complete s3 lock %s missing s3://comp-lock/item.txt:\n%s", sub, out)
		}
	}

	// Static flag completions for Object Lock mode & legal hold flags.
	root := NewRootCmd(strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	checkFlagComp := func(path []string, flagName, want string) {
		t.Helper()
		cmd, _, err := root.Find(path)
		if err != nil {
			t.Fatalf("Find(%v): %v", path, err)
		}
		fn, ok := cmd.GetFlagCompletionFunc(flagName)
		if !ok {
			t.Fatalf("%v missing flag completion for --%s", path, flagName)
		}
		comps, dir := fn(cmd, nil, "")
		if dir != cobra.ShellCompDirectiveNoFileComp {
			t.Fatalf("%v --%s directive = %v, want NoFileComp", path, flagName, dir)
		}
		if strings.Join(comps, ",") != want {
			t.Fatalf("%v --%s completions = %v, want %q", path, flagName, comps, want)
		}
	}
	checkFlagComp([]string{"bucket", "lock", "set-default"}, "mode", "GOVERNANCE,COMPLIANCE")
	checkFlagComp([]string{"s3", "lock", "set-retention"}, "mode", "GOVERNANCE,COMPLIANCE")
	checkFlagComp([]string{"s3", "lock", "set-legal-hold"}, "status", "ON,OFF")
	checkFlagComp([]string{"s3", "cp"}, "lock-mode", "GOVERNANCE,COMPLIANCE")
	checkFlagComp([]string{"s3", "cp"}, "lock-legal-hold", "ON,OFF")
}
