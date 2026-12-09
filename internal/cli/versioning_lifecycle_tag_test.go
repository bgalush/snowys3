package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/pflag"
	"gopkg.in/yaml.v3"
)

func execRootCmd(in io.Reader, args ...string) (stdout, stderr string, exitCode int) {
	var outBuf, errBuf bytes.Buffer
	if in == nil {
		in = strings.NewReader("")
	}
	code := ExecuteContext(context.Background(), args, in, &outBuf, &errBuf)
	return outBuf.String(), errBuf.String(), code
}

func (e *s3TestEnv) createBucketWithType(name, storageType string) {
	e.t.Helper()
	e.doControlJSON(http.MethodPost, "/snowy/api/v1/buckets", e.adminTok, map[string]any{
		"name":         name,
		"storage_type": storageType,
	}, http.StatusCreated, nil)
}

func TestResolveProfileForS3AccessAndSecretKeyFlags(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	xdg := filepath.Join(home, ".config")
	lookup := func(k string) (string, bool) {
		switch k {
		case "HOME":
			return home, true
		case "XDG_CONFIG_HOME":
			return xdg, true
		case "SNOWY_ACCESS_KEY_ID":
			return "ENV_KEY", true
		case "SNOWY_SECRET_ACCESS_KEY":
			return "ENV_SECRET", true
		default:
			return "", false
		}
	}

	if err := SaveProfiles(lookup, ProfilesFile{
		ActiveProfile: "default",
		Profiles: map[string]Profile{
			"default": {
				Addr:            "http://127.0.0.1:9000",
				AccessKeyID:     "PROF_KEY",
				SecretAccessKey: "PROF_SECRET",
			},
		},
	}); err != nil {
		t.Fatalf("SaveProfiles: %v", err)
	}

	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var flags s3FlagValues
	flags.bind(fs)
	if err := fs.Parse([]string{"--access-key=FLAG_KEY", "--secret-key=FLAG_SECRET"}); err != nil {
		t.Fatalf("fs.Parse: %v", err)
	}

	addr, ak, sk, _, _, _, err := ResolveProfileForS3(fs, lookup)
	if err != nil {
		t.Fatalf("ResolveProfileForS3: %v", err)
	}
	if addr != "http://127.0.0.1:9000" || ak != "FLAG_KEY" || sk != "FLAG_SECRET" {
		t.Fatalf("ResolveProfileForS3 = (%q, %q, %q), want (http://127.0.0.1:9000, FLAG_KEY, FLAG_SECRET)", addr, ak, sk)
	}

	cfg, err := ResolveS3ClientConfig(fs, &flags, lookup)
	if err != nil {
		t.Fatalf("ResolveS3ClientConfig: %v", err)
	}
	if cfg.AccessKeyID != "FLAG_KEY" || cfg.SecretAccessKey != "FLAG_SECRET" {
		t.Fatalf("ResolveS3ClientConfig creds = (%q, %q), want (FLAG_KEY, FLAG_SECRET)", cfg.AccessKeyID, cfg.SecretAccessKey)
	}
}

func TestParseTagPairsValidation(t *testing.T) {
	t.Parallel()

	tags, err := parseTagPairs([]string{"z=last", "a=first", "eq=x=y"})
	if err != nil {
		t.Fatalf("parseTagPairs valid: %v", err)
	}
	if len(tags) != 3 || tags[0].Key != "a" || tags[1].Key != "eq" || tags[1].Value != "x=y" || tags[2].Key != "z" {
		t.Fatalf("unexpected parsed tags: %+v", tags)
	}
	if got := encodeTaggingHeader(tags); got != "a=first&eq=x%3Dy&z=last" {
		t.Fatalf("encodeTaggingHeader = %q", got)
	}

	for _, bad := range [][]string{
		{"missing-equals"},
		{"=empty-key"},
		{"dup=1", "dup=2"},
	} {
		if _, err := parseTagPairs(bad); err == nil {
			t.Errorf("parseTagPairs(%v) unexpectedly succeeded", bad)
		}
	}
}

func TestBucketVersioningCommands(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucketWithType("ver-cas", "cas")
	env.createBucketWithType("ver-ft", "filetree")

	// 1. Unversioned CAS bucket (table, json, yaml) + explicit --access-key/--secret-key flags.
	out, errOut, code := execRootCmd(nil, "bucket", "versioning", "get", "ver-cas")
	if code != 0 {
		t.Fatalf("versioning get exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "BUCKET") || !strings.Contains(out, "ver-cas") || !strings.Contains(out, "Unversioned") {
		t.Fatalf("unexpected versioning get table output:\n%s", out)
	}

	// 2. Enable versioning with explicit --access-key / --secret-key flags (overrides blank env).
	t.Setenv("SNOWY_ACCESS_KEY_ID", "")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "")
	out, errOut, code = execRootCmd(nil, "bucket", "versioning", "enable", "ver-cas",
		"--addr", env.baseURL,
		"--access-key", env.accessKey,
		"--secret-key", env.secretKey,
		"-o", "json",
	)
	if code != 0 {
		t.Fatalf("versioning enable exited %d: %s", code, errOut)
	}
	var res bucketVersioningResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal json: %v (out=%q)", err, out)
	}
	if res.Bucket != "ver-cas" || res.Status != "Enabled" {
		t.Fatalf("unexpected enable json: %+v", res)
	}

	// Restore env credentials for subsequent calls.
	t.Setenv("SNOWY_ACCESS_KEY_ID", env.accessKey)
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", env.secretKey)

	// 3. Get in YAML after enabling.
	out, errOut, code = execRootCmd(nil, "bucket", "versioning", "get", "ver-cas", "-o", "yaml")
	if code != 0 {
		t.Fatalf("versioning get yaml exited %d: %s", code, errOut)
	}
	var yamlRes bucketVersioningResult
	if err := yaml.Unmarshal([]byte(out), &yamlRes); err != nil {
		t.Fatalf("unmarshal yaml: %v (out=%q)", err, out)
	}
	if yamlRes.Status != "Enabled" {
		t.Fatalf("yaml status = %q, want Enabled", yamlRes.Status)
	}

	// 4. Suspend versioning.
	out, errOut, code = execRootCmd(nil, "bucket", "versioning", "suspend", "ver-cas")
	if code != 0 {
		t.Fatalf("versioning suspend exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "Suspended") {
		t.Fatalf("expected Suspended in output:\n%s", out)
	}

	// 5. Filetree bucket returns clear single-sentence 400 InvalidBucketState error.
	_, errOut, code = execRootCmd(nil, "bucket", "versioning", "enable", "ver-ft")
	if code == 0 {
		t.Fatal("expected filetree versioning enable to fail")
	}
	if !strings.Contains(errOut, "InvalidBucketState") {
		t.Fatalf("expected InvalidBucketState in stderr, got: %q", errOut)
	}
	if strings.Count(strings.TrimSpace(errOut), "\n") != 0 {
		t.Fatalf("expected single-line error for filetree versioning, got: %q", errOut)
	}
}

func TestBucketLifecycleCommands(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	t.Setenv("SNOWY_TOKEN", env.adminTok)
	env.createBucketWithType("lc-bkt", "cas")

	// 1. Get before setting returns clear 404 NoSuchLifecycleConfiguration message (table & xml).
	for _, fmtArg := range []string{"table", "xml"} {
		_, errOut, code := execRootCmd(nil, "bucket", "lifecycle", "get", "lc-bkt", "-o", fmtArg)
		if code == 0 {
			t.Fatalf("lifecycle get (%s) unexpectedly succeeded on unconfigured bucket", fmtArg)
		}
		if !strings.Contains(errOut, "NoSuchLifecycleConfiguration") {
			t.Fatalf("lifecycle get (%s) stderr = %q, want NoSuchLifecycleConfiguration", fmtArg, errOut)
		}
	}

	// 2. Missing --file and empty stdin are rejected cleanly.
	_, errOut, code := execRootCmd(nil, "bucket", "lifecycle", "set", "lc-bkt")
	if code == 0 || !strings.Contains(errOut, "--file") {
		t.Fatalf("expected --file error, code=%d stderr=%q", code, errOut)
	}
	_, errOut, code = execRootCmd(strings.NewReader("   \n"), "bucket", "lifecycle", "set", "lc-bkt", "--file", "-")
	if code == 0 || !strings.Contains(errOut, "empty") {
		t.Fatalf("expected empty XML error, code=%d stderr=%q", code, errOut)
	}

	// 3. Set lifecycle from file with multiple rules (Expiration, Noncurrent, AbortMPU, And filter).
	xmlPath := filepath.Join(t.TempDir(), "lifecycle.xml")
	lifecycleXML := `<?xml version="1.0" encoding="UTF-8"?>
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>expire-logs</ID>
    <Filter>
      <And>
        <Prefix>logs/</Prefix>
        <Tag><Key>env</Key><Value>tmp</Value></Tag>
        <ObjectSizeGreaterThan>100</ObjectSizeGreaterThan>
      </And>
    </Filter>
    <Status>Enabled</Status>
    <Expiration><Days>30</Days></Expiration>
    <NoncurrentVersionExpiration>
      <NoncurrentDays>90</NoncurrentDays>
      <NewerNoncurrentVersions>2</NewerNoncurrentVersions>
    </NoncurrentVersionExpiration>
  </Rule>
  <Rule>
    <ID>abort-mpu</ID>
    <Filter/>
    <Status>Enabled</Status>
    <AbortIncompleteMultipartUpload>
      <DaysAfterInitiation>7</DaysAfterInitiation>
    </AbortIncompleteMultipartUpload>
  </Rule>
</LifecycleConfiguration>`
	if err := os.WriteFile(xmlPath, []byte(lifecycleXML), 0o600); err != nil {
		t.Fatalf("write lifecycle xml: %v", err)
	}

	out, errOut, code := execRootCmd(nil, "bucket", "lifecycle", "set", "lc-bkt", "--file", xmlPath)
	if code != 0 {
		t.Fatalf("lifecycle set from file exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "Updated lifecycle configuration for bucket lc-bkt.") {
		t.Fatalf("unexpected lifecycle set output: %q", out)
	}

	// 4. Get in table, json, yaml, and xml formats.
	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "get", "lc-bkt")
	if code != 0 {
		t.Fatalf("lifecycle get table exited %d: %s", code, errOut)
	}
	for _, want := range []string{"ID", "STATUS", "FILTER", "ACTIONS", "expire-logs", "prefix=logs/", "tag=env=tmp", "expire=30d", "noncurrent=90d (keep 2)", "abort-mpu", "(all)", "abort-mpu=7d"} {
		if !strings.Contains(out, want) {
			t.Fatalf("lifecycle get table missing %q:\n%s", want, out)
		}
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "get", "lc-bkt", "-o", "json")
	if code != 0 {
		t.Fatalf("lifecycle get json exited %d: %s", code, errOut)
	}
	var lcCfg cliLifecycleConfig
	if err := json.Unmarshal([]byte(out), &lcCfg); err != nil {
		t.Fatalf("unmarshal lifecycle json: %v\n%s", err, out)
	}
	if lcCfg.Bucket != "lc-bkt" || len(lcCfg.Rules) != 2 {
		t.Fatalf("unexpected lifecycle json: %+v", lcCfg)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "get", "lc-bkt", "-o", "yaml")
	if code != 0 {
		t.Fatalf("lifecycle get yaml exited %d: %s", code, errOut)
	}
	var lcYAML cliLifecycleConfig
	if err := yaml.Unmarshal([]byte(out), &lcYAML); err != nil {
		t.Fatalf("unmarshal lifecycle yaml: %v\n%s", err, out)
	}
	if len(lcYAML.Rules) != 2 {
		t.Fatalf("unexpected lifecycle yaml: %+v", lcYAML)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "get", "lc-bkt", "-o", "xml")
	if code != 0 {
		t.Fatalf("lifecycle get xml exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "<LifecycleConfiguration") || !strings.Contains(out, "<ID>expire-logs</ID>") {
		t.Fatalf("unexpected lifecycle xml:\n%s", out)
	}

	// 5. Set from stdin `-` in JSON mode.
	simpleXML := `<LifecycleConfiguration><Rule><ID>stdin-rule</ID><Filter><Prefix>tmp/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
	out, errOut, code = execRootCmd(strings.NewReader(simpleXML), "bucket", "lifecycle", "set", "lc-bkt", "--file", "-", "-o", "json")
	if code != 0 {
		t.Fatalf("lifecycle set stdin exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, `"configured": true`) {
		t.Fatalf("unexpected lifecycle set json: %s", out)
	}

	// 6. Control-plane `bucket lifecycle run --dry-run` in table, json, and yaml.
	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "run", "lc-bkt", "--dry-run")
	if code != 0 {
		t.Fatalf("lifecycle run --dry-run exited %d: %s", code, errOut)
	}
	for _, want := range []string{"BUCKET", "lc-bkt", "DRY_RUN", "true", "RULES_EVALUATED", "1", "BYTES_RECLAIMED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("lifecycle run table missing %q:\n%s", want, out)
		}
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "run", "lc-bkt", "--dry-run", "-o", "json")
	if code != 0 {
		t.Fatalf("lifecycle run --dry-run json exited %d: %s", code, errOut)
	}
	var runRes apiLifecycleRunResult
	if err := json.Unmarshal([]byte(out), &runRes); err != nil {
		t.Fatalf("unmarshal lifecycle run json: %v", err)
	}
	if runRes.Bucket != "lc-bkt" || !runRes.DryRun || runRes.RulesEvaluated != 1 {
		t.Fatalf("unexpected lifecycle run json: %+v", runRes)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "run", "lc-bkt", "-o", "yaml")
	if code != 0 {
		t.Fatalf("lifecycle run yaml exited %d: %s", code, errOut)
	}
	var runYAML apiLifecycleRunResult
	if err := yaml.Unmarshal([]byte(out), &runYAML); err != nil {
		t.Fatalf("unmarshal lifecycle run yaml: %v", err)
	}
	if runYAML.DryRun || runYAML.RulesEvaluated != 1 {
		t.Fatalf("unexpected lifecycle run yaml: %+v", runYAML)
	}

	// 7. Delete requires -y in non-TTY mode, then deletes cleanly.
	_, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "delete", "lc-bkt")
	if code == 0 || !strings.Contains(errOut, "-y") {
		t.Fatalf("expected non-TTY -y guard on lifecycle delete, code=%d stderr=%q", code, errOut)
	}

	out, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "delete", "lc-bkt", "-y")
	if code != 0 {
		t.Fatalf("lifecycle delete -y exited %d: %s", code, errOut)
	}
	if !strings.Contains(out, "Deleted lifecycle configuration for bucket lc-bkt.") {
		t.Fatalf("unexpected lifecycle delete output: %q", out)
	}

	_, errOut, code = execRootCmd(nil, "bucket", "lifecycle", "get", "lc-bkt")
	if code == 0 || !strings.Contains(errOut, "NoSuchLifecycleConfiguration") {
		t.Fatalf("expected NoSuchLifecycleConfiguration after delete, code=%d stderr=%q", code, errOut)
	}
}

func TestS3VersioningTaggingAndMvFallback(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucketWithType("ver-s3", "cas")
	env.createBucketWithType("dest-s3", "cas")

	// Enable versioning on ver-s3.
	if _, errOut, code := execRootCmd(nil, "bucket", "versioning", "enable", "ver-s3"); code != 0 {
		t.Fatalf("enable versioning: %s", errOut)
	}

	// 1. Upload v1 with --tags (comma-separated and repeated) from local file.
	tmpDir := t.TempDir()
	v1Path := filepath.Join(tmpDir, "doc.txt")
	if err := os.WriteFile(v1Path, []byte("version-one"), 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	if _, stderr, err := execS3Cmd(nil, "cp", "--tags", "env=dev,tier=hot", "--tags", "owner=alice", v1Path, "s3://ver-s3/doc.txt"); err != nil {
		t.Fatalf("cp v1 with tags: %v (stderr=%s)", err, stderr)
	}

	// Check stat shows VersionId and TagCount in json, yaml, and table.
	statJSON, _, err := execS3Cmd(nil, "stat", "s3://ver-s3/doc.txt", "-o", "json")
	if err != nil {
		t.Fatalf("stat v1 json: %v", err)
	}
	var statV1 s3StatResult
	if err := json.Unmarshal([]byte(statJSON), &statV1); err != nil {
		t.Fatalf("unmarshal stat v1: %v", err)
	}
	if statV1.VersionID == "" || statV1.VersionID == "null" || statV1.TagCount != 3 {
		t.Fatalf("unexpected stat v1: %+v", statV1)
	}

	statTable, _, err := execS3Cmd(nil, "stat", "s3://ver-s3/doc.txt")
	if err != nil {
		t.Fatalf("stat v1 table: %v", err)
	}
	if !strings.Contains(statTable, "VersionId:") || !strings.Contains(statTable, statV1.VersionID) || !strings.Contains(statTable, "TagCount:") || !strings.Contains(statTable, "3") {
		t.Fatalf("stat table missing VersionId/TagCount:\n%s", statTable)
	}

	// 2. Upload v2 from stdin (single PutObject) with tags, and v3 via multipart stdin with tags.
	if _, stderr, err := execS3Cmd(strings.NewReader("version-two-body"), "cp", "--tags", "env=staging", "-", "s3://ver-s3/doc.txt"); err != nil {
		t.Fatalf("cp v2 stdin: %v (stderr=%s)", err, stderr)
	}

	prevChunk := s3MultipartChunkSize
	s3MultipartChunkSize = 5 * 1024 * 1024
	t.Cleanup(func() { s3MultipartChunkSize = prevChunk })
	// Use a small chunk threshold only if server allows? S3 requires 5 MiB min part except last part, so send 5 MiB + 16 bytes for real multipart upload.
	mpuBody := bytes.Repeat([]byte("m"), 5*1024*1024+16)
	if _, stderr, err := execS3Cmd(bytes.NewReader(mpuBody), "cp", "--tags", "upload=mpu", "-", "s3://ver-s3/mpu.bin"); err != nil {
		t.Fatalf("cp multipart stdin with tags: %v (stderr=%s)", err, stderr)
	}
	mpuTagOut, _, err := execS3Cmd(nil, "tag", "get", "s3://ver-s3/mpu.bin", "-o", "json")
	if err != nil {
		t.Fatalf("tag get mpu.bin: %v", err)
	}
	if !strings.Contains(mpuTagOut, `"key": "upload"`) || !strings.Contains(mpuTagOut, `"value": "mpu"`) {
		t.Fatalf("multipart upload tags missing: %s", mpuTagOut)
	}

	// Also upload a sibling key doc.txt.bak and a key with control chars to test exact-key --all-versions and escaping.
	if _, _, err := execS3Cmd(strings.NewReader("sibling"), "cp", "-", "s3://ver-s3/doc.txt.bak"); err != nil {
		t.Fatalf("cp sibling: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("ctrl"), "cp", "-", "s3://ver-s3/ctrl\nline\tkey.txt"); err != nil {
		t.Fatalf("cp control-char key: %v", err)
	}

	// Create a delete marker on doc.txt.
	if _, _, err := execS3Cmd(nil, "rm", "s3://ver-s3/doc.txt"); err != nil {
		t.Fatalf("rm delete marker: %v", err)
	}

	// 3. `s3 ls --versions` in table, json, yaml (verifying delete marker, IsLatest, and escaped control chars).
	lsVerTable, _, err := execS3Cmd(nil, "ls", "--versions", "s3://ver-s3/")
	if err != nil {
		t.Fatalf("ls --versions table: %v", err)
	}
	for _, want := range []string{"KEY", "VERSION_ID", "LATEST", "[DELETE MARKER]", statV1.VersionID, `ctrl\nline\tkey.txt`} {
		if !strings.Contains(lsVerTable, want) {
			t.Fatalf("ls --versions table missing %q:\n%s", want, lsVerTable)
		}
	}
	if strings.Contains(lsVerTable, "ctrl\nline") {
		t.Fatalf("ls --versions table leaked raw newline control byte:\n%q", lsVerTable)
	}

	lsVerJSON, _, err := execS3Cmd(nil, "ls", "--versions", "s3://ver-s3/doc.txt", "-o", "json")
	if err != nil {
		t.Fatalf("ls --versions json: %v", err)
	}
	var verItems []s3VersionListItem
	if err := json.Unmarshal([]byte(lsVerJSON), &verItems); err != nil {
		t.Fatalf("unmarshal ls --versions json: %v", err)
	}
	var dmVersionID, v2VersionID string
	for _, it := range verItems {
		if it.Key != "doc.txt" {
			continue
		}
		if it.IsDeleteMarker {
			dmVersionID = it.VersionID
		} else if it.VersionID != statV1.VersionID {
			v2VersionID = it.VersionID
		}
	}
	if dmVersionID == "" || v2VersionID == "" {
		t.Fatalf("expected delete marker and v2 in ls --versions json: %+v", verItems)
	}

	// 4. `s3 stat --version-id` on noncurrent v1.
	statOldOut, _, err := execS3Cmd(nil, "stat", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", "-o", "yaml")
	if err != nil {
		t.Fatalf("stat --version-id v1: %v", err)
	}
	var statOld s3StatResult
	if err := yaml.Unmarshal([]byte(statOldOut), &statOld); err != nil {
		t.Fatalf("unmarshal stat yaml: %v", err)
	}
	if statOld.VersionID != statV1.VersionID || statOld.Size != int64(len("version-one")) || statOld.TagCount != 3 {
		t.Fatalf("unexpected stat --version-id result: %+v", statOld)
	}

	// 5. `s3 cp --version-id` to stdout `-`, to local file, and to another S3 key with `--tags` (REPLACE).
	stdoutV1, _, err := execS3Cmd(nil, "cp", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", "-")
	if err != nil || stdoutV1 != "version-one" {
		t.Fatalf("cp --version-id stdout = (%q, %v), want version-one", stdoutV1, err)
	}
	dlPath := filepath.Join(tmpDir, "restored-v1.txt")
	if _, _, err := execS3Cmd(nil, "cp", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", dlPath); err != nil {
		t.Fatalf("cp --version-id local file: %v", err)
	}
	gotBytes, err := os.ReadFile(dlPath)
	if err != nil || string(gotBytes) != "version-one" {
		t.Fatalf("downloaded v1 content = (%q, %v)", string(gotBytes), err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--version-id", statV1.VersionID, "--tags", "copied=yes", "s3://ver-s3/doc.txt", "s3://dest-s3/from-v1.txt"); err != nil {
		t.Fatalf("cp --version-id S3->S3 with tags: %v", err)
	}
	copiedBody, _, err := execS3Cmd(nil, "cp", "s3://dest-s3/from-v1.txt", "-")
	if err != nil || copiedBody != "version-one" {
		t.Fatalf("copied v1 body = (%q, %v)", copiedBody, err)
	}
	copiedTags, _, err := execS3Cmd(nil, "tag", "get", "s3://dest-s3/from-v1.txt", "-o", "json")
	if err != nil || !strings.Contains(copiedTags, `"key": "copied"`) || strings.Contains(copiedTags, `"owner"`) {
		t.Fatalf("expected replaced tags on S3->S3 copy, got: %s (err=%v)", copiedTags, err)
	}

	// 6. `s3 tag get|set|rm` (including --version-id and empty tag set behavior).
	if _, _, err := execS3Cmd(nil, "tag", "set", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", "env=prod", "team=core"); err != nil {
		t.Fatalf("tag set v1: %v", err)
	}
	tagV1Table, _, err := execS3Cmd(nil, "tag", "get", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt")
	if err != nil {
		t.Fatalf("tag get v1: %v", err)
	}
	if !strings.Contains(tagV1Table, "env") || !strings.Contains(tagV1Table, "prod") || !strings.Contains(tagV1Table, "team") {
		t.Fatalf("unexpected tag get table:\n%s", tagV1Table)
	}
	// Verify v2 tags were untouched.
	tagV2JSON, _, err := execS3Cmd(nil, "tag", "get", "--version-id", v2VersionID, "s3://ver-s3/doc.txt", "-o", "json")
	if err != nil || !strings.Contains(tagV2JSON, `"value": "staging"`) {
		t.Fatalf("v2 tags unexpectedly changed: %s (err=%v)", tagV2JSON, err)
	}

	// Delete tags on v1 and check empty outputs (table stderr notice, json/yaml `[]`).
	rmTagOut, _, err := execS3Cmd(nil, "tag", "rm", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt")
	if err != nil || !strings.Contains(rmTagOut, statV1.VersionID) {
		t.Fatalf("tag rm v1 = (%q, %v)", rmTagOut, err)
	}
	emptyOut, emptyErr, err := execS3Cmd(nil, "tag", "get", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt")
	if err != nil || emptyOut != "" || !strings.Contains(emptyErr, "No tags found.") {
		t.Fatalf("empty tag get table = (out=%q, err=%q, %v)", emptyOut, emptyErr, err)
	}
	emptyJSON, _, err := execS3Cmd(nil, "tag", "get", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", "-o", "json")
	if err != nil || strings.TrimSpace(emptyJSON) != "[]" {
		t.Fatalf("empty tag get json = (%q, %v)", emptyJSON, err)
	}
	emptyYAML, _, err := execS3Cmd(nil, "tag", "get", "--version-id", statV1.VersionID, "s3://ver-s3/doc.txt", "-o", "yaml")
	if err != nil || strings.TrimSpace(emptyYAML) != "[]" {
		t.Fatalf("empty tag get yaml = (%q, %v)", emptyYAML, err)
	}

	// Invalid tag pair rejected.
	if _, _, err := execS3Cmd(nil, "tag", "set", "s3://ver-s3/doc.txt.bak", "not-a-pair"); err == nil {
		t.Fatal("expected tag set to reject invalid pair")
	}

	// 7. `s3 rm --version-id` removes the delete marker, restoring v2 as latest.
	rmDMOut, _, err := execS3Cmd(nil, "rm", "--version-id", dmVersionID, "s3://ver-s3/doc.txt")
	if err != nil || !strings.Contains(rmDMOut, dmVersionID) {
		t.Fatalf("rm delete marker = (%q, %v)", rmDMOut, err)
	}
	restoredBody, _, err := execS3Cmd(nil, "cp", "s3://ver-s3/doc.txt", "-")
	if err != nil || restoredBody != "version-two-body" {
		t.Fatalf("after deleting delete marker, got (%q, %v), want version-two-body", restoredBody, err)
	}

	// 8. `s3 mv` on versioned bucket falls back cleanly from 400 InvalidBucketState RenameObject to CopyObject+DeleteObject.
	if _, _, err := execS3Cmd(strings.NewReader("move-me"), "cp", "-", "s3://ver-s3/mv/a.txt"); err != nil {
		t.Fatalf("cp mv/a.txt: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("move-me-2"), "cp", "-", "s3://ver-s3/mv/b.txt"); err != nil {
		t.Fatalf("cp mv/b.txt: %v", err)
	}
	if _, stderr, err := execS3Cmd(nil, "mv", "s3://ver-s3/mv/a.txt", "s3://ver-s3/mv/a-moved.txt"); err != nil {
		t.Fatalf("s3 mv fallback single: %v (stderr=%s)", err, stderr)
	}
	movedBody, _, err := execS3Cmd(nil, "cp", "s3://ver-s3/mv/a-moved.txt", "-")
	if err != nil || movedBody != "move-me" {
		t.Fatalf("moved object body = (%q, %v)", movedBody, err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://ver-s3/mv/a.txt"); err == nil {
		t.Fatal("expected source mv/a.txt to have delete marker (404) after mv")
	}
	// Recursive mv fallback within versioned bucket.
	if _, stderr, err := execS3Cmd(nil, "mv", "--recursive", "s3://ver-s3/mv/", "s3://ver-s3/mv-dest/"); err != nil {
		t.Fatalf("s3 mv --recursive fallback: %v (stderr=%s)", err, stderr)
	}
	movedRecBody, _, err := execS3Cmd(nil, "cp", "s3://ver-s3/mv-dest/b.txt", "-")
	if err != nil || movedRecBody != "move-me-2" {
		t.Fatalf("recursive moved body = (%q, %v)", movedRecBody, err)
	}

	// 9. `s3 rm --all-versions` enforces non-TTY -y guard and only deletes exact key when not --recursive.
	if _, _, err := execS3Cmd(nil, "rm", "--all-versions", "s3://ver-s3/doc.txt"); err == nil || !strings.Contains(err.Error(), "-y") {
		t.Fatalf("expected -y guard on rm --all-versions, got: %v", err)
	}
	rmAllOut, _, err := execS3Cmd(nil, "rm", "--all-versions", "-y", "s3://ver-s3/doc.txt")
	if err != nil {
		t.Fatalf("rm --all-versions -y doc.txt: %v", err)
	}
	if !strings.Contains(rmAllOut, statV1.VersionID) || !strings.Contains(rmAllOut, v2VersionID) {
		t.Fatalf("expected both versions in rm --all-versions output:\n%s", rmAllOut)
	}
	// Sibling key doc.txt.bak must still exist!
	if _, _, err := execS3Cmd(nil, "stat", "s3://ver-s3/doc.txt.bak"); err != nil {
		t.Fatalf("sibling key doc.txt.bak was unexpectedly deleted: %v", err)
	}

	// Recursive --all-versions -y purges entire bucket.
	if _, _, err := execS3Cmd(nil, "rm", "--recursive", "--all-versions", "-y", "s3://ver-s3"); err != nil {
		t.Fatalf("rm --recursive --all-versions -y: %v", err)
	}
	afterPurge, _, err := execS3Cmd(nil, "ls", "--versions", "s3://ver-s3", "-o", "json")
	if err != nil || strings.TrimSpace(afterPurge) != "[]" {
		t.Fatalf("expected empty versions list after recursive --all-versions purge, got: %q (err=%v)", afterPurge, err)
	}

	// 10. Dynamic tab completion works on `s3 tag get|set|rm`.
	if _, _, err := execS3Cmd(strings.NewReader("comp"), "cp", "-", "s3://dest-s3/tagged.txt"); err != nil {
		t.Fatalf("cp for completion: %v", err)
	}
	for _, sub := range []string{"get", "set", "rm"} {
		compOut, _, code := execRootCmd(nil, "__complete", "s3", "tag", sub, "s3://dest-s3/ta")
		if code != 0 || !strings.Contains(compOut, "s3://dest-s3/tagged.txt") {
			t.Fatalf("completion for s3 tag %s failed: code=%d out=%q", sub, code, compOut)
		}
	}

	// 11. Flag validation guards.
	for _, badArgs := range [][]string{
		{"ls", "--versions"},
		{"cp", "--version-id", "v1", "--recursive", "s3://dest-s3/a", tmpDir},
		{"cp", "--version-id", "v1", v1Path, "s3://dest-s3/a"},
		{"cp", "--tags", "k=v", "s3://dest-s3/tagged.txt", tmpDir},
		{"rm", "--version-id", "v1", "--all-versions", "s3://dest-s3/tagged.txt"},
		{"rm", "--version-id", "v1", "--recursive", "s3://dest-s3/"},
	} {
		if _, _, err := execS3Cmd(nil, badArgs...); err == nil {
			t.Errorf("s3 %v unexpectedly succeeded", badArgs)
		}
	}
}

func TestRunS3RmAllVersionsRelistsFromStartAcrossPages(t *testing.T) {
	t.Parallel()

	type verEntry struct {
		Key       string
		VersionID string
		IsMarker  bool
	}

	var (
		mu             sync.Mutex
		listCalls      int
		seenKeyMarkers []string
		seenVIDMarkers []string
		entries        = []verEntry{
			{Key: "big.txt", VersionID: "v3"},
			{Key: "big.txt", VersionID: "v2", IsMarker: true},
			{Key: "big.txt", VersionID: "v1"},
			{Key: "big.txt.keep", VersionID: "k1"},
		}
		stalledDelete bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		q := r.URL.Query()
		if r.Method == http.MethodGet && q.Has("versions") {
			listCalls++
			seenKeyMarkers = append(seenKeyMarkers, q.Get("key-marker"))
			seenVIDMarkers = append(seenVIDMarkers, q.Get("version-id-marker"))

			// Simulate a 2-entry page cap so big.txt spans multiple ListObjectVersions pages.
			const pageLimit = 2
			pageEntries := entries
			isTruncated := false
			nextKey := ""
			nextVID := ""
			if len(pageEntries) > pageLimit {
				pageEntries = pageEntries[:pageLimit]
				isTruncated = true
				last := pageEntries[len(pageEntries)-1]
				nextKey = last.Key
				nextVID = last.VersionID
			}

			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bkt</Name>`)
			fmt.Fprintf(&sb, "<IsTruncated>%t</IsTruncated>", isTruncated)
			if isTruncated {
				fmt.Fprintf(&sb, "<NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>%s</NextVersionIdMarker>", nextKey, nextVID)
			}
			for _, e := range pageEntries {
				if e.IsMarker {
					fmt.Fprintf(&sb, "<DeleteMarker><Key>%s</Key><VersionId>%s</VersionId><IsLatest>false</IsLatest><LastModified>2026-12-07T00:00:00Z</LastModified></DeleteMarker>", e.Key, e.VersionID)
				} else {
					fmt.Fprintf(&sb, "<Version><Key>%s</Key><VersionId>%s</VersionId><IsLatest>false</IsLatest><LastModified>2026-12-07T00:00:00Z</LastModified><ETag>\"abc\"</ETag><Size>3</Size></Version>", e.Key, e.VersionID)
				}
			}
			sb.WriteString(`</ListVersionsResult>`)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(sb.String()))
			return
		}

		if r.Method == http.MethodPost && q.Has("delete") {
			var req struct {
				Objects []struct {
					Key       string `xml:"Key"`
					VersionID string `xml:"VersionId"`
				} `xml:"Object"`
			}
			if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
			if !stalledDelete {
				for _, obj := range req.Objects {
					for i := 0; i < len(entries); i++ {
						if entries[i].Key == obj.Key && entries[i].VersionID == obj.VersionID {
							entries = append(entries[:i], entries[i+1:]...)
							fmt.Fprintf(&sb, "<Deleted><Key>%s</Key><VersionId>%s</VersionId></Deleted>", obj.Key, obj.VersionID)
							break
						}
					}
				}
			}
			sb.WriteString(`</DeleteResult>`)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(sb.String()))
			return
		}

		http.NotFound(w, r)
	}))
	defer srv.Close()

	client, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr:            srv.URL,
		AccessKeyID:     "test-ak",
		SecretAccessKey: "test-sk",
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()

	var out bytes.Buffer
	if err := runS3RmAllVersions(context.Background(), client, S3URI{Bucket: "bkt", Key: "big.txt"}, false, false, &out); err != nil {
		t.Fatalf("runS3RmAllVersions: %v", err)
	}

	mu.Lock()
	gotListCalls := listCalls
	gotRemaining := append([]verEntry(nil), entries...)
	gotKeyMarkers := append([]string(nil), seenKeyMarkers...)
	gotVIDMarkers := append([]string(nil), seenVIDMarkers...)
	mu.Unlock()

	if gotListCalls != 2 {
		t.Fatalf("ListObjectVersions calls = %d, want 2", gotListCalls)
	}
	for i := range gotKeyMarkers {
		if gotKeyMarkers[i] != "" || gotVIDMarkers[i] != "" {
			t.Fatalf("call %d passed stale markers (key=%q, vid=%q), want empty markers on re-list", i, gotKeyMarkers[i], gotVIDMarkers[i])
		}
	}
	if len(gotRemaining) != 1 || gotRemaining[0].Key != "big.txt.keep" {
		t.Fatalf("remaining entries = %+v, want only big.txt.keep", gotRemaining)
	}
	for _, want := range []string{"(version v3)", "(version v2)", "(version v1)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}

	// Verify progress guard fails cleanly instead of looping forever if DeleteObjects deletes nothing.
	mu.Lock()
	stalledDelete = true
	mu.Unlock()
	if err := runS3RmAllVersions(context.Background(), client, S3URI{Bucket: "bkt", Key: "big.txt.keep"}, false, false, &out); err == nil || !strings.Contains(err.Error(), "progress") {
		t.Fatalf("stalled delete err = %v, want progress-guard error", err)
	}
}

func TestS3StatDisplaysLifecycleExpirationHeader(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucketWithType("lc-stat-bkt", "cas")

	tmp := t.TempDir()
	lcFile := filepath.Join(tmp, "lifecycle.xml")
	lcXML := `<?xml version="1.0" encoding="UTF-8"?>
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>expire-logs</ID>
    <Filter><Prefix>logs/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><Date>2028-01-15T00:00:00Z</Date></Expiration>
  </Rule>
</LifecycleConfiguration>`
	if err := os.WriteFile(lcFile, []byte(lcXML), 0o600); err != nil {
		t.Fatalf("WriteFile lifecycle.xml: %v", err)
	}
	if _, stderr, code := execRootCmd(nil, "bucket", "lifecycle", "set", "lc-stat-bkt", "--file", lcFile); code != 0 {
		t.Fatalf("bucket lifecycle set failed (%d): %s", code, stderr)
	}

	// Upload matching and non-matching objects.
	if _, stderr, code := execRootCmd(strings.NewReader("log-body"), "s3", "cp", "-", "s3://lc-stat-bkt/logs/app.log"); code != 0 {
		t.Fatalf("s3 cp logs/app.log failed (%d): %s", code, stderr)
	}
	if _, stderr, code := execRootCmd(strings.NewReader("keep-body"), "s3", "cp", "-", "s3://lc-stat-bkt/keep/file.txt"); code != 0 {
		t.Fatalf("s3 cp keep/file.txt failed (%d): %s", code, stderr)
	}

	const wantExpiration = `expiry-date="Sat, 15 Jan 2028 00:00:00 GMT", rule-id="expire-logs"`

	// Table output shows Expiration row for matching object.
	out, stderr, code := execRootCmd(nil, "s3", "stat", "s3://lc-stat-bkt/logs/app.log")
	if code != 0 {
		t.Fatalf("s3 stat table failed (%d): %s", code, stderr)
	}
	if !strings.Contains(out, "Expiration:") || !strings.Contains(out, wantExpiration) {
		t.Fatalf("s3 stat table missing Expiration=%q:\n%s", wantExpiration, out)
	}

	// JSON output includes expiration field.
	out, stderr, code = execRootCmd(nil, "s3", "stat", "s3://lc-stat-bkt/logs/app.log", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat json failed (%d): %s", code, stderr)
	}
	var statJSON s3StatResult
	if err := json.Unmarshal([]byte(out), &statJSON); err != nil {
		t.Fatalf("unmarshal s3 stat json: %v\n%s", err, out)
	}
	if statJSON.Expiration != wantExpiration {
		t.Fatalf("json expiration = %q, want %q", statJSON.Expiration, wantExpiration)
	}

	// YAML output includes expiration field.
	out, stderr, code = execRootCmd(nil, "s3", "stat", "s3://lc-stat-bkt/logs/app.log", "-o", "yaml")
	if code != 0 {
		t.Fatalf("s3 stat yaml failed (%d): %s", code, stderr)
	}
	var statYAML s3StatResult
	if err := yaml.Unmarshal([]byte(out), &statYAML); err != nil {
		t.Fatalf("unmarshal s3 stat yaml: %v\n%s", err, out)
	}
	if statYAML.Expiration != wantExpiration {
		t.Fatalf("yaml expiration = %q, want %q", statYAML.Expiration, wantExpiration)
	}

	// Non-matching object omits Expiration from table and JSON.
	out, stderr, code = execRootCmd(nil, "s3", "stat", "s3://lc-stat-bkt/keep/file.txt")
	if code != 0 {
		t.Fatalf("s3 stat unmatched table failed (%d): %s", code, stderr)
	}
	if strings.Contains(out, "Expiration:") {
		t.Fatalf("unmatched s3 stat table unexpectedly included Expiration:\n%s", out)
	}
	out, stderr, code = execRootCmd(nil, "s3", "stat", "s3://lc-stat-bkt/keep/file.txt", "-o", "json")
	if code != 0 {
		t.Fatalf("s3 stat unmatched json failed (%d): %s", code, stderr)
	}
	if strings.Contains(out, `"expiration"`) {
		t.Fatalf("unmatched s3 stat json unexpectedly included expiration:\n%s", out)
	}
}
