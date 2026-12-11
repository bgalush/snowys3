package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/tests"
)

func TestS3RmGlobMatcherUnit(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		pattern string
		relKey  string
		want    bool
	}{
		{"*.log", "a.log", true},
		{"*.log", "sub/dir/b.log", true},
		{"*.log", "sub/dir/b.txt", false},
		{"sub/*.log", "sub/b.log", true},
		{"sub/*.log", "other/b.log", false},
		{"sub/*.log", "sub/nested/b.log", false},
		{"sub/**/*.log", "sub/b.log", true},
		{"sub/**/*.log", "sub/nested/deep/b.log", true},
		{"sub/**/*.log", "other/nested/b.log", false},
		{"**", "anything/at/all.bin", true},
	} {
		if got := matchS3RmGlob(tc.pattern, tc.relKey); got != tc.want {
			t.Errorf("matchS3RmGlob(%q, %q) = %v, want %v", tc.pattern, tc.relKey, got, tc.want)
		}
	}

	if _, err := parseS3RmGlobFilter([]string{"[bad"}, nil); err == nil {
		t.Fatal("expected error for malformed --include glob")
	}
	if _, err := parseS3RmGlobFilter(nil, []string{""}); err == nil {
		t.Fatal("expected error for empty --exclude glob")
	}
}

func TestS3RmDryRunAndGlobFilters(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "rmflt", "cas")

	seedKeys := []string{
		"logs/a.log",
		"logs/b.tmp",
		"logs/sub/c.log",
		"logs/sub/debug-1.log",
		"logs/keep.txt",
	}
	for _, k := range seedKeys {
		if _, stderr, err := execS3Cmd(strings.NewReader("data-"+k), "cp", "-", "s3://rmflt/"+k); err != nil {
			t.Fatalf("seed %s: %v (%s)", k, err, stderr)
		}
	}

	// 1. Recursive --dry-run with --include and --exclude skips confirmation and deletes nothing.
	res := execCLI(nil, "s3", "rm", "s3://rmflt/logs/", "-r", "--include", "*.log", "--exclude", "debug-*.log", "--dry-run", "-o", "json")
	if res.Code != ExitOK {
		t.Fatalf("rm --dry-run json failed (%d): %s", res.Code, res.Stderr)
	}
	var dryBatch s3RmBatchResult
	if err := json.Unmarshal([]byte(res.Stdout), &dryBatch); err != nil {
		t.Fatalf("decode dry-run json: %v\n%s", err, res.Stdout)
	}
	if dryBatch.Deleted || !dryBatch.DryRun || dryBatch.Count != 2 {
		t.Fatalf("dryBatch = %+v, want deleted=false dry_run=true count=2", dryBatch)
	}

	// Table dry-run prints "Would delete ...".
	tableDry := execCLI(nil, "s3", "rm", "s3://rmflt/logs/", "-r", "--include", "*.log", "--exclude", "debug-*.log", "--dry-run")
	if tableDry.Code != ExitOK || !strings.Contains(tableDry.Stdout, "Would delete s3://rmflt/logs/a.log.") {
		t.Fatalf("rm --dry-run table = %+v", tableDry)
	}

	// Single-object --dry-run does not mutate.
	singleDry := execCLI(nil, "s3", "rm", "s3://rmflt/logs/keep.txt", "--dry-run", "-o", "json")
	if singleDry.Code != ExitOK || !strings.Contains(singleDry.Stdout, `"dry_run": true`) || !strings.Contains(singleDry.Stdout, `"deleted": false`) {
		t.Fatalf("single rm --dry-run = %+v", singleDry)
	}

	// 2. Real recursive filtered delete removes only matching keys.
	delRes := execCLI(nil, "s3", "rm", "s3://rmflt/logs/", "-r", "--include", "*.log", "--exclude", "debug-*.log", "-y", "-o", "json")
	if delRes.Code != ExitOK {
		t.Fatalf("filtered rm failed (%d): %s", delRes.Code, delRes.Stderr)
	}
	var realBatch s3RmBatchResult
	if err := json.Unmarshal([]byte(delRes.Stdout), &realBatch); err != nil || !realBatch.Deleted || realBatch.DryRun || realBatch.Count != 2 {
		t.Fatalf("realBatch = (%+v, err=%v)", realBatch, err)
	}

	remainingOut, _, err := execS3Cmd(nil, "ls", "s3://rmflt/logs/", "-r", "-q")
	if err != nil {
		t.Fatalf("ls remaining: %v", err)
	}
	gotRem := strings.Fields(remainingOut)
	wantRem := []string{"logs/b.tmp", "logs/keep.txt", "logs/sub/debug-1.log"}
	if !slices.Equal(gotRem, wantRem) {
		t.Fatalf("remaining keys = %v, want %v", gotRem, wantRem)
	}

	// 3. Flag validation errors return ExitUsage.
	for _, bad := range [][]string{
		{"s3", "rm", "s3://rmflt/logs/keep.txt", "--include", "*.txt"},
		{"s3", "rm", "s3://rmflt/logs/", "-r", "--include", "[invalid", "-y"},
	} {
		if r := execCLI(nil, bad...); r.Code != ExitUsage {
			t.Errorf("%v exit = %d, want %d (stderr=%q)", bad, r.Code, ExitUsage, r.Stderr)
		}
	}
}

func TestS3RmAllVersionsDryRunAndFiltered(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "rmver", "cas")
	if res := execCLI(nil, "bucket", "versioning", "enable", "rmver"); res.Code != ExitOK {
		t.Fatalf("enable versioning: %s", res.Stderr)
	}

	for _, k := range []string{"drop.tmp", "drop.tmp", "stay.txt"} {
		if _, _, err := execS3Cmd(strings.NewReader("v-"+k), "cp", "-", "s3://rmver/"+k); err != nil {
			t.Fatalf("seed %s: %v", k, err)
		}
	}

	dry := execCLI(nil, "s3", "rm", "s3://rmver/", "-r", "--all-versions", "--include", "*.tmp", "--dry-run", "-o", "json")
	if dry.Code != ExitOK {
		t.Fatalf("all-versions dry-run failed (%d): %s", dry.Code, dry.Stderr)
	}
	var dryRes s3RmBatchResult
	if err := json.Unmarshal([]byte(dry.Stdout), &dryRes); err != nil || dryRes.Deleted || !dryRes.DryRun || dryRes.Count != 2 {
		t.Fatalf("all-versions dryRes = (%+v, err=%v)", dryRes, err)
	}

	real := execCLI(nil, "s3", "rm", "s3://rmver/", "-r", "--all-versions", "--include", "*.tmp", "-y", "-o", "json")
	if real.Code != ExitOK {
		t.Fatalf("all-versions filtered rm failed (%d): %s", real.Code, real.Stderr)
	}
	var realRes s3RmBatchResult
	if err := json.Unmarshal([]byte(real.Stdout), &realRes); err != nil || !realRes.Deleted || realRes.Count != 2 {
		t.Fatalf("all-versions realRes = (%+v, err=%v)", realRes, err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://rmver/stay.txt"); err != nil {
		t.Fatalf("stay.txt should remain intact: %v", err)
	}
}

func TestS3StatPartNumber(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "statpart", "cas")

	const part1Size = 5 * 1024 * 1024
	const part2Size = 1024
	payload := make([]byte, part1Size+part2Size)
	if _, _, err := execS3Cmd(bytes.NewReader(payload), "cp", "-", "s3://statpart/multi.bin"); err != nil {
		t.Fatalf("seed multipart object: %v", err)
	}

	// Part 1 JSON + table.
	p1JSON := execCLI(nil, "s3", "stat", "s3://statpart/multi.bin", "--part-number", "1", "-o", "json")
	if p1JSON.Code != ExitOK {
		t.Fatalf("stat --part-number 1 json failed (%d): %s", p1JSON.Code, p1JSON.Stderr)
	}
	var st1 s3StatResult
	if err := json.Unmarshal([]byte(p1JSON.Stdout), &st1); err != nil {
		t.Fatalf("decode stat part 1: %v", err)
	}
	if st1.PartsCount != 2 || st1.Size != part1Size {
		t.Fatalf("part 1 stat = %+v, want parts_count=2 size=%d", st1, part1Size)
	}

	// Part 2 YAML + table.
	p2YAML := execCLI(nil, "s3", "stat", "s3://statpart/multi.bin", "--part-number", "2", "-o", "yaml")
	if p2YAML.Code != ExitOK {
		t.Fatalf("stat --part-number 2 yaml failed (%d): %s", p2YAML.Code, p2YAML.Stderr)
	}
	var st2 s3StatResult
	if err := yaml.Unmarshal([]byte(p2YAML.Stdout), &st2); err != nil || st2.PartsCount != 2 || st2.Size != part2Size {
		t.Fatalf("part 2 yaml stat = (%+v, err=%v), want parts_count=2 size=%d", st2, err, part2Size)
	}

	p2Table := execCLI(nil, "s3", "stat", "s3://statpart/multi.bin", "--part-number", "2")
	if p2Table.Code != ExitOK || !strings.Contains(p2Table.Stdout, "PARTS_COUNT") {
		t.Fatalf("stat --part-number 2 table = %+v", p2Table)
	}

	for _, bad := range []string{"0", "10001"} {
		if r := execCLI(nil, "s3", "stat", "s3://statpart/multi.bin", "--part-number", bad); r.Code != ExitUsage {
			t.Errorf("stat --part-number %s exit = %d, want %d", bad, r.Code, ExitUsage)
		}
	}
}

func seedMultipartUploadsForTest(t *testing.T, env *liveCLIEnv, bucket string) (uploadID1, uploadID2 string) {
	t.Helper()
	client, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr: env.BaseURL, AccessKeyID: env.AccessKey, SecretAccessKey: env.SecretKey,
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()

	u1, err := client.CreateMultipartUpload(context.Background(), &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("uploads/big.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload 1: %v", err)
	}
	u2, err := client.CreateMultipartUpload(context.Background(), &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("uploads/other.bin"),
	})
	if err != nil {
		t.Fatalf("CreateMultipartUpload 2: %v", err)
	}
	for partNum := int32(1); partNum <= 2; partNum++ {
		if _, err := client.UploadPart(context.Background(), &s3.UploadPartInput{
			Bucket:     aws.String(bucket),
			Key:        aws.String("uploads/big.bin"),
			UploadId:   u1.UploadId,
			PartNumber: aws.Int32(partNum),
			Body:       bytes.NewReader([]byte(fmt.Sprintf("part-%d-body", partNum))),
		}); err != nil {
			t.Fatalf("UploadPart %d: %v", partNum, err)
		}
	}
	return aws.ToString(u1.UploadId), aws.ToString(u2.UploadId)
}

func TestS3MultipartListPartsAndAbort(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "mpbkt", "cas")

	uid1, uid2 := seedMultipartUploadsForTest(t, env, "mpbkt")

	// 1. list & ls alias, table / json / yaml / -q.
	listJSON := execCLI(nil, "s3", "multipart", "ls", "s3://mpbkt/", "-o", "json")
	var uploads []s3MultipartUploadItem
	if listJSON.Code != ExitOK || json.Unmarshal([]byte(listJSON.Stdout), &uploads) != nil || len(uploads) != 2 {
		t.Fatalf("multipart ls json = (%+v, %+v)", listJSON, uploads)
	}
	listQuiet := execCLI(nil, "s3", "multipart", "list", "s3://mpbkt/uploads/big", "-q")
	if listQuiet.Code != ExitOK || strings.TrimSpace(listQuiet.Stdout) != uid1 {
		t.Fatalf("multipart list -q = %+v, want %q", listQuiet, uid1)
	}

	// 2. parts: json, -q, and dynamic --upload-id completion.
	partsJSON := execCLI(nil, "s3", "multipart", "parts", "s3://mpbkt/uploads/big.bin", "--upload-id", uid1, "-o", "json")
	var parts []s3MultipartPartItem
	if partsJSON.Code != ExitOK || json.Unmarshal([]byte(partsJSON.Stdout), &parts) != nil || len(parts) != 2 || parts[0].PartNumber != 1 || parts[1].PartNumber != 2 {
		t.Fatalf("multipart parts json = (%+v, %+v)", partsJSON, parts)
	}
	partsQuiet := execCLI(nil, "s3", "multipart", "parts", "s3://mpbkt/uploads/big.bin", "--upload-id", uid1, "-q")
	if partsQuiet.Code != ExitOK || partsQuiet.Stdout != "1\n2\n" {
		t.Fatalf("multipart parts -q = %+v, want 1\\n2\\n", partsQuiet)
	}
	comp := execCLI(nil, "__complete", "s3", "multipart", "parts", "s3://mpbkt/uploads/big.bin", "--upload-id", "")
	if comp.Code != ExitOK || !strings.Contains(comp.Stdout, uid1) || !strings.Contains(comp.Stdout, ":4") {
		t.Fatalf("multipart --upload-id completion = %+v", comp)
	}

	// 3. abort single + abort --all confirmation + abort --all -y + validation.
	assertS3MultipartAbortFlow(t, uid1, uid2)
}

func assertS3MultipartAbortFlow(t *testing.T, uid1, uid2 string) {
	t.Helper()
	abSingle := execCLI(nil, "s3", "multipart", "abort", "s3://mpbkt/uploads/big.bin", "--upload-id", uid1, "-o", "json")
	var abRes s3MultipartAbortResult
	if abSingle.Code != ExitOK || json.Unmarshal([]byte(abSingle.Stdout), &abRes) != nil || !abRes.Aborted || abRes.UploadID != uid1 {
		t.Fatalf("abort single = (%+v, %+v)", abSingle, abRes)
	}
	if r := execCLI(nil, "s3", "multipart", "abort", "s3://mpbkt/", "--all"); r.Code != ExitUsage {
		t.Fatalf("abort --all without -y exit = %d, want %d", r.Code, ExitUsage)
	}
	abAll := execCLI(nil, "s3", "multipart", "abort", "s3://mpbkt/", "--all", "-y", "-o", "yaml")
	var abAllRes s3MultipartAbortAllResult
	if abAll.Code != ExitOK || yaml.Unmarshal([]byte(abAll.Stdout), &abAllRes) != nil || abAllRes.Aborted != 1 || len(abAllRes.Uploads) != 1 || abAllRes.Uploads[0].UploadID != uid2 {
		t.Fatalf("abort --all yaml = (%+v, %+v)", abAll, abAllRes)
	}
	if empty := execCLI(nil, "s3", "multipart", "list", "s3://mpbkt/", "-o", "json"); empty.Code != ExitOK || strings.TrimSpace(empty.Stdout) != "[]" {
		t.Fatalf("empty multipart list = %+v", empty)
	}
	for _, bad := range [][]string{
		{"s3", "multipart", "parts", "s3://mpbkt/uploads/big.bin"},
		{"s3", "multipart", "abort", "s3://mpbkt/uploads/big.bin"},
		{"s3", "multipart", "abort", "s3://mpbkt/uploads/big.bin", "--all", "--upload-id", "abc"},
	} {
		if r := execCLI(nil, bad...); r.Code != ExitUsage {
			t.Errorf("%v exit = %d, want %d", bad, r.Code, ExitUsage)
		}
	}
}

func TestS3TagBucketAndIncrementalAddUnset(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "tagbkt", "cas")

	assertBucketTaggingFlow(t, "tagbkt")
	assertObjectIncrementalTagFlow(t, "tagbkt")
}

func assertBucketTaggingFlow(t *testing.T, bucket string) {
	t.Helper()
	uri := "s3://" + bucket

	if getEmpty := execCLI(nil, "s3", "tag", "get", uri, "-o", "json"); getEmpty.Code != ExitOK || strings.TrimSpace(getEmpty.Stdout) != "[]" {
		t.Fatalf("bucket tag get empty = %+v", getEmpty)
	}
	if add1 := execCLI(nil, "s3", "tag", "add", uri, "team=infra", "-o", "json"); add1.Code != ExitOK || !strings.Contains(add1.Stdout, `"team"`) {
		t.Fatalf("bucket tag add 1 = %+v", add1)
	}
	add2 := execCLI(nil, "s3", "tag", "add", uri, "env=prod", "team=platform", "-o", "json")
	var merged []s3TagItem
	if add2.Code != ExitOK || json.Unmarshal([]byte(add2.Stdout), &merged) != nil || len(merged) != 2 || merged[0].Key != "env" || merged[1].Value != "platform" {
		t.Fatalf("bucket tag add 2 = (%+v, %+v)", add2, merged)
	}

	compAdd := execCLI(nil, "__complete", "s3", "tag", "add", uri, "")
	if compAdd.Code != ExitOK || !strings.Contains(compAdd.Stdout, "team=\tplatform") {
		t.Fatalf("bucket tag add completion = %+v", compAdd)
	}
	compUnset := execCLI(nil, "__complete", "s3", "tag", "unset", uri, "")
	if compUnset.Code != ExitOK || !strings.Contains(compUnset.Stdout, "team\tplatform") || strings.Contains(compUnset.Stdout, "team=") {
		t.Fatalf("bucket tag unset completion = %+v", compUnset)
	}

	unsetRes := execCLI(nil, "s3", "tag", "unset", uri, "env", "missing", "-o", "json")
	var uRes s3TagUnsetResult
	if unsetRes.Code != ExitOK || json.Unmarshal([]byte(unsetRes.Stdout), &uRes) != nil || !slices.Equal(uRes.Removed, []string{"env"}) || len(uRes.Tags) != 1 || uRes.Tags[0].Key != "team" {
		t.Fatalf("bucket tag unset = (%+v, %+v)", unsetRes, uRes)
	}
	if unsetLast := execCLI(nil, "s3", "tag", "unset", uri, "team", "-q"); unsetLast.Code != ExitOK || unsetLast.Stdout != "" {
		t.Fatalf("bucket tag unset last -q = %+v", unsetLast)
	}
	if getCleared := execCLI(nil, "s3", "tag", "get", uri, "-o", "json"); getCleared.Code != ExitOK || strings.TrimSpace(getCleared.Stdout) != "[]" {
		t.Fatalf("bucket tag get after unset last = %+v", getCleared)
	}

	if setRes := execCLI(nil, "s3", "tag", "set", uri, "a=1", "b=2"); setRes.Code != ExitOK {
		t.Fatalf("bucket tag set = %+v", setRes)
	}
	rmRes := execCLI(nil, "s3", "tag", "rm", uri, "-y", "-o", "json")
	var rmPayload map[string]any
	if rmRes.Code != ExitOK || json.Unmarshal([]byte(rmRes.Stdout), &rmPayload) != nil || rmPayload["deleted"] != true || rmPayload["bucket"] != bucket || rmPayload["key"] != nil {
		t.Fatalf("bucket tag rm = (%+v, %+v)", rmRes, rmPayload)
	}
}

func assertObjectIncrementalTagFlow(t *testing.T, bucket string) {
	t.Helper()
	bktURI := "s3://" + bucket
	for _, sub := range [][]string{
		{"s3", "tag", "get", bktURI, "--version-id", "v1"},
		{"s3", "tag", "set", bktURI, "a=1", "--version-id", "v1"},
		{"s3", "tag", "add", bktURI, "a=1", "--version-id", "v1"},
		{"s3", "tag", "unset", bktURI, "a", "--version-id", "v1"},
		{"s3", "tag", "rm", bktURI, "-y", "--version-id", "v1"},
	} {
		if r := execCLI(nil, sub...); r.Code != ExitUsage {
			t.Errorf("%v exit = %d, want %d", sub, r.Code, ExitUsage)
		}
	}

	objURI := bktURI + "/doc.txt"
	if _, _, err := execS3Cmd(strings.NewReader("doc"), "cp", "-", objURI); err != nil {
		t.Fatalf("seed doc.txt: %v", err)
	}
	if r := execCLI(nil, "s3", "tag", "set", objURI, "env=dev", "owner=alice"); r.Code != ExitOK {
		t.Fatalf("obj tag set: %+v", r)
	}
	objAdd := execCLI(nil, "s3", "tag", "add", objURI, "tier=hot", "env=prod", "-o", "json")
	var objTags []s3TagItem
	if objAdd.Code != ExitOK || json.Unmarshal([]byte(objAdd.Stdout), &objTags) != nil || len(objTags) != 3 {
		t.Fatalf("obj tag add = (%+v, %+v)", objAdd, objTags)
	}
	objUnset := execCLI(nil, "s3", "tag", "unset", objURI, "owner", "-o", "yaml")
	var objURes s3TagUnsetResult
	if objUnset.Code != ExitOK || yaml.Unmarshal([]byte(objUnset.Stdout), &objURes) != nil || !slices.Equal(objURes.Removed, []string{"owner"}) || len(objURes.Tags) != 2 {
		t.Fatalf("obj tag unset = (%+v, %+v)", objUnset, objURes)
	}
}

func TestS3LsListBucketsPaginationAndLoopGuard(t *testing.T) {
	isolateHome(t)

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/xml")
		switch r.URL.Query().Get("continuation-token") {
		case "":
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>bkt-a</Name><CreationDate>2026-12-01T00:00:00Z</CreationDate></Bucket>
    <Bucket><Name>bkt-b</Name><CreationDate>2026-12-02T00:00:00Z</CreationDate></Bucket>
  </Buckets>
  <ContinuationToken>tok-1</ContinuationToken>
</ListAllMyBucketsResult>`))
		case "tok-1":
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>bkt-c</Name><CreationDate>2026-12-03T00:00:00Z</CreationDate></Bucket>
  </Buckets>
  <ContinuationToken>tok-1</ContinuationToken>
</ListAllMyBucketsResult>`))
		default:
			t.Errorf("unexpected call %d with token %q", n, r.URL.Query().Get("continuation-token"))
			http.Error(w, "loop", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	t.Setenv("SNOWY_ADDR", srv.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "TESTAK")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "TESTSK")

	res := execCLI(nil, "s3", "ls", "-o", "json")
	if res.Code != ExitOK {
		t.Fatalf("s3 ls buckets failed (%d): %s", res.Code, res.Stderr)
	}
	var buckets []s3BucketListItem
	if err := json.Unmarshal([]byte(res.Stdout), &buckets); err != nil || len(buckets) != 3 {
		t.Fatalf("buckets = (%+v, err=%v), want 3", buckets, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exactly 2 ListBuckets calls (loop guard stopped repeat), got %d", calls.Load())
	}

	// --limit 2 stops at 2 buckets.
	lim := execCLI(nil, "s3", "ls", "--limit", "2", "-o", "json")
	var limBuckets []s3BucketListItem
	if lim.Code != ExitOK || json.Unmarshal([]byte(lim.Stdout), &limBuckets) != nil || len(limBuckets) != 2 {
		t.Fatalf("s3 ls --limit 2 = (%+v, %+v)", lim, limBuckets)
	}
}

func TestS3LsLimitStartAfterAndSummarize(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "lsbkt", "cas")

	objs := map[string]string{
		"a.txt":     "12345",
		"b.txt":     "1234567890",
		"c.txt":     "123456789012345",
		"sub/d.txt": "12345678901234567890",
	}
	for k, body := range objs {
		if _, _, err := execS3Cmd(strings.NewReader(body), "cp", "-", "s3://lsbkt/"+k); err != nil {
			t.Fatalf("seed %s: %v", k, err)
		}
	}

	// --limit 2.
	limRes := execCLI(nil, "s3", "ls", "s3://lsbkt/", "-r", "--limit", "2", "-o", "json")
	var limItems []s3ObjectListItem
	if limRes.Code != ExitOK || json.Unmarshal([]byte(limRes.Stdout), &limItems) != nil || len(limItems) != 2 || limItems[0].Key != "a.txt" || limItems[1].Key != "b.txt" {
		t.Fatalf("ls --limit 2 = (%+v, %+v)", limRes, limItems)
	}

	// --start-after b.txt.
	saRes := execCLI(nil, "s3", "ls", "s3://lsbkt/", "-r", "--start-after", "b.txt", "-o", "json")
	var saItems []s3ObjectListItem
	if saRes.Code != ExitOK || json.Unmarshal([]byte(saRes.Stdout), &saItems) != nil || len(saItems) != 2 || saItems[0].Key != "c.txt" || saItems[1].Key != "sub/d.txt" {
		t.Fatalf("ls --start-after = (%+v, %+v)", saRes, saItems)
	}

	// --summarize table, json, yaml.
	sumTable := execCLI(nil, "s3", "ls", "s3://lsbkt/", "-r", "--summarize")
	if sumTable.Code != ExitOK || !strings.Contains(sumTable.Stdout, "Total Objects: 4") || !strings.Contains(sumTable.Stdout, "Total Size: 50 B") {
		t.Fatalf("ls --summarize table = %+v", sumTable)
	}
	sumJSON := execCLI(nil, "s3", "ls", "s3://lsbkt/", "-r", "--summarize", "-o", "json")
	var sumObj s3ObjectListSummaryResult
	if sumJSON.Code != ExitOK || json.Unmarshal([]byte(sumJSON.Stdout), &sumObj) != nil || sumObj.Summary.TotalObjects != 4 || sumObj.Summary.TotalSize != 50 {
		t.Fatalf("ls --summarize json = (%+v, %+v)", sumJSON, sumObj)
	}
	sumYAML := execCLI(nil, "s3", "ls", "s3://lsbkt/", "-r", "--summarize", "-o", "yaml")
	var sumObjYAML s3ObjectListSummaryResult
	if sumYAML.Code != ExitOK || yaml.Unmarshal([]byte(sumYAML.Stdout), &sumObjYAML) != nil || sumObjYAML.Summary.TotalObjects != 4 || sumObjYAML.Summary.TotalSize != 50 {
		t.Fatalf("ls --summarize yaml = (%+v, %+v)", sumYAML, sumObjYAML)
	}

	for _, bad := range [][]string{
		{"s3", "ls", "--limit", "-1"},
		{"s3", "ls", "--start-after", "a"},
		{"s3", "ls", "--summarize"},
		{"s3", "ls", "s3://lsbkt/", "--versions", "--start-after", "a"},
	} {
		if r := execCLI(nil, bad...); r.Code != ExitUsage {
			t.Errorf("%v exit = %d, want %d", bad, r.Code, ExitUsage)
		}
	}
}

func TestS3PresignHeadDeleteOverridesAndVersionID(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "psbkt", "cas")
	if res := execCLI(nil, "bucket", "versioning", "enable", "psbkt"); res.Code != ExitOK {
		t.Fatalf("enable versioning: %s", res.Stderr)
	}

	if _, _, err := execS3Cmd(strings.NewReader("v1-body"), "cp", "-", "s3://psbkt/doc.txt"); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	stOut, _, err := execS3Cmd(nil, "stat", "s3://psbkt/doc.txt", "-o", "json")
	var stV1 s3StatResult
	if err != nil || json.Unmarshal([]byte(stOut), &stV1) != nil || stV1.VersionID == "" {
		t.Fatalf("stat v1 = (%q, %v)", stOut, err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("v2-body"), "cp", "-", "s3://psbkt/doc.txt"); err != nil {
		t.Fatalf("seed v2: %v", err)
	}

	assertPresignGetAndHead(t, env.HTTPClient, stV1.VersionID)
	assertPresignPutDeleteAndValidation(t, env.HTTPClient)
}

func assertPresignGetAndHead(t *testing.T, hc *http.Client, v1ID string) {
	t.Helper()
	getURL, _, err := execS3Cmd(nil, "presign", "s3://psbkt/doc.txt",
		"--method", "GET",
		"--version-id", v1ID,
		"--response-content-disposition", "attachment; filename=v1.txt",
		"--response-content-type", "text/plain; charset=utf-8",
		"--response-cache-control", "no-store",
	)
	if err != nil {
		t.Fatalf("presign GET overrides: %v", err)
	}
	getResp, err := hc.Get(strings.TrimSpace(getURL))
	if err != nil {
		t.Fatalf("HTTP GET presigned: %v", err)
	}
	gotBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || string(gotBody) != "v1-body" ||
		getResp.Header.Get("Content-Disposition") != "attachment; filename=v1.txt" ||
		getResp.Header.Get("Content-Type") != "text/plain; charset=utf-8" ||
		getResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET presign response status=%d body=%q headers=%v", getResp.StatusCode, string(gotBody), getResp.Header)
	}

	headURL, _, err := execS3Cmd(nil, "presign", "s3://psbkt/doc.txt", "--method", "HEAD", "--response-content-disposition", "attachment")
	if err != nil {
		t.Fatalf("presign HEAD: %v", err)
	}
	headReq, _ := http.NewRequestWithContext(context.Background(), http.MethodHead, strings.TrimSpace(headURL), nil)
	headResp, err := hc.Do(headReq)
	if err != nil {
		t.Fatalf("HTTP HEAD presigned: %v", err)
	}
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || headResp.Header.Get("Content-Disposition") != "attachment" {
		t.Fatalf("HEAD presign status=%d disp=%q", headResp.StatusCode, headResp.Header.Get("Content-Disposition"))
	}
}

func assertPresignPutDeleteAndValidation(t *testing.T, hc *http.Client) {
	t.Helper()
	putOut := execCLI(nil, "s3", "presign", "s3://psbkt/up.json", "--method", "PUT", "--content-type", "application/json", "-o", "json")
	var putMeta s3PresignResult
	if putOut.Code != ExitOK || json.Unmarshal([]byte(putOut.Stdout), &putMeta) != nil || putMeta.Method != "PUT" {
		t.Fatalf("presign PUT json = (%+v, %+v)", putOut, putMeta)
	}
	putReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, putMeta.URL, strings.NewReader(`{"ok":true}`))
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := hc.Do(putReq)
	if err != nil {
		t.Fatalf("HTTP PUT presigned: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT presigned status=%d", putResp.StatusCode)
	}

	delURL, _, err := execS3Cmd(nil, "presign", "s3://psbkt/up.json", "--method", "DELETE")
	if err != nil {
		t.Fatalf("presign DELETE: %v", err)
	}
	delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, strings.TrimSpace(delURL), nil)
	delResp, err := hc.Do(delReq)
	if err != nil {
		t.Fatalf("HTTP DELETE presigned: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent && delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE presigned status=%d", delResp.StatusCode)
	}

	comp := execCLI(nil, "__complete", "s3", "presign", "--method", "")
	for _, m := range []string{"GET", "PUT", "HEAD", "DELETE"} {
		if !strings.Contains(comp.Stdout, m) {
			t.Errorf("presign --method completion missing %s: %q", m, comp.Stdout)
		}
	}
	for _, bad := range [][]string{
		{"s3", "presign", "s3://psbkt/doc.txt", "--method", "PATCH"},
		{"s3", "presign", "s3://psbkt/doc.txt", "--method", "PUT", "--version-id", "v1"},
		{"s3", "presign", "s3://psbkt/doc.txt", "--method", "GET", "--content-type", "text/plain"},
		{"s3", "presign", "s3://psbkt/doc.txt", "--method", "DELETE", "--response-content-type", "text/plain"},
	} {
		if r := execCLI(nil, bad...); r.Code != ExitUsage {
			t.Errorf("%v exit = %d, want %d", bad, r.Code, ExitUsage)
		}
	}
}

func TestS3CatMbRbS3OnlyCredentialsWorkflow(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t, tests.WithDev(true)).WithS3Key(t)

	// Explicitly configure ONLY S3 SigV4 env vars (no SNOWY_TOKEN) to verify pure S3-only workflows.
	t.Setenv("SNOWY_ADDR", env.BaseURL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", env.AccessKey)
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", env.SecretKey)
	t.Setenv("SNOWY_TOKEN", "")

	assertS3MbWorkflow(t, env)
	assertS3CatWorkflow(t)
	assertS3RbWorkflow(t, env)
}

func assertS3MbWorkflow(t *testing.T, env *liveCLIEnv) {
	t.Helper()
	mbCAS := execCLI(nil, "s3", "mb", "s3://scratch-cas", "--type", "cas", "-o", "json")
	var mbRes s3BucketCreateResult
	if mbCAS.Code != ExitOK || json.Unmarshal([]byte(mbCAS.Stdout), &mbRes) != nil || !mbRes.Created || mbRes.Bucket != "scratch-cas" || mbRes.StorageType != "cas" {
		t.Fatalf("s3 mb cas = (%+v, %+v)", mbCAS, mbRes)
	}
	mbMem := execCLI(nil, "s3", "mb", "s3://scratch-mem", "--type", "memory", "-q")
	if mbMem.Code != ExitOK || mbMem.Stdout != "scratch-mem\n" {
		t.Fatalf("s3 mb memory -q = %+v", mbMem)
	}
	mbLock := execCLI(nil, "s3", "mb", "s3://scratch-lock", "--object-lock", "-o", "yaml")
	var lockRes s3BucketCreateResult
	if mbLock.Code != ExitOK || yaml.Unmarshal([]byte(mbLock.Stdout), &lockRes) != nil || !lockRes.Created || !lockRes.ObjectLock {
		t.Fatalf("s3 mb --object-lock = (%+v, %+v)", mbLock, lockRes)
	}

	bktCheck := execCLI(nil, "bucket", "get", "scratch-mem", "--token", env.AdminToken, "-o", "json")
	if bktCheck.Code != ExitOK || !strings.Contains(bktCheck.Stdout, `"storage_type": "memory"`) {
		t.Fatalf("bucket get scratch-mem = %+v", bktCheck)
	}
	lockCheck := execCLI(nil, "bucket", "lock", "get", "scratch-lock", "--token", env.AdminToken, "-o", "json")
	if lockCheck.Code != ExitOK || !strings.Contains(lockCheck.Stdout, `"enabled": true`) {
		t.Fatalf("bucket lock get scratch-lock = %+v", lockCheck)
	}
}

func assertS3CatWorkflow(t *testing.T) {
	t.Helper()
	if _, _, err := execS3Cmd(strings.NewReader("0123456789abcdef"), "cp", "-", "s3://scratch-cas/notes.txt"); err != nil {
		t.Fatalf("upload notes.txt: %v", err)
	}
	if r := execCLI(nil, "s3", "cat", "s3://scratch-cas/notes.txt"); r.Code != ExitOK || r.Stdout != "0123456789abcdef" || r.Stderr != "" {
		t.Fatalf("s3 cat full = %+v", r)
	}
	if r := execCLI(nil, "s3", "cat", "s3://scratch-cas/notes.txt", "--range", "bytes=2-5"); r.Code != ExitOK || r.Stdout != "2345" || r.Stderr != "" {
		t.Fatalf("s3 cat --range = %+v", r)
	}
	if r := execCLI(nil, "s3", "cat", "s3://scratch-cas/notes.txt", "-o", "json"); r.Code != ExitUsage {
		t.Fatalf("s3 cat -o json exit = %d, want %d", r.Code, ExitUsage)
	}

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	keyFile := filepath.Join(t.TempDir(), "ssec.key")
	if err := os.WriteFile(keyFile, rawKey, 0o600); err != nil {
		t.Fatalf("write ssec.key: %v", err)
	}
	if _, stderr, err := execS3Cmd(strings.NewReader("top-secret-bytes"), "cp", "--sse-c-key-file", keyFile, "-", "s3://scratch-cas/secret.bin"); err != nil {
		t.Fatalf("upload SSE-C: %v (%s)", err, stderr)
	}
	if r := execCLI(nil, "s3", "cat", "s3://scratch-cas/secret.bin", "--sse-c-key-file", keyFile); r.Code != ExitOK || r.Stdout != "top-secret-bytes" {
		t.Fatalf("s3 cat SSE-C = %+v", r)
	}

	if _, _, err := execS3Cmd(strings.NewReader("lock-v1"), "cp", "-", "s3://scratch-lock/doc.txt"); err != nil {
		t.Fatalf("upload lock-v1: %v", err)
	}
	stV1Out, _, err := execS3Cmd(nil, "stat", "s3://scratch-lock/doc.txt", "-o", "json")
	var stV1 s3StatResult
	if err != nil || json.Unmarshal([]byte(stV1Out), &stV1) != nil || stV1.VersionID == "" {
		t.Fatalf("stat lock-v1 = (%q, %v)", stV1Out, err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("lock-v2"), "cp", "-", "s3://scratch-lock/doc.txt"); err != nil {
		t.Fatalf("upload lock-v2: %v", err)
	}
	if r := execCLI(nil, "s3", "cat", "s3://scratch-lock/doc.txt", "--version-id", stV1.VersionID); r.Code != ExitOK || r.Stdout != "lock-v1" {
		t.Fatalf("s3 cat --version-id = %+v", r)
	}
}

func assertS3RbWorkflow(t *testing.T, env *liveCLIEnv) {
	t.Helper()
	if r := execCLI(nil, "s3", "rb", "s3://scratch-cas"); r.Code != ExitUsage {
		t.Fatalf("s3 rb without -y exit = %d, want %d", r.Code, ExitUsage)
	}
	if r := execCLI(nil, "s3", "rb", "s3://scratch-cas", "-y"); r.Code != ExitConflict {
		t.Fatalf("s3 rb non-empty without --force exit = %d, want %d", r.Code, ExitConflict)
	}

	s3c, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr: env.BaseURL, AccessKeyID: env.AccessKey, SecretAccessKey: env.SecretKey,
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()
	if _, err := s3c.CreateMultipartUpload(context.Background(), &s3.CreateMultipartUploadInput{
		Bucket: aws.String("scratch-cas"), Key: aws.String("orphan.bin"),
	}); err != nil {
		t.Fatalf("CreateMultipartUpload orphan: %v", err)
	}

	rbForce := execCLI(nil, "s3", "rb", "s3://scratch-cas", "--force", "-y", "-o", "json")
	var rbRes s3BucketRemoveResult
	if rbForce.Code != ExitOK || json.Unmarshal([]byte(rbForce.Stdout), &rbRes) != nil || !rbRes.Deleted || rbRes.Bucket != "scratch-cas" || rbRes.DeletedObjects < 2 || rbRes.AbortedUploads != 1 {
		t.Fatalf("s3 rb --force = (%+v, %+v)", rbForce, rbRes)
	}
	if r := execCLI(nil, "s3", "rb", "s3://scratch-mem", "-y", "-q"); r.Code != ExitOK || r.Stdout != "" || r.Stderr != "" {
		t.Fatalf("s3 rb -q = %+v", r)
	}
	for _, bad := range [][]string{
		{"s3", "mb", "s3://bad/key"},
		{"s3", "mb", "s3://badtype", "--type", "glacier"},
		{"s3", "rb", "s3://bad/key", "-y"},
	} {
		if r := execCLI(nil, bad...); r.Code != ExitUsage {
			t.Errorf("%v exit = %d, want %d", bad, r.Code, ExitUsage)
		}
	}
}
