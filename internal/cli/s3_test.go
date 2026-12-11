package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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
	"gopkg.in/yaml.v3"
)

func TestParseS3URI(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw, wantBucket, wantKey string
	}{
		{"s3://docs", "docs", ""},
		{"s3://docs/", "docs", ""},
		{"s3://docs/guide.pdf", "docs", "guide.pdf"},
		{"s3://docs/a/b/c.txt", "docs", "a/b/c.txt"},
		{"s3://docs/dir/", "docs", "dir/"},
		{"s3://my.bucket/dir/file name.txt", "my.bucket", "dir/file name.txt"},
	} {
		got, err := ParseS3URI(tc.raw)
		if err != nil || got.Bucket != tc.wantBucket || got.Key != tc.wantKey {
			t.Fatalf("ParseS3URI(%q) = (%+v, %v), want (%q, %q)", tc.raw, got, err, tc.wantBucket, tc.wantKey)
		}
	}

	for _, raw := range []string{"", "docs/key.txt", "http://docs/key.txt", "s3://", "s3:///key.txt", "s3://./key.txt", "s3://../key.txt", "s3://bad bucket/key.txt"} {
		if _, err := ParseS3URI(raw); err == nil {
			t.Fatalf("ParseS3URI(%q) expected error", raw)
		}
	}
	for _, raw := range []string{"s3://docs", "s3://docs/"} {
		if _, err := ParseS3ObjectURI(raw); err == nil {
			t.Fatalf("ParseS3ObjectURI(%q) expected error for missing key", raw)
		}
	}
}

func TestFormatS3ErrorSingleSentence(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"api_error", &smithy.GenericAPIError{Code: "NoSuchKey", Message: "The specified key\ndoes not exist"}, "S3 error (NoSuchKey): The specified key does not exist."},
		{"http_response_error", &awshttp.ResponseError{ResponseError: &smithyhttp.ResponseError{Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusForbidden}}, Err: errors.New("forbidden")}}, "S3 request failed with HTTP 403 Forbidden."},
		{"operation_error_multiline", &smithy.OperationError{ServiceID: "S3", OperationName: "GetObject", Err: errors.New("dial tcp 127.0.0.1:9000:\nconnect: connection refused")}, "S3 request failed: dial tcp 127.0.0.1:9000: connect: connection refused."},
		{"timeout", context.DeadlineExceeded, "S3 request timed out."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := formatS3Error(tc.err)
			if strings.ContainsAny(got, "\r\n") || got != tc.want {
				t.Fatalf("formatS3Error = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestResolveS3ClientConfigAWSIsolation(t *testing.T) {
	fakeHome := isolateHome(t)
	awsDir := filepath.Join(fakeHome, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	fakeCreds := filepath.Join(awsDir, "credentials")
	fakeCfg := filepath.Join(awsDir, "config")
	_ = os.WriteFile(fakeCreds, []byte("[default]\naws_access_key_id = FAKE_AWS_FILE_KEY\naws_secret_access_key = FAKE_AWS_FILE_SECRET\n"), 0o600)
	_ = os.WriteFile(fakeCfg, []byte("[default]\nregion = eu-central-1\n"), 0o600)

	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", fakeCreds)
	t.Setenv("AWS_CONFIG_FILE", fakeCfg)
	t.Setenv("SNOWY_ADDR", "http://127.0.0.1:9000")

	// Missing credentials must fail with actionable hint and NEVER read ~/.aws/credentials.
	_, err := ResolveS3ClientConfig(nil, nil, os.LookupEnv)
	if err == nil || !strings.Contains(err.Error(), "snowy key create --save") || !strings.Contains(err.Error(), "SNOWY_ACCESS_KEY_ID") {
		t.Fatalf("missing credentials err = %v, want actionable hint", err)
	}

	// Constructed AWS SDK client ignores planted ~/.aws/credentials when signing.
	var seenAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
	}))
	defer ts.Close()

	client, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr: ts.URL, AccessKeyID: "SNOWY_EXPLICIT_KEY", SecretAccessKey: "SNOWY_EXPLICIT_SECRET",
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

func TestS3CLIPresignHTTPExecution(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "docs", "cas")

	if _, _, err := execS3Cmd(strings.NewReader("hello root"), "cp", "-", "s3://docs/readme.txt"); err != nil {
		t.Fatalf("seed readme.txt: %v", err)
	}

	// Presigned GET executes over plain HTTP without auth headers.
	getURL, _, err := execS3Cmd(nil, "presign", "s3://docs/readme.txt", "--ttl", "10m", "--method", "GET")
	if err != nil {
		t.Fatalf("presign GET: %v", err)
	}
	resp, err := env.HTTPClient.Get(strings.TrimSpace(getURL))
	if err != nil {
		t.Fatalf("GET presigned URL: %v", err)
	}
	gotBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(gotBody) != "hello root" {
		t.Fatalf("presigned GET status=%d body=%q", resp.StatusCode, string(gotBody))
	}

	// Presigned PUT uploads cleanly over plain HTTP.
	putURL, _, err := execS3Cmd(nil, "presign", "s3://docs/uploaded-via-presign.txt", "--ttl", "5m", "--method", "PUT")
	if err != nil {
		t.Fatalf("presign PUT: %v", err)
	}
	putReq, err := http.NewRequestWithContext(context.Background(), http.MethodPut, strings.TrimSpace(putURL), strings.NewReader("presigned-body"))
	if err != nil {
		t.Fatalf("new presigned PUT req: %v", err)
	}
	putResp, err := env.HTTPClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT presigned URL: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT status=%d want 200", putResp.StatusCode)
	}
	if dl, _, err := execS3Cmd(nil, "cp", "s3://docs/uploaded-via-presign.txt", "-"); err != nil || dl != "presigned-body" {
		t.Fatalf("downloaded presigned PUT = (%q, %v)", dl, err)
	}
}

func TestS3CLICpStdinMultipartAndRecursive(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "streams", "cas")
	env.CreateBucket(t, "copy-dst", "cas")

	// 1. Stream > 5 MiB via stdin `-` to exercise real 2-part multipart upload and stdout round-trip.
	payload := make([]byte, 5*1024*1024+1234)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xff)
	}
	if _, _, err := execS3Cmd(bytes.NewReader(payload), "cp", "-", "s3://streams/large.bin"); err != nil {
		t.Fatalf("cp stdin multipart: %v", err)
	}
	statOut, _, err := execS3Cmd(nil, "stat", "s3://streams/large.bin", "-o", "json")
	var st s3StatResult
	if err != nil || json.Unmarshal([]byte(statOut), &st) != nil || st.Size != int64(len(payload)) || !strings.HasSuffix(st.ETag, "-2") || st.PartsCount != 2 {
		t.Fatalf("large.bin stat = (%+v, err=%v)", st, err)
	}
	if dlOut, _, err := execS3Cmd(nil, "cp", "s3://streams/large.bin", "-"); err != nil || !bytes.Equal([]byte(dlOut), payload) {
		t.Fatalf("downloaded multipart mismatch: err=%v len=%d want=%d", err, len(dlOut), len(payload))
	}

	// 2. Local dir -> S3 -> S3 -> Local dir recursive copy.
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o750); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("alpha"), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "b.txt"), []byte("beta"), 0o600)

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
	if gotA, err := os.ReadFile(filepath.Join(dstDir, "a.txt")); err != nil || string(gotA) != "alpha" {
		t.Fatalf("downloaded a.txt = (%q, %v)", string(gotA), err)
	}
	if gotB, err := os.ReadFile(filepath.Join(dstDir, "sub", "b.txt")); err != nil || string(gotB) != "beta" {
		t.Fatalf("downloaded sub/b.txt = (%q, %v)", string(gotB), err)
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

	isolateHome(t)
	t.Setenv("SNOWY_ADDR", spy.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "SPY_AK")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "SPY_SK")
	if _, _, err := execS3Cmd(nil, "mv", "s3://bkt/dir/src file.txt", "s3://bkt/dir/dst file.txt"); err != nil {
		t.Fatalf("mv spy RenameObject: %v", err)
	}
	if !sawRename.Load() || seenSource != "dir/src%20file.txt" {
		t.Fatalf("sawRename=%v seenSource=%q", sawRename.Load(), seenSource)
	}

	// 2. Live SnowyS3 server: local->S3, same-bucket rename, cross-bucket Copy+Delete, S3->local.
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "src-bkt", "cas")
	env.CreateBucket(t, "dst-bkt", "cas")

	localSrc := filepath.Join(t.TempDir(), "report.txt")
	_ = os.WriteFile(localSrc, []byte("quarterly report"), 0o600)
	if _, _, err := execS3Cmd(nil, "mv", localSrc, "s3://src-bkt/inbox/report 1.txt"); err != nil {
		t.Fatalf("mv local->s3: %v", err)
	}
	if _, err := os.Stat(localSrc); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local source not deleted after mv: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "mv", "s3://src-bkt/inbox/report 1.txt", "s3://src-bkt/archive/final report.txt"); err != nil {
		t.Fatalf("mv same-bucket: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "mv", "s3://src-bkt/archive/final report.txt", "s3://dst-bkt/moved.txt"); err != nil {
		t.Fatalf("mv cross-bucket: %v", err)
	}

	localDst := filepath.Join(t.TempDir(), "final.txt")
	if _, _, err := execS3Cmd(nil, "mv", "s3://dst-bkt/moved.txt", localDst); err != nil {
		t.Fatalf("mv s3->local: %v", err)
	}
	if got, err := os.ReadFile(localDst); err != nil || string(got) != "quarterly report" {
		t.Fatalf("localDst = (%q, %v)", string(got), err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://dst-bkt/moved.txt"); err == nil {
		t.Fatal("expected S3 source deleted after s3->local mv")
	}
}

func TestS3CLIDynamicCompletionAndTimeout(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "alpha", "cas")
	env.CreateBucket(t, "beta", "cas")

	if _, _, err := execS3Cmd(strings.NewReader("a"), "cp", "-", "s3://alpha/root.txt"); err != nil {
		t.Fatalf("seed root.txt: %v", err)
	}
	if _, _, err := execS3Cmd(strings.NewReader("b"), "cp", "-", "s3://alpha/dir/nested.txt"); err != nil {
		t.Fatalf("seed nested.txt: %v", err)
	}

	lsCmd, _, err := newS3Cmd().Find([]string{"ls"})
	if err != nil {
		t.Fatalf("find ls: %v", err)
	}

	if buckets, dir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://"); dir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) || strings.Join(buckets, ",") != "s3://alpha/,s3://beta/" {
		t.Fatalf("bucket completions = (%v, %v)", buckets, dir)
	}
	if objs, dir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/"); dir != (cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp) || strings.Join(objs, ",") != "s3://alpha/dir/,s3://alpha/root.txt\t1 B" {
		t.Fatalf("object completions = (%v, %v)", objs, dir)
	}
	if nested, dir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/dir/"); dir != cobra.ShellCompDirectiveNoFileComp || strings.Join(nested, ",") != "s3://alpha/dir/nested.txt\t1 B" {
		t.Fatalf("nested completions = (%v, %v)", nested, dir)
	}

	unblock := make(chan struct{})
	hangSrv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}))
	t.Cleanup(func() { close(unblock); hangSrv.Close() })

	t.Setenv("SNOWY_ADDR", hangSrv.URL)
	start := time.Now()
	got, gotDir := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://")
	if len(got) != 0 || gotDir != cobra.ShellCompDirectiveNoFileComp || time.Since(start) > 2500*time.Millisecond {
		t.Fatalf("timeout completion = (%v, %v, elapsed=%v)", got, gotDir, time.Since(start))
	}
}

func TestS3LocalPathValidation(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"", "/", "/report.txt", "//a.txt", ".", "..", "a/..", "../escape", "a/./b", "a//b", `a\b`, "a\x00b", "C:foo", "C:/foo"} {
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
	if gotPath, err := resolveLocalTargetPath(dstDir, "sub/ok.txt"); err != nil || gotPath != filepath.Join(dstDir, "ok.txt") {
		t.Fatalf("resolveLocalTargetPath(dir, sub/ok.txt) = (%q, %v)", gotPath, err)
	}
}

func TestS3RecursiveSymlinkSafety(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "safe-bkt", "cas")

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	_ = os.WriteFile(outsideFile, []byte("secret"), 0o600)

	// 1. Recursive upload skips symlinks cleanly.
	srcDir := filepath.Join(t.TempDir(), "src")
	_ = os.MkdirAll(srcDir, 0o700)
	_ = os.WriteFile(filepath.Join(srcDir, "real.txt"), []byte("real-data"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(srcDir, "sym.txt"))
	_ = os.Symlink(outsideDir, filepath.Join(srcDir, "symdir"))

	if _, _, err := execS3Cmd(nil, "cp", "--recursive", srcDir, "s3://safe-bkt/up"); err != nil {
		t.Fatalf("recursive upload with symlinks failed: %v", err)
	}
	if out, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://safe-bkt/up", "-o", "json"); err != nil || !strings.Contains(out, `"up/real.txt"`) || strings.Contains(out, "sym.txt") || strings.Contains(out, "secret.txt") {
		t.Fatalf("unexpected uploaded keys: (%s, err=%v)", out, err)
	}

	// 2. Recursive download refuses to write through symlinked subdir or overwrite symlinked file.
	_, _, _ = execS3Cmd(strings.NewReader("pwn"), "cp", "-", "s3://safe-bkt/dl/escape/pwn.txt")
	dlDir := filepath.Join(t.TempDir(), "dl")
	_ = os.MkdirAll(dlDir, 0o700)
	_ = os.Symlink(outsideDir, filepath.Join(dlDir, "escape"))
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://safe-bkt/dl", dlDir); err == nil {
		t.Fatal("expected recursive download through symlinked subdir to fail")
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "pwn.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("symlink escape wrote outsideFile: %v", statErr)
	}

	_, _, _ = execS3Cmd(strings.NewReader("overwrite"), "cp", "-", "s3://safe-bkt/dl2/link.txt")
	dlDir2 := filepath.Join(t.TempDir(), "dl2")
	_ = os.MkdirAll(dlDir2, 0o700)
	_ = os.Symlink(outsideFile, filepath.Join(dlDir2, "link.txt"))
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://safe-bkt/dl2", dlDir2); err == nil {
		t.Fatal("expected recursive download over symlinked file to fail")
	}
	if gotOutside, _ := os.ReadFile(outsideFile); string(gotOutside) != "secret" {
		t.Fatalf("outsideFile modified through symlink: %q", string(gotOutside))
	}
}

func TestS3RecursivePrefixBoundaryReservedRenameAndDevNullRm(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "boundary-bkt", "cas")

	_, _, _ = execS3Cmd(strings.NewReader("log-a"), "cp", "-", "s3://boundary-bkt/logs/a.txt")
	_, _, _ = execS3Cmd(strings.NewReader("archive-b"), "cp", "-", "s3://boundary-bkt/logs-archive/b.txt")

	// 1. Recursive download & mv of logs/ MUST NOT include sibling prefix logs-archive/.
	dlDir := filepath.Join(t.TempDir(), "logs-dl")
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://boundary-bkt/logs", dlDir); err != nil {
		t.Fatalf("cp --recursive logs: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dlDir, "a.txt")); err != nil || string(data) != "log-a" {
		t.Fatalf("downloaded a.txt = (%q, %v)", string(data), err)
	}
	if _, err := os.Stat(filepath.Join(dlDir, "logs-archive")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sibling prefix leaked into download: %v", err)
	}

	if _, _, err := execS3Cmd(nil, "mv", "--recursive", "s3://boundary-bkt/logs", "s3://boundary-bkt/moved"); err != nil {
		t.Fatalf("mv --recursive logs: %v", err)
	}
	if out, _, err := execS3Cmd(nil, "cp", "s3://boundary-bkt/logs-archive/b.txt", "-"); err != nil || out != "archive-b" {
		t.Fatalf("sibling logs-archive/b.txt altered: (%q, %v)", out, err)
	}

	// 2. Same-bucket RenameObject handles RFC 3986 reserved characters.
	srcSpecial := "s3://boundary-bkt/dir/report:2026+01@v1 (draft).txt"
	dstSpecial := "s3://boundary-bkt/dir/final:2026+02@v2 (ok).txt"
	_, _, _ = execS3Cmd(strings.NewReader("special-body"), "cp", "-", srcSpecial)
	if _, _, err := execS3Cmd(nil, "mv", srcSpecial, dstSpecial); err != nil {
		t.Fatalf("mv special key: %v", err)
	}
	if out, _, err := execS3Cmd(nil, "cp", dstSpecial, "-"); err != nil || out != "special-body" {
		t.Fatalf("renamed special key = (%q, %v)", out, err)
	}

	// 3. `s3 rm --recursive` with /dev/null stdin refuses without -y.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	defer func() { _ = devNull.Close() }()
	if _, _, rmErr := execS3Cmd(devNull, "rm", "--recursive", "s3://boundary-bkt/moved"); rmErr == nil || !strings.Contains(rmErr.Error(), "-y") {
		t.Fatalf("rm --recursive </dev/null err = %v, want -y error", rmErr)
	}
}

func TestS3OverlapGuardAndDirMarkers(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "src-bkt", "cas")
	env.CreateBucket(t, "root-dst-bkt", "cas")

	s3Cli, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr: env.BaseURL, AccessKeyID: env.AccessKey, SecretAccessKey: env.SecretKey,
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()
	if _, err := s3Cli.PutObject(context.Background(), &s3.PutObjectInput{Bucket: aws.String("src-bkt"), Key: aws.String("tree/"), Body: bytes.NewReader(nil)}); err != nil {
		t.Fatalf("seed tree/ marker: %v", err)
	}
	_, _, _ = execS3Cmd(strings.NewReader("leaf"), "cp", "-", "s3://src-bkt/tree/item.txt")

	for _, tc := range [][2]string{
		{"s3://src-bkt", "s3://src-bkt/sub"},
		{"s3://src-bkt/tree", "s3://src-bkt/tree"},
		{"s3://src-bkt/tree", "s3://src-bkt/tree/nested"},
	} {
		if _, _, err := execS3Cmd(nil, "cp", "--recursive", tc[0], tc[1]); err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("cp --recursive %s %s err = %v, want overlapping", tc[0], tc[1], err)
		}
		if _, _, err := execS3Cmd(nil, "mv", "--recursive", tc[0], tc[1]); err == nil || !strings.Contains(err.Error(), "overlapping") {
			t.Fatalf("mv --recursive %s %s err = %v, want overlapping", tc[0], tc[1], err)
		}
	}

	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://src-bkt/tree", "s3://src-bkt/dest"); err != nil {
		t.Fatalf("cp --recursive tree -> dest: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://src-bkt/dest/"); err != nil {
		t.Fatalf("expected trailing-slash marker at dest/: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://src-bkt/dest/tree"); err == nil {
		t.Fatal("marker tree/ wrongly flattened into dest/tree")
	}
	if _, _, err := execS3Cmd(nil, "cp", "--recursive", "s3://src-bkt/tree", "s3://root-dst-bkt"); err != nil {
		t.Fatalf("cp --recursive tree -> root: %v", err)
	}
	if out, _, err := execS3Cmd(nil, "cp", "s3://root-dst-bkt/item.txt", "-"); err != nil || out != "leaf" {
		t.Fatalf("root-dst-bkt/item.txt = (%q, %v)", out, err)
	}
}

func TestS3OutputControlCharSanitization(t *testing.T) {
	if got := sanitizeDisplayText("a\x1b[31m\u009b\x00\x7f\r\n\tb"); got != `a\x1b[31m\x9b\x00\x7f\r\n\tb` {
		t.Fatalf("sanitizeDisplayText = %q", got)
	}
	var statBuf bytes.Buffer
	statCmd := &cobra.Command{}
	statCmd.SetOut(&statBuf)
	_ = writeS3StatTable(statCmd, s3StatResult{
		Bucket: "src-bkt", Key: "esc\x1b[31m.txt", ContentType: "text/plain\r\nX-Injected: 1", Metadata: map[string]string{"note": "val\x1b[0m\t1"},
	})
	if strings.ContainsRune(statBuf.String(), '\x1b') || !strings.Contains(statBuf.String(), `esc\x1b[31m.txt`) || !strings.Contains(statBuf.String(), `val\x1b[0m\t1`) {
		t.Fatalf("writeS3StatTable did not escape control chars: %q", statBuf.String())
	}

	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "ctrl-bkt", "cas")

	rawKey := "ctrl/bad\nline\tkey.txt"
	uri := "s3://ctrl-bkt/" + rawKey
	if _, _, err := execS3Cmd(strings.NewReader("esc"), "cp", "-", uri); err != nil {
		t.Fatalf("seed control-char key: %v", err)
	}

	if lsTable, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://ctrl-bkt/ctrl"); err != nil || !strings.Contains(lsTable, `ctrl/bad\nline\tkey.txt`) {
		t.Fatalf("ls table ctrl = (%q, %v)", lsTable, err)
	}
	var listed []s3ObjectListItem
	if lsJSON, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://ctrl-bkt/ctrl", "-o", "json"); err != nil || json.Unmarshal([]byte(lsJSON), &listed) != nil || len(listed) != 1 || listed[0].Key != rawKey {
		t.Fatalf("ls json altered raw key: (%q, err=%v)", lsJSON, err)
	}
	var listedYAML []s3ObjectListItem
	if lsYAML, _, err := execS3Cmd(nil, "ls", "--recursive", "s3://ctrl-bkt/ctrl", "-o", "yaml"); err != nil || yaml.Unmarshal([]byte(lsYAML), &listedYAML) != nil || len(listedYAML) != 1 || listedYAML[0].Key != rawKey {
		t.Fatalf("ls yaml altered raw key: (%q, err=%v)", lsYAML, err)
	}
	if statTable, _, err := execS3Cmd(nil, "stat", uri); err != nil || !strings.Contains(statTable, `ctrl/bad\nline\tkey.txt`) {
		t.Fatalf("stat table ctrl = (%q, %v)", statTable, err)
	}
	var st s3StatResult
	if statJSON, _, err := execS3Cmd(nil, "stat", uri, "-o", "json"); err != nil || json.Unmarshal([]byte(statJSON), &st) != nil || st.Key != rawKey {
		t.Fatalf("stat json altered raw key: (%q, err=%v)", statJSON, err)
	}
	if rmOut, _, err := execS3Cmd(nil, "rm", uri); err != nil || !strings.Contains(rmOut, `ctrl/bad\nline\tkey.txt`) {
		t.Fatalf("rm ctrl = (%q, %v)", rmOut, err)
	}
}

func TestS3StatHTTPHeadersQuietAndEmptyCells(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "meta-bkt", "cas")

	s3Cli, hc, err := newS3Client(context.Background(), S3ClientConfig{
		Addr: env.BaseURL, AccessKeyID: env.AccessKey, SecretAccessKey: env.SecretKey,
	})
	if err != nil {
		t.Fatalf("newS3Client: %v", err)
	}
	defer hc.CloseIdleConnections()

	expTime := time.Date(2030, 10, 21, 7, 28, 0, 0, time.UTC)
	if _, err := s3Cli.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket:             aws.String("meta-bkt"),
		Key:                aws.String("dir/report.txt"),
		Body:               strings.NewReader("header-body"),
		ContentType:        aws.String("text/plain; charset=utf-8"),
		CacheControl:       aws.String("max-age=3600, public"),
		ContentDisposition: aws.String(`attachment; filename="report.txt"`),
		ContentEncoding:    aws.String("gzip"),
		ContentLanguage:    aws.String("en-US"),
		Expires:            aws.Time(expTime),
	}); err != nil {
		t.Fatalf("PutObject with HTTP headers: %v", err)
	}

	assertS3StatHTTPHeadersOutput(t, "s3://meta-bkt/dir/report.txt")
	assertS3LsPrefixAndQuiet(t)

	// Empty cells in writeS3StatTable render "-" rather than blank values.
	var emptyBuf bytes.Buffer
	emptyCmd := &cobra.Command{}
	emptyCmd.SetOut(&emptyBuf)
	if err := writeS3StatTable(emptyCmd, s3StatResult{Bucket: "meta-bkt", Key: "empty.txt"}); err != nil {
		t.Fatalf("writeS3StatTable empty: %v", err)
	}
	for _, want := range []string{"ETAG           -", "CONTENT_TYPE   -", "LAST_MODIFIED  -"} {
		if !strings.Contains(emptyBuf.String(), want) {
			t.Fatalf("empty stat table missing %q:\n%s", want, emptyBuf.String())
		}
	}
}

func assertS3StatHTTPHeadersOutput(t *testing.T, uri string) {
	t.Helper()

	tableOut, _, err := execS3Cmd(nil, "stat", uri)
	if err != nil {
		t.Fatalf("s3 stat table: %v", err)
	}
	for _, want := range []string{
		"CACHE_CONTROL", "max-age=3600, public",
		"CONTENT_DISPOSITION", `attachment; filename="report.txt"`,
		"CONTENT_ENCODING", "gzip",
		"CONTENT_LANGUAGE", "en-US",
		"EXPIRES", "Mon, 21 Oct 2030 07:28:00 GMT",
	} {
		if !strings.Contains(tableOut, want) {
			t.Fatalf("s3 stat table missing %q:\n%s", want, tableOut)
		}
	}

	jsonOut, _, err := execS3Cmd(nil, "stat", uri, "-o", "json")
	var stJSON s3StatResult
	if err != nil || json.Unmarshal([]byte(jsonOut), &stJSON) != nil {
		t.Fatalf("s3 stat json = (%q, %v)", jsonOut, err)
	}
	if stJSON.CacheControl != "max-age=3600, public" ||
		stJSON.ContentDisposition != `attachment; filename="report.txt"` ||
		stJSON.ContentEncoding != "gzip" ||
		stJSON.ContentLanguage != "en-US" ||
		stJSON.Expires != "Mon, 21 Oct 2030 07:28:00 GMT" {
		t.Fatalf("s3 stat json HTTP headers = %+v", stJSON)
	}

	yamlOut, _, err := execS3Cmd(nil, "stat", uri, "-o", "yaml")
	var stYAML s3StatResult
	if err != nil || yaml.Unmarshal([]byte(yamlOut), &stYAML) != nil ||
		stYAML.CacheControl != stJSON.CacheControl ||
		stYAML.ContentDisposition != stJSON.ContentDisposition ||
		stYAML.ContentEncoding != stJSON.ContentEncoding ||
		stYAML.ContentLanguage != stJSON.ContentLanguage ||
		stYAML.Expires != stJSON.Expires {
		t.Fatalf("s3 stat yaml = (%+v, err=%v), want %+v", stYAML, err, stJSON)
	}

	qRes := execCLI(nil, "s3", "stat", uri, "-q")
	if qRes.Code != 0 || strings.TrimSpace(qRes.Stdout) != uri || qRes.Stderr != "" {
		t.Fatalf("s3 stat -q = %+v, want stdout=%q", qRes, uri)
	}
	if missRes := execCLI(nil, "s3", "stat", "s3://meta-bkt/missing.txt", "-q"); missRes.Code != ExitNotFound {
		t.Fatalf("s3 stat -q missing = %d, want %d", missRes.Code, ExitNotFound)
	}
}

func assertS3LsPrefixAndQuiet(t *testing.T) {
	t.Helper()

	lsOut, _, err := execS3Cmd(nil, "ls", "s3://meta-bkt/")
	if err != nil {
		t.Fatalf("s3 ls prefix: %v", err)
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(lsOut, "\n"), "\n") {
		if strings.HasSuffix(line, " ") || strings.HasSuffix(line, "\t") {
			t.Fatalf("s3 ls line has trailing whitespace: %q", line)
		}
	}
	if !strings.Contains(lsOut, "dir/") || !strings.Contains(lsOut, "PRE") || !strings.Contains(lsOut, "-") {
		t.Fatalf("s3 ls prefix row missing PRE or '-':\n%s", lsOut)
	}

	verOut, _, err := execS3Cmd(nil, "ls", "--versions", "s3://meta-bkt/")
	if err != nil {
		t.Fatalf("s3 ls --versions prefix: %v", err)
	}
	if !strings.Contains(verOut, "dir/") || !strings.Contains(verOut, "PRE") {
		t.Fatalf("s3 ls --versions prefix row:\n%s", verOut)
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(verOut, "\n"), "\n") {
		if strings.Contains(line, "dir/") && strings.Count(line, "-") < 3 {
			t.Fatalf("s3 ls --versions PRE row should use '-' for empty cells: %q", line)
		}
	}
}

func TestS3TransferOutputMetadataAndExitCodes(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "xfer-src", "cas")
	env.CreateBucket(t, "xfer-dst", "cas")
	if res := execCLI(nil, "bucket", "versioning", "enable", "xfer-dst"); res.Code != 0 {
		t.Fatalf("enable versioning on xfer-dst: %s", res.Stderr)
	}

	localFile := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(localFile, []byte("transfer-payload"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}

	// 1. Default table mode emits concise transfer line; -q suppresses it.
	upRes := execCLI(nil, "s3", "cp", localFile, "s3://xfer-src/a.txt")
	if upRes.Code != 0 || !strings.Contains(upRes.Stdout, "Copied ") || !strings.Contains(upRes.Stdout, "s3://xfer-src/a.txt (16 B)") || upRes.Stderr != "" {
		t.Fatalf("s3 cp default table = %+v", upRes)
	}
	upQuiet := execCLI(nil, "s3", "cp", localFile, "s3://xfer-src/q.txt", "-q")
	if upQuiet.Code != 0 || upQuiet.Stdout != "" || upQuiet.Stderr != "" {
		t.Fatalf("s3 cp -q = %+v, want silent", upQuiet)
	}

	// 2. Streaming download to stdout (`-`) keeps stdout pure and writes notice to stderr (suppressed by -q).
	dlStdout := execCLI(nil, "s3", "cp", "s3://xfer-src/a.txt", "-")
	if dlStdout.Code != 0 || dlStdout.Stdout != "transfer-payload" || !strings.Contains(dlStdout.Stderr, "Copied s3://xfer-src/a.txt -> - (16 B)") {
		t.Fatalf("s3 cp to '-' = %+v", dlStdout)
	}
	dlQuiet := execCLI(nil, "s3", "cp", "s3://xfer-src/a.txt", "-", "-q")
	if dlQuiet.Code != 0 || dlQuiet.Stdout != "transfer-payload" || dlQuiet.Stderr != "" {
		t.Fatalf("s3 cp to '-' -q = %+v", dlQuiet)
	}

	// 3. Structured JSON output populates bytes, etag, and version_id on upload, S3->S3 copy, and S3->S3 mv.
	assertS3TransferJSONMetadata(t, localFile)
	assertS3TransferAndSSECUsageExitCodes(t, localFile)
}

func assertS3TransferJSONMetadata(t *testing.T, localFile string) {
	t.Helper()

	var rec s3TransferRecord
	res := execCLI(nil, "s3", "cp", localFile, "s3://xfer-dst/uploaded.txt", "-o", "json")
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &rec) != nil || rec.Bytes != 16 || rec.ETag == "" || rec.VersionID == "" {
		t.Fatalf("upload -o json = (%+v, parsed=%+v)", res, rec)
	}

	rec = s3TransferRecord{}
	res = execCLI(nil, "s3", "cp", "s3://xfer-src/a.txt", "s3://xfer-dst/copied.txt", "-o", "json")
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &rec) != nil || rec.Bytes != 16 || rec.ETag == "" || rec.VersionID == "" {
		t.Fatalf("s3->s3 cp -o json = (%+v, parsed=%+v)", res, rec)
	}

	rec = s3TransferRecord{}
	res = execCLI(nil, "s3", "mv", "s3://xfer-src/a.txt", "s3://xfer-src/renamed.txt", "-o", "json")
	if res.Code != 0 || json.Unmarshal([]byte(res.Stdout), &rec) != nil || rec.Action != "mv" || rec.Bytes != 16 || rec.ETag == "" {
		t.Fatalf("s3->s3 rename mv -o json = (%+v, parsed=%+v)", res, rec)
	}

	mvTable := execCLI(nil, "s3", "mv", "s3://xfer-src/renamed.txt", "s3://xfer-src/final.txt")
	if mvTable.Code != 0 || !strings.Contains(mvTable.Stdout, "Moved s3://xfer-src/renamed.txt -> s3://xfer-src/final.txt (16 B)") {
		t.Fatalf("s3 mv table = %+v", mvTable)
	}
}

func assertS3TransferAndSSECUsageExitCodes(t *testing.T, localFile string) {
	t.Helper()

	dir := t.TempDir()
	oversizedKeyFile := filepath.Join(dir, "huge.key")
	_ = os.WriteFile(oversizedKeyFile, bytes.Repeat([]byte("A"), maxSSECKeyFileBytes+10), 0o600)
	invalidKeyFile := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(invalidKeyFile, []byte("not-a-valid-key"), 0o600)

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"stdin missing key", []string{"s3", "cp", "-", "s3://xfer-src/"}},
		{"dir without recursive", []string{"s3", "cp", dir, "s3://xfer-src/x"}},
		{"non-dir with recursive", []string{"s3", "cp", "--recursive", localFile, "s3://xfer-src/x"}},
		{"overlapping recursive cp", []string{"s3", "cp", "--recursive", "s3://xfer-src/tree", "s3://xfer-src/tree/sub"}},
		{"overlapping recursive mv", []string{"s3", "mv", "--recursive", "s3://xfer-src/tree", "s3://xfer-src/tree/sub"}},
		{"empty sse-c-key-file", []string{"s3", "stat", "--sse-c-key-file", "", "s3://xfer-src/final.txt"}},
		{"oversized sse-c-key-file", []string{"s3", "stat", "--sse-c-key-file", oversizedKeyFile, "s3://xfer-src/final.txt"}},
		{"invalid sse-c-key-file", []string{"s3", "stat", "--sse-c-key-file", invalidKeyFile, "s3://xfer-src/final.txt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := execCLI(strings.NewReader("x"), tc.args...)
			if res.Code != ExitUsage {
				t.Fatalf("%s exited %d, want ExitUsage (%d) (stderr=%q)", tc.name, res.Code, ExitUsage, res.Stderr)
			}
		})
	}
}

func TestS3RmUniformDeleteJSONProseAndEmptyStderr(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "rm-bkt", "cas")

	_, _, _ = execS3Cmd(strings.NewReader("one"), "cp", "-", "s3://rm-bkt/single.txt")
	_, _, _ = execS3Cmd(strings.NewReader("two"), "cp", "-", "s3://rm-bkt/batch/a.txt")
	_, _, _ = execS3Cmd(strings.NewReader("three"), "cp", "-", "s3://rm-bkt/batch/b.txt")

	// Single rm table prose: Title Case + period.
	singleRes := execCLI(nil, "s3", "rm", "s3://rm-bkt/single.txt")
	if singleRes.Code != 0 || singleRes.Stdout != "Deleted s3://rm-bkt/single.txt.\n" {
		t.Fatalf("single s3 rm table = %+v", singleRes)
	}

	// Recursive rm JSON: boolean `"deleted": true` + `"items": [...]`.
	batchRes := execCLI(nil, "s3", "rm", "--recursive", "-y", "s3://rm-bkt/batch/", "-o", "json")
	var batch s3RmBatchResult
	if batchRes.Code != 0 || json.Unmarshal([]byte(batchRes.Stdout), &batch) != nil || !batch.Deleted || batch.Count != 2 || len(batch.Items) != 2 {
		t.Fatalf("recursive s3 rm json = (%+v, parsed=%+v)", batchRes, batch)
	}

	// Empty recursive rm writes notice to stderr (not stdout), and -q suppresses it.
	emptyRes := execCLI(nil, "s3", "rm", "--recursive", "-y", "s3://rm-bkt/nothing/")
	if emptyRes.Code != 0 || emptyRes.Stdout != "" || !strings.Contains(emptyRes.Stderr, "No matching objects found.") {
		t.Fatalf("empty recursive s3 rm = %+v", emptyRes)
	}
	emptyQuiet := execCLI(nil, "s3", "rm", "--recursive", "-y", "s3://rm-bkt/nothing/", "-q")
	if emptyQuiet.Code != 0 || emptyQuiet.Stdout != "" || emptyQuiet.Stderr != "" {
		t.Fatalf("empty recursive s3 rm -q = %+v", emptyQuiet)
	}
}
