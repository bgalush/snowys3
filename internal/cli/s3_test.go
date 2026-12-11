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
	if objs, _ := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/"); strings.Join(objs, ",") != "s3://alpha/dir/,s3://alpha/root.txt" {
		t.Fatalf("object completions = %v", objs)
	}
	if nested, _ := lsCmd.ValidArgsFunction(lsCmd, nil, "s3://alpha/dir/"); strings.Join(nested, ",") != "s3://alpha/dir/nested.txt" {
		t.Fatalf("nested completions = %v", nested)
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
