package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/tests"
)

func newS3CmdWithSync() *cobra.Command {
	flags := &s3FlagValues{}
	rt := &s3Runtime{flags: flags}
	cmd := &cobra.Command{Use: "s3"}
	flags.bind(cmd.PersistentFlags())
	cmd.AddCommand(rt.newS3SyncCmd())
	return cmd
}

func execS3SyncCmd(in io.Reader, args ...string) (stdout, stderr string, err error) {
	if in == nil {
		in = strings.NewReader("")
	}
	var outBuf, errBuf bytes.Buffer
	cmd := newS3CmdWithSync()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetIn(in)
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(append([]string{"sync"}, args...))
	err = cmd.ExecuteContext(context.Background())
	return outBuf.String(), errBuf.String(), err
}

func TestS3MetadataExpiresAndFilterUnitValidation(t *testing.T) {
	t.Parallel()

	meta, err := parseS3MetadataPairs([]string{"Env=prod", "x-amz-meta-team=infra,core"})
	if err != nil || meta["env"] != "prod" || meta["team"] != "infra,core" {
		t.Fatalf("parseS3MetadataPairs valid = (%+v, %v)", meta, err)
	}
	for _, bad := range [][]string{{"noequals"}, {"=val"}, {"bad key=v"}, {"a=1", "A=2"}, {"k=val\nnewline"}} {
		if _, err := parseS3MetadataPairs(bad); err == nil {
			t.Errorf("parseS3MetadataPairs(%v) expected error", bad)
		}
	}

	if ts, err := parseS3Expires("2028-01-02T03:04:05Z"); err != nil || ts.Year() != 2028 {
		t.Fatalf("parseS3Expires RFC3339 = (%v, %v)", ts, err)
	}
	if ts, err := parseS3Expires("Sun, 02 Jan 2028 03:04:05 GMT"); err != nil || ts.Year() != 2028 {
		t.Fatalf("parseS3Expires HTTP-date = (%v, %v)", ts, err)
	}
	if _, err := parseS3Expires("not-a-date"); err == nil {
		t.Error("parseS3Expires invalid expected error")
	}

	if dir, err := parseS3MetadataDirective("copy"); err != nil || dir != types.MetadataDirectiveCopy {
		t.Fatalf("parseS3MetadataDirective(copy) = (%q, %v)", dir, err)
	}
	if dir, err := parseS3MetadataDirective("REPLACE"); err != nil || dir != types.MetadataDirectiveReplace {
		t.Fatalf("parseS3MetadataDirective(REPLACE) = (%q, %v)", dir, err)
	}
	if _, err := parseS3MetadataDirective("MERGE"); err == nil {
		t.Error("parseS3MetadataDirective(MERGE) expected error")
	}

	if got := detectLocalContentType("site/index.html"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("detectLocalContentType(index.html) = %q, want text/html*", got)
	}
	if got := detectLocalContentType("blob.unknownext999"); got != "application/octet-stream" {
		t.Errorf("detectLocalContentType(unknown) = %q, want application/octet-stream", got)
	}

	assertGlobFilterCases(t)
}

func assertGlobFilterCases(t *testing.T) {
	t.Helper()

	f1, err := newS3PathFilter([]string{"*.html"}, nil)
	if err != nil {
		t.Fatalf("newS3PathFilter include: %v", err)
	}
	if !f1.Match("index.html") || !f1.Match("sub/page.html") || f1.Match("app.js") {
		t.Fatal("include *.html filter mismatch")
	}

	f2, err := newS3PathFilter([]string{"*.html"}, []string{"*", "draft.html"})
	if err != nil {
		t.Fatalf("newS3PathFilter aws-style: %v", err)
	}
	if !f2.Match("sub/index.html") || f2.Match("sub/draft.html") || f2.Match("style.css") {
		t.Fatal("aws-style --exclude '*' --include '*.html' --exclude 'draft.html' mismatch")
	}

	f3, err := newS3PathFilter([]string{"assets/**/*.png"}, nil)
	if err != nil {
		t.Fatalf("newS3PathFilter doublestar: %v", err)
	}
	if !f3.Match("assets/logo.png") || !f3.Match("assets/a/b/icon.png") || f3.Match("other/logo.png") {
		t.Fatal("doublestar filter mismatch")
	}

	if _, err := newS3PathFilter([]string{"[bad"}, nil); err == nil {
		t.Error("invalid glob expected error")
	}
	if _, err := newS3PathFilter([]string{""}, nil); err == nil {
		t.Error("empty glob expected error")
	}
}

func TestS3TransferFlagValidationErrors(t *testing.T) {
	isolateHome(t)
	localFile := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"cp", "--metadata", "env=prod", "s3://b/k", localFile}, "s3:// destination"},
		{[]string{"cp", "--cache-control", "no-cache", "s3://b/k", localFile}, "s3:// destination"},
		{[]string{"cp", "--expires", "2028-01-01T00:00:00Z", "s3://b/k", localFile}, "s3:// destination"},
		{[]string{"cp", "--metadata-directive", "REPLACE", localFile, "s3://b/k"}, "both source and destination"},
		{[]string{"cp", "--metadata-directive", "COPY", "--cache-control", "no-cache", "s3://b/a", "s3://b/b"}, "COPY cannot be combined"},
		{[]string{"cp", "--concurrency", "0", localFile, "s3://b/k"}, "between 1 and 64"},
		{[]string{"cp", "--concurrency", "65", localFile, "s3://b/k"}, "between 1 and 64"},
		{[]string{"cp", "--include", "*.txt", localFile, "s3://b/k"}, "require --recursive"},
		{[]string{"cp", "--range", "bytes=0-3", localFile, "s3://b/k"}, "s3:// source"},
		{[]string{"cp", "--range", "invalid", "s3://b/k", localFile}, "invalid --range"},
		{[]string{"cp", "--range", "bytes=0-3", "--part-number", "1", "s3://b/k", localFile}, "mutually exclusive"},
		{[]string{"cp", "--part-number", "0", "s3://b/k", localFile}, "between 1 and 10000"},
		{[]string{"cp", "--part-number", "10001", "s3://b/k", localFile}, "between 1 and 10000"},
		{[]string{"cp", "--verify-checksum", localFile, "s3://b/k"}, "s3:// source"},
		{[]string{"cp", "--if-match", "abc", "-r", "s3://b/p/", t.TempDir()}, "cannot be combined with --recursive"},
	}
	for _, tc := range cases {
		if _, _, err := execS3Cmd(nil, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("s3 %v err = %v, want substring %q", tc.args, err, tc.want)
		}
	}
}

func TestS3CpMetadataHeadersMimeAndCopyDirectiveLive(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "meta-bkt", "cas")

	dir := t.TempDir()
	htmlFile := filepath.Join(dir, "index.html")
	rawFile := filepath.Join(dir, "blob.zzzunknown")
	if err := os.WriteFile(htmlFile, []byte("<h1>hi</h1>"), 0o600); err != nil {
		t.Fatalf("write html: %v", err)
	}
	if err := os.WriteFile(rawFile, []byte("raw-bytes"), 0o600); err != nil {
		t.Fatalf("write raw: %v", err)
	}

	// 1. Upload with MIME auto-detection + all HTTP headers + repeatable metadata.
	if _, _, err := execS3Cmd(nil, "cp",
		htmlFile, "s3://meta-bkt/index.html",
		"--cache-control", "max-age=3600",
		"--content-disposition", "inline; filename=index.html",
		"--content-encoding", "identity",
		"--content-language", "en-US",
		"--expires", "2028-01-02T03:04:05Z",
		"--metadata", "env=prod",
		"--metadata", "team=infra",
	); err != nil {
		t.Fatalf("cp index.html: %v", err)
	}
	st := mustStatS3Object(t, "s3://meta-bkt/index.html")
	if !strings.HasPrefix(st.ContentType, "text/html") ||
		st.CacheControl != "max-age=3600" ||
		st.ContentDisposition != "inline; filename=index.html" ||
		st.ContentEncoding != "identity" ||
		st.ContentLanguage != "en-US" ||
		st.Expires == "" ||
		st.Metadata["env"] != "prod" ||
		st.Metadata["team"] != "infra" {
		t.Fatalf("unexpected index.html stat: %+v", st)
	}

	// 2. Unknown extension falls back to application/octet-stream; --no-guess-mime-type suppresses guessing.
	if _, _, err := execS3Cmd(nil, "cp", rawFile, "s3://meta-bkt/raw.bin"); err != nil {
		t.Fatalf("cp raw: %v", err)
	}
	if stRaw := mustStatS3Object(t, "s3://meta-bkt/raw.bin"); stRaw.ContentType != "application/octet-stream" {
		t.Fatalf("raw ContentType = %q, want application/octet-stream", stRaw.ContentType)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--no-guess-mime-type", htmlFile, "s3://meta-bkt/noguess.html"); err != nil {
		t.Fatalf("cp noguess: %v", err)
	}
	if stNG := mustStatS3Object(t, "s3://meta-bkt/noguess.html"); stNG.ContentType != "application/octet-stream" {
		t.Fatalf("noguess ContentType = %q, want application/octet-stream", stNG.ContentType)
	}

	// 3. S3->S3 copy defaults to COPY (preserving headers/metadata), auto-switches to REPLACE on override.
	if _, _, err := execS3Cmd(nil, "cp", "s3://meta-bkt/index.html", "s3://meta-bkt/copied-keep.html"); err != nil {
		t.Fatalf("cp keep: %v", err)
	}
	if stKeep := mustStatS3Object(t, "s3://meta-bkt/copied-keep.html"); stKeep.Metadata["env"] != "prod" || stKeep.CacheControl != "max-age=3600" {
		t.Fatalf("copied-keep lost metadata: %+v", stKeep)
	}

	if _, _, err := execS3Cmd(nil, "cp", "s3://meta-bkt/index.html", "s3://meta-bkt/copied-replace.html",
		"--content-type", "text/plain",
		"--cache-control", "no-store",
		"--metadata", "env=staging",
	); err != nil {
		t.Fatalf("cp replace: %v", err)
	}
	stRep := mustStatS3Object(t, "s3://meta-bkt/copied-replace.html")
	if stRep.ContentType != "text/plain" || stRep.CacheControl != "no-store" || stRep.Metadata["env"] != "staging" || stRep.Metadata["team"] != "" {
		t.Fatalf("copied-replace stat = %+v", stRep)
	}

	// Explicit --metadata-directive REPLACE clears metadata.
	if _, _, err := execS3Cmd(nil, "cp", "s3://meta-bkt/index.html", "s3://meta-bkt/copied-cleared.html", "--metadata-directive", "REPLACE"); err != nil {
		t.Fatalf("cp cleared: %v", err)
	}
	if stClr := mustStatS3Object(t, "s3://meta-bkt/copied-cleared.html"); len(stClr.Metadata) != 0 || stClr.CacheControl != "" {
		t.Fatalf("copied-cleared should clear metadata/headers: %+v", stClr)
	}
}

func TestS3CpLocalMultipartConcurrentAndPartDownloadLive(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "mp-bkt", "cas")

	origThresh := s3MultipartUploadThreshold
	origPart := s3MultipartUploadPartSize
	s3MultipartUploadThreshold = 5 * 1024 * 1024
	s3MultipartUploadPartSize = 5 * 1024 * 1024
	t.Cleanup(func() {
		s3MultipartUploadThreshold = origThresh
		s3MultipartUploadPartSize = origPart
	})

	// 10 MiB + 1234 bytes -> 3 parts (5 MiB, 5 MiB, 1234 B).
	payload := make([]byte, 10*1024*1024+1234)
	for i := range payload {
		payload[i] = byte((i*17 + 3) & 0xff)
	}
	localBig := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(localBig, payload, 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}

	if _, _, err := execS3Cmd(nil, "cp", localBig, "s3://mp-bkt/big.json",
		"--concurrency", "3",
		"--cache-control", "max-age=120",
		"--metadata", "kind=multipart",
		"--checksum-algorithm", "CRC32C",
	); err != nil {
		t.Fatalf("cp local multipart: %v", err)
	}

	st := mustStatS3Object(t, "s3://mp-bkt/big.json")
	if st.Size != int64(len(payload)) || st.PartsCount != 3 || !strings.HasSuffix(st.ETag, "-3") ||
		st.ContentType != "application/json" || st.CacheControl != "max-age=120" ||
		st.Metadata["kind"] != "multipart" || st.ChecksumAlgorithm != "CRC32C" {
		t.Fatalf("multipart stat = %+v", st)
	}

	// Verify --part-number 2 downloads exact bytes of part 2.
	part2Path := filepath.Join(t.TempDir(), "part2.bin")
	if _, _, err := execS3Cmd(nil, "cp", "--part-number", "2", "s3://mp-bkt/big.json", part2Path); err != nil {
		t.Fatalf("cp --part-number 2: %v", err)
	}
	gotPart2, err := os.ReadFile(part2Path)
	if err != nil {
		t.Fatalf("read part2: %v", err)
	}
	wantPart2 := payload[5*1024*1024 : 10*1024*1024]
	if !bytes.Equal(gotPart2, wantPart2) {
		t.Fatalf("part 2 mismatch: got %d bytes, want %d bytes", len(gotPart2), len(wantPart2))
	}

	// Verify full download round-trip.
	dlPath := filepath.Join(t.TempDir(), "big-dl.json")
	if _, _, err := execS3Cmd(nil, "cp", "s3://mp-bkt/big.json", dlPath); err != nil {
		t.Fatalf("cp download multipart: %v", err)
	}
	gotFull, err := os.ReadFile(dlPath)
	if err != nil || !bytes.Equal(gotFull, payload) {
		t.Fatalf("full multipart download mismatch: err=%v len=%d", err, len(gotFull))
	}
}

func TestS3CpLocalMultipartAbortsOnPartError(t *testing.T) {
	isolateHome(t)
	origThresh := s3MultipartUploadThreshold
	origPart := s3MultipartUploadPartSize
	s3MultipartUploadThreshold = 1024
	s3MultipartUploadPartSize = 512
	t.Cleanup(func() {
		s3MultipartUploadThreshold = origThresh
		s3MultipartUploadPartSize = origPart
	})

	var aborted atomic.Bool
	var abortedUploadID atomic.Value
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>big.bin</Key><UploadId>up-abort-1</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && r.URL.Query().Get("uploadId") == "up-abort-1":
			if r.URL.Query().Get("partNumber") == "2" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`<Error><Code>InternalError</Code><Message>injected part failure</Message></Error>`))
				return
			}
			w.Header().Set("ETag", `"etag-part"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") == "up-abort-1":
			aborted.Store(true)
			abortedUploadID.Store(r.URL.Query().Get("uploadId"))
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer spy.Close()

	t.Setenv("SNOWY_ADDR", spy.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "AK")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "SK")

	bigFile := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("x"), 2048), 0o600); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}

	if _, _, err := execS3Cmd(nil, "cp", bigFile, "s3://b/big.bin", "--concurrency", "2"); err == nil {
		t.Fatal("expected part upload error")
	}
	if !aborted.Load() || abortedUploadID.Load() != "up-abort-1" {
		t.Fatalf("expected AbortMultipartUpload for up-abort-1, aborted=%v id=%v", aborted.Load(), abortedUploadID.Load())
	}
}

func TestS3CpAndMvFiltersDryRunAndConcurrencyLive(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "filt-bkt", "cas")

	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o750); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	_ = os.WriteFile(filepath.Join(srcDir, "index.html"), []byte("<html>home</html>"), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "about.html"), []byte("<html>about</html>"), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "debug.log"), []byte("log"), 0o600)
	_ = os.WriteFile(filepath.Join(srcDir, "sub", "skip.tmp"), []byte("tmp"), 0o600)

	// 1. --dry-run preview emits dry_run=true JSON and does not upload anything.
	dryOut, _, err := execS3Cmd(nil, "cp", "-r", "--dry-run", "--include", "*.html", srcDir, "s3://filt-bkt/site/", "-o", "json")
	if err != nil {
		t.Fatalf("cp --dry-run: %v", err)
	}
	var dryRecs []s3TransferRecord
	if err := json.Unmarshal([]byte(dryOut), &dryRecs); err != nil || len(dryRecs) != 2 || !dryRecs[0].DryRun {
		t.Fatalf("dry-run records = (%+v, err=%v)", dryRecs, err)
	}
	if lsOut, _, err := execS3Cmd(nil, "ls", "-r", "s3://filt-bkt/", "-o", "json"); err != nil || strings.TrimSpace(lsOut) != "[]" {
		t.Fatalf("dry-run unexpectedly mutated bucket: out=%q err=%v", lsOut, err)
	}

	// 2. Real recursive cp with --include "*.html" and --concurrency 4 uploads only .html files.
	if _, _, err := execS3Cmd(nil, "cp", "-r", "--concurrency", "4", "--include", "*.html", srcDir, "s3://filt-bkt/site/"); err != nil {
		t.Fatalf("cp -r filtered: %v", err)
	}
	lsOut, _, err := execS3Cmd(nil, "ls", "-r", "s3://filt-bkt/site/", "-o", "json")
	var listed []s3ObjectListItem
	if err != nil || json.Unmarshal([]byte(lsOut), &listed) != nil || len(listed) != 2 {
		t.Fatalf("filtered ls = (%q, err=%v)", lsOut, err)
	}

	// 3. Dry-run mv leaves source objects and local files intact.
	mvDryOut, _, err := execS3Cmd(nil, "mv", "-r", "--dry-run", "s3://filt-bkt/site/", "s3://filt-bkt/moved/")
	if err != nil || !strings.Contains(mvDryOut, "(dry-run) Would move") {
		t.Fatalf("mv --dry-run = (%q, %v)", mvDryOut, err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://filt-bkt/site/index.html"); err != nil {
		t.Fatalf("mv --dry-run deleted source object: %v", err)
	}
}

func TestS3MvFullFlagsAndSSECFallbackLive(t *testing.T) {
	isolateHome(t)

	// 1. Spy server verifies same-bucket mv WITH destination modifiers skips ?renameObject and uses Copy+Delete.
	var sawRename, sawCopy, sawDelete atomic.Bool
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Query().Has("renameObject"):
			sawRename.Store(true)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
			sawCopy.Store(true)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<CopyObjectResult><ETag>"abc123"</ETag></CopyObjectResult>`))
		case r.Method == http.MethodDelete:
			sawDelete.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodHead:
			w.Header().Set("Content-Length", "5")
			w.Header().Set("ETag", `"abc123"`)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer spy.Close()

	t.Setenv("SNOWY_ADDR", spy.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "AK")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "SK")
	if _, _, err := execS3Cmd(nil, "mv", "s3://b/a.txt", "s3://b/b.txt", "--cache-control", "no-cache"); err != nil {
		t.Fatalf("spy mv with modifier: %v", err)
	}
	if sawRename.Load() || !sawCopy.Load() || !sawDelete.Load() {
		t.Fatalf("expected Copy+Delete without RenameObject, got rename=%v copy=%v delete=%v", sawRename.Load(), sawCopy.Load(), sawDelete.Load())
	}

	// 2. Live server SSE-C move & metadata/tag/redirect move.
	env := startLiveCLIEnv(t, tests.WithDev(true), tests.WithMasterKey(testPersistentKey(0x72))).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "mv-bkt", "cas")

	key1Path := writeRandomSSECKeyFile(t, "key1.bin")
	key2Path := writeRandomSSECKeyFile(t, "key2.bin")

	if _, _, err := execS3Cmd(strings.NewReader("secret-payload"), "cp", "-", "s3://mv-bkt/plain.bin"); err != nil {
		t.Fatalf("seed plain.bin: %v", err)
	}

	// Same-bucket mv upgrading plaintext object to SSE-C key1 + metadata + tags + redirect.
	if _, _, err := execS3Cmd(nil, "mv", "s3://mv-bkt/plain.bin", "s3://mv-bkt/enc1.bin",
		"--sse-c-key-file", key1Path,
		"--metadata", "tier=secret",
		"--tags", "owner=secops",
		"--website-redirect", "/redirected.html",
		"--cache-control", "private",
	); err != nil {
		t.Fatalf("mv to SSE-C key1: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://mv-bkt/plain.bin"); err == nil {
		t.Fatal("expected plain.bin to be deleted after mv")
	}

	// Verify SSE-C key1 stat & tags.
	st1Out, _, err := execS3Cmd(nil, "stat", "s3://mv-bkt/enc1.bin", "--sse-c-key-file", key1Path, "-o", "json")
	var st1 s3StatResult
	if err != nil || json.Unmarshal([]byte(st1Out), &st1) != nil {
		t.Fatalf("stat enc1.bin: out=%q err=%v", st1Out, err)
	}
	if st1.SSECustomerAlgorithm != "AES256" || st1.Metadata["tier"] != "secret" || st1.WebsiteRedirectLocation != "/redirected.html" || st1.CacheControl != "private" {
		t.Fatalf("enc1.bin stat mismatch: %+v", st1)
	}

	// Same-bucket mv rotating SSE-C key1 -> key2.
	if _, _, err := execS3Cmd(nil, "mv", "s3://mv-bkt/enc1.bin", "s3://mv-bkt/enc2.bin",
		"--sse-c-copy-source-key-file", key1Path,
		"--sse-c-key-file", key2Path,
	); err != nil {
		t.Fatalf("mv rotate SSE-C key1->key2: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://mv-bkt/enc1.bin", "--sse-c-key-file", key1Path); err == nil {
		t.Fatal("expected enc1.bin deleted after SSE-C rotation mv")
	}
	gotBody, _, err := execS3Cmd(nil, "cp", "s3://mv-bkt/enc2.bin", "-", "--sse-c-key-file", key2Path)
	if err != nil || gotBody != "secret-payload" {
		t.Fatalf("download enc2.bin = (%q, %v)", gotBody, err)
	}
}

func TestS3CpDownloadRangeConditionalsAndVerifyChecksum(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "dl-bkt", "cas")

	// Upload with SHA256 checksum and --if-none-match "*" (must succeed on new object).
	if _, _, err := execS3Cmd(strings.NewReader("0123456789abcdef"), "cp", "-", "s3://dl-bkt/data.txt",
		"--checksum-algorithm", "SHA256",
		"--if-none-match", "*",
	); err != nil {
		t.Fatalf("initial conditional cp: %v", err)
	}
	// Repeating --if-none-match "*" on existing object must fail with ExitConflict.
	if _, _, err := execS3Cmd(strings.NewReader("overwrite"), "cp", "-", "s3://dl-bkt/data.txt", "--if-none-match", "*"); err == nil {
		t.Fatal("expected conditional write failure on existing object")
	} else if ce := classifyError(err); ce.ExitCode != ExitConflict {
		t.Fatalf("conditional write exit=%d want %d (err=%v)", ce.ExitCode, ExitConflict, err)
	}

	st := mustStatS3Object(t, "s3://dl-bkt/data.txt")
	quotedETag := `"` + st.ETag + `"`

	// Byte range downloads.
	if out, _, err := execS3Cmd(nil, "cp", "--range", "bytes=0-4", "s3://dl-bkt/data.txt", "-"); err != nil || out != "01234" {
		t.Fatalf("--range bytes=0-4 = (%q, %v)", out, err)
	}
	if out, _, err := execS3Cmd(nil, "cp", "--range", "bytes=-4", "s3://dl-bkt/data.txt", "-"); err != nil || out != "cdef" {
		t.Fatalf("--range bytes=-4 = (%q, %v)", out, err)
	}

	// --verify-checksum succeeds against live server.
	dlFile := filepath.Join(t.TempDir(), "verified.txt")
	if _, _, err := execS3Cmd(nil, "cp", "--verify-checksum", "s3://dl-bkt/data.txt", dlFile); err != nil {
		t.Fatalf("--verify-checksum live: %v", err)
	}

	// Conditional GetObject (--if-match and --if-none-match).
	if out, _, err := execS3Cmd(nil, "cp", "--if-match", quotedETag, "s3://dl-bkt/data.txt", "-"); err != nil || out != "0123456789abcdef" {
		t.Fatalf("--if-match matching = (%q, %v)", out, err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--if-match", `"00000000000000000000000000000000"`, "s3://dl-bkt/data.txt", "-"); err == nil {
		t.Fatal("expected --if-match mismatch to fail")
	}
	if _, _, err := execS3Cmd(nil, "cp", "--if-none-match", quotedETag, "s3://dl-bkt/data.txt", "-"); err == nil {
		t.Fatal("expected --if-none-match matching etag to fail (304)")
	}

	// Conditional CopyObject (--if-none-match "*" fails if destination already exists).
	if _, _, err := execS3Cmd(nil, "cp", "s3://dl-bkt/data.txt", "s3://dl-bkt/copy.txt", "--if-none-match", "*"); err != nil {
		t.Fatalf("conditional copy new dest: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "s3://dl-bkt/data.txt", "s3://dl-bkt/copy.txt", "--if-none-match", "*"); err == nil {
		t.Fatal("expected conditional copy to existing dest to fail")
	}

	// Spy server returning corrupted body with valid-looking x-amz-checksum-sha256 header MUST fail under --verify-checksum.
	var sawChecksumMode atomic.Bool
	corruptSpy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Checksum-Mode") == "ENABLED" {
			sawChecksumMode.Store(true)
		}
		w.Header().Set("ETag", `"deadbeef"`)
		w.Header().Set("x-amz-checksum-sha256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("corrupted-bytes"))
	}))
	defer corruptSpy.Close()

	t.Setenv("SNOWY_ADDR", corruptSpy.URL)
	if _, _, err := execS3Cmd(nil, "cp", "--verify-checksum", "s3://dl-bkt/corrupt.txt", filepath.Join(t.TempDir(), "corrupt.txt")); err == nil {
		t.Fatal("expected --verify-checksum to fail on corrupted payload")
	}
	if !sawChecksumMode.Load() {
		t.Fatal("expected x-amz-checksum-mode: ENABLED header on GetObject")
	}
}

func TestS3SyncLocalS3AndS3ToS3Live(t *testing.T) {
	isolateHome(t)
	env := startLiveCLIEnv(t, tests.WithDev(true), tests.WithMasterKey(testPersistentKey(0x73))).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "sync-a", "cas")
	env.CreateBucket(t, "sync-b", "cas")

	verifySyncLocalToS3(t)
	verifySyncS3ToS3(t)
	verifySyncS3ToLocal(t)
}

func verifySyncLocalToS3(t *testing.T) {
	t.Helper()

	localSrc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(localSrc, "sub"), 0o750); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	fileA := filepath.Join(localSrc, "index.html")
	fileB := filepath.Join(localSrc, "sub", "note.txt")
	fileSkip := filepath.Join(localSrc, "ignore.tmp")
	_ = os.WriteFile(fileA, []byte("<h1>v1</h1>"), 0o600)
	_ = os.WriteFile(fileB, []byte("hello"), 0o600)
	_ = os.WriteFile(fileSkip, []byte("temp"), 0o600)

	// Initial sync with --exclude "*.tmp" and metadata/headers.
	res1 := mustSyncJSON(t, localSrc, "s3://sync-a/site/",
		"--exclude", "*.tmp",
		"--cache-control", "max-age=600",
		"--metadata", "app=web",
	)
	if res1.Uploaded != 2 || res1.Skipped != 0 || res1.Deleted != 0 || res1.DryRun {
		t.Fatalf("sync #1 unexpected result: %+v", res1)
	}
	stHTML := mustStatS3Object(t, "s3://sync-a/site/index.html")
	if !strings.HasPrefix(stHTML.ContentType, "text/html") || stHTML.CacheControl != "max-age=600" || stHTML.Metadata["app"] != "web" {
		t.Fatalf("synced index.html stat = %+v", stHTML)
	}

	// Second sync with no changes skips both files.
	if res2 := mustSyncJSON(t, localSrc, "s3://sync-a/site/", "--exclude", "*.tmp"); res2.Uploaded != 0 || res2.Skipped != 2 {
		t.Fatalf("sync #2 should skip all: %+v", res2)
	}

	// Same-size newer mtime: skipped under --size-only, uploaded without --size-only.
	future := time.Now().Add(5 * time.Second)
	_ = os.WriteFile(fileB, []byte("world"), 0o600) // same length (5 bytes)
	_ = os.Chtimes(fileB, future, future)

	if resSizeOnly := mustSyncJSON(t, localSrc, "s3://sync-a/site/", "--exclude", "*.tmp", "--size-only"); resSizeOnly.Uploaded != 0 || resSizeOnly.Skipped != 2 {
		t.Fatalf("sync --size-only should skip same-size mtime change: %+v", resSizeOnly)
	}
	if resMtime := mustSyncJSON(t, localSrc, "s3://sync-a/site/", "--exclude", "*.tmp"); resMtime.Uploaded != 1 || resMtime.Skipped != 1 {
		t.Fatalf("sync mtime should upload 1 modified file: %+v", resMtime)
	}

	// Extraneous S3 object + --delete confirmation guardrail.
	if _, _, err := execS3Cmd(strings.NewReader("stale"), "cp", "-", "s3://sync-a/site/stale.txt"); err != nil {
		t.Fatalf("seed stale.txt: %v", err)
	}
	if _, _, err := execS3SyncCmd(nil, localSrc, "s3://sync-a/site/", "--delete"); err == nil || !strings.Contains(err.Error(), "-y/--yes") {
		t.Fatalf("sync --delete without -y expected confirmation error, got %v", err)
	}
	// --delete --dry-run does NOT require -y and does NOT delete stale.txt.
	outDryDel, _, err := execS3SyncCmd(nil, localSrc, "s3://sync-a/site/", "--exclude", "*.tmp", "--delete", "--dry-run", "-o", "yaml")
	var resDryDel s3SyncResult
	if err != nil || yaml.Unmarshal([]byte(outDryDel), &resDryDel) != nil || !resDryDel.DryRun || resDryDel.Deleted != 1 {
		t.Fatalf("sync --delete --dry-run yaml = (%q, err=%v)", outDryDel, err)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://sync-a/site/stale.txt"); err != nil {
		t.Fatalf("dry-run deleted stale.txt: %v", err)
	}
	// Real --delete -y removes stale.txt.
	if resDel := mustSyncJSON(t, localSrc, "s3://sync-a/site/", "--exclude", "*.tmp", "--delete", "-y"); resDel.Deleted != 1 {
		t.Fatalf("sync --delete -y = %+v", resDel)
	}
	if _, _, err := execS3Cmd(nil, "stat", "s3://sync-a/site/stale.txt"); err == nil {
		t.Fatal("stale.txt should have been deleted")
	}
}

func verifySyncS3ToS3(t *testing.T) {
	t.Helper()

	if _, _, err := execS3SyncCmd(nil, "s3://sync-a/site/", "s3://sync-a/site/nested/"); err == nil || !strings.Contains(err.Error(), "overlapping") {
		t.Fatalf("expected overlapping S3->S3 sync error, got %v", err)
	}
	if resS3Copy := mustSyncJSON(t, "s3://sync-a/site/", "s3://sync-b/mirror/", "--sse", "AES256"); resS3Copy.Copied != 2 {
		t.Fatalf("sync s3->s3 = %+v", resS3Copy)
	}
	if stMirror := mustStatS3Object(t, "s3://sync-b/mirror/index.html"); stMirror.SSEAlgorithm != "AES256" {
		t.Fatalf("mirrored object missing AES256 SSE: %+v", stMirror)
	}
}

func verifySyncS3ToLocal(t *testing.T) {
	t.Helper()

	localDst := filepath.Join(t.TempDir(), "dl")
	if err := os.MkdirAll(localDst, 0o750); err != nil {
		t.Fatalf("mkdir localDst: %v", err)
	}
	_ = os.WriteFile(filepath.Join(localDst, "extra.txt"), []byte("remove me"), 0o600)
	_ = os.WriteFile(filepath.Join(localDst, "protected.keep"), []byte("keep me"), 0o600)

	t.Setenv("TERM", "xterm-256color")
	origForce := ttyProgressForceForTest
	ttyProgressForceForTest = true
	t.Cleanup(func() { ttyProgressForceForTest = origForce })

	outDl, errDl, err := execS3SyncCmd(nil, "s3://sync-b/mirror/", localDst, "--exclude", "*.keep", "--delete", "-y")
	if err != nil {
		t.Fatalf("sync s3->local: %v", err)
	}
	if !strings.Contains(outDl, "Downloaded") || !strings.Contains(outDl, "Deleted") {
		t.Fatalf("sync s3->local table output unexpected: %q", outDl)
	}
	if errDl != "" && !strings.HasSuffix(errDl, "\r\033[K") {
		t.Fatalf("sync TTY progress did not clear cleanly: %q", errDl)
	}
	if _, err := os.Stat(filepath.Join(localDst, "extra.txt")); !os.IsNotExist(err) {
		t.Fatal("expected extra.txt to be removed by --delete")
	}
	if _, err := os.Stat(filepath.Join(localDst, "protected.keep")); err != nil {
		t.Fatal("expected excluded protected.keep to survive --delete")
	}

	// Immediate re-sync with -q emits 0 bytes on stdout and stderr.
	qOut, qErr, err := execS3SyncCmd(nil, "s3://sync-b/mirror/", localDst, "--exclude", "*.keep", "-q")
	if err != nil || qOut != "" || qErr != "" {
		t.Fatalf("sync -q = (out=%q, errOut=%q, err=%v)", qOut, qErr, err)
	}
}

func mustSyncJSON(t *testing.T, args ...string) s3SyncResult {
	t.Helper()
	out, _, err := execS3SyncCmd(nil, append(args, "-o", "json")...)
	if err != nil {
		t.Fatalf("sync %v failed: %v", args, err)
	}
	var res s3SyncResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("decode sync JSON %q: %v", out, err)
	}
	return res
}

func TestS3TransferAndSyncHelpAndCompletionsContract(t *testing.T) {
	isolateHome(t)

	root := NewRootCmd(strings.NewReader(""), io.Discard, io.Discard)
	s3Cmd := findSubcommand(t, root, "s3")
	cpCmd := findSubcommand(t, s3Cmd, "cp")
	mvCmd := findSubcommand(t, s3Cmd, "mv")

	syncParent := newS3CmdWithSync()
	syncCmd := findSubcommand(t, syncParent, "sync")

	for _, cmd := range []*cobra.Command{cpCmd, mvCmd, syncCmd} {
		if len(cmd.Short) == 0 || len(cmd.Short) > 60 {
			t.Errorf("%s Short invalid len (%d): %q", cmd.CommandPath(), len(cmd.Short), cmd.Short)
		}
		if strings.Contains(cmd.Long, "/snowy/api/v1/") {
			t.Errorf("%s Long leaks raw REST path: %q", cmd.CommandPath(), cmd.Long)
		}
		if cmd.ValidArgsFunction == nil {
			t.Errorf("%s missing ValidArgsFunction", cmd.CommandPath())
		}
		if fn, ok := cmd.GetFlagCompletionFunc("metadata-directive"); !ok {
			t.Errorf("%s missing completion for --metadata-directive", cmd.CommandPath())
		} else if comps, dir := fn(cmd, nil, ""); dir != cobra.ShellCompDirectiveNoFileComp || strings.Join(comps, ",") != "COPY,REPLACE" {
			t.Errorf("%s --metadata-directive completions = (%v, %v)", cmd.CommandPath(), comps, dir)
		}
		for _, noFile := range []string{"metadata", "content-type", "cache-control", "expires", "concurrency", "include", "exclude"} {
			if _, ok := cmd.GetFlagCompletionFunc(noFile); !ok {
				t.Errorf("%s missing completion func for --%s", cmd.CommandPath(), noFile)
			}
		}
	}

	for _, flagName := range []string{"range", "part-number", "if-match", "if-none-match"} {
		if _, ok := cpCmd.GetFlagCompletionFunc(flagName); !ok {
			t.Errorf("cp missing completion func for --%s", flagName)
		}
	}

	// Verify sync positional arg completion supports both s3:// and local files.
	if comps, dir := syncCmd.ValidArgsFunction(syncCmd, nil, "s3:"); dir != cobra.ShellCompDirectiveNoSpace|cobra.ShellCompDirectiveNoFileComp || len(comps) != 1 || comps[0] != "s3://" {
		t.Errorf("sync s3: completion = (%v, %v)", comps, dir)
	}
	if _, dir := syncCmd.ValidArgsFunction(syncCmd, nil, "./"); dir != cobra.ShellCompDirectiveDefault {
		t.Errorf("sync local path completion directive = %v, want Default", dir)
	}
}

func TestSharedGlobFilterLinearDPAndMultipartLockChecksum(t *testing.T) {
	t.Parallel()

	// 1. Shared filter matches AWS-style --exclude "*" --include "*.json" and linear-DP "**".
	f, err := newS3PathFilter([]string{"*.json"}, []string{"*"})
	if err != nil {
		t.Fatalf("newS3PathFilter: %v", err)
	}
	if !f.Match("a/b/data.json") || f.Match("a/b/data.txt") {
		t.Fatalf("AWS-style exclude * + include *.json mismatch")
	}
	// Pathological multi-doublestar pattern must complete instantaneously in linear DP.
	deep, err := newS3PathFilter([]string{"**/**/**/**/**/target.txt"}, nil)
	if err != nil {
		t.Fatalf("newS3PathFilter deep: %v", err)
	}
	longPath := strings.Repeat("a/", 30) + "other.txt"
	if deep.Match(longPath) {
		t.Fatalf("unexpected match on %s", longPath)
	}
	if !deep.Match(strings.Repeat("a/", 30) + "target.txt") {
		t.Fatalf("expected match on deep target.txt")
	}

	// 2. Multipart upload inherits forced CRC32 checksum when Object Lock or requirePutChecksum is set.
	tc := &s3TransferContext{lockLegalHold: types.ObjectLockLegalHoldStatusOn}
	if got := tc.effectiveUploadChecksumAlgorithm(); got != types.ChecksumAlgorithmCrc32 {
		t.Fatalf("lock effective checksum = %q, want CRC32", got)
	}
	tc2 := &s3TransferContext{}
	tc2.requirePutChecksum.Store(true)
	if got := tc2.effectiveUploadChecksumAlgorithm(); got != types.ChecksumAlgorithmCrc32 {
		t.Fatalf("requirePutChecksum effective checksum = %q, want CRC32", got)
	}
	createIn := tc.buildCreateMultipartUploadInput(S3URI{Bucket: "b", Key: "k"}, "application/octet-stream", tc.effectiveUploadChecksumAlgorithm())
	if createIn.ChecksumAlgorithm != types.ChecksumAlgorithmCrc32 {
		t.Fatalf("CreateMultipartUpload ChecksumAlgorithm = %q, want CRC32", createIn.ChecksumAlgorithm)
	}
}

func mustStatS3Object(t *testing.T, uri string) s3StatResult {
	t.Helper()
	out, _, err := execS3Cmd(nil, "stat", uri, "-o", "json")
	if err != nil {
		t.Fatalf("stat %s: %v", uri, err)
	}
	var st s3StatResult
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("decode stat %s (%q): %v", uri, out, err)
	}
	return st
}

func writeRandomSSECKeyFile(t *testing.T, name string) string {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, key[:], 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	return p
}
