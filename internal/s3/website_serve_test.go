package s3_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/models"
)

type websiteHTTPResult struct {
	status int
	header http.Header
	body   []byte
}

type websiteTestFixture struct {
	env    *testEnv
	bucket string
	client *http.Client
	srv    *httptest.Server
}

func newWebsiteTestFixture(t *testing.T, whCfg s3.WebsiteHandlerConfig, st storage.StorageType) *websiteTestFixture {
	t.Helper()
	env := newTestEnv(t, s3.Config{})
	admin := env.createUser("webcomp-admin", models.RoleAdmin)

	bucket := "webcomp-" + string(st)
	if _, err := env.svc.Store.CreateBucket(env.ctx(), storage.CreateBucketInput{
		Name:            bucket,
		StorageType:     st,
		OwnerID:         &admin.ID,
		AnonymousAccess: storage.AccessDownload,
	}); err != nil {
		t.Fatalf("CreateBucket: %v", err)
	}
	if err := env.svc.Store.PutBucketWebsite(env.ctx(), bucket, storage.WebsiteConfig{
		IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
		ErrorDocument: &storage.WebsiteErrorDocument{Key: "404.html"},
	}); err != nil {
		t.Fatalf("PutBucketWebsite: %v", err)
	}

	wh := s3.NewWebsiteHandler(whCfg)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wh.ServeBucket(w, r.WithContext(env.app.Context(r.Context())), bucket, nil)
	}))
	t.Cleanup(srv.Close)

	// Disable transparent Go http.Transport gzip injection/decompression so tests
	// assert exact wire headers (Content-Encoding, Content-Length, Vary, ETag) and bytes.
	client := &http.Client{
		Transport: &http.Transport{DisableCompression: true},
	}
	t.Cleanup(client.CloseIdleConnections)

	return &websiteTestFixture{
		env:    env,
		bucket: bucket,
		client: client,
		srv:    srv,
	}
}

func (f *websiteTestFixture) putObject(t *testing.T, in storage.PutObjectInput) storage.Object {
	t.Helper()
	in.Bucket = f.bucket
	obj, err := f.env.svc.Store.PutObject(f.env.ctx(), in)
	if err != nil {
		t.Fatalf("PutObject(%s): %v", in.Key, err)
	}
	return obj
}

func (f *websiteTestFixture) do(t *testing.T, method, path string, headers map[string]string) websiteHTTPResult {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, f.srv.URL+path, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, path, err)
	}
	return websiteHTTPResult{
		status: resp.StatusCode,
		header: resp.Header.Clone(),
		body:   body,
	}
}

func decodeCompressedBody(t *testing.T, encoding string, raw []byte) []byte {
	t.Helper()
	switch encoding {
	case s3.WebsiteCompressionZstd:
		dec, err := zstd.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer dec.Close()
		out, err := io.ReadAll(dec)
		if err != nil {
			t.Fatalf("zstd decode: %v", err)
		}
		return out
	case s3.WebsiteCompressionGzip:
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer func() { _ = gr.Close() }()
		out, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("gzip decode: %v", err)
		}
		return out
	default:
		t.Fatalf("unexpected encoding %q", encoding)
		return nil
	}
}

func TestWebsiteHandlerCompressionBufferedStreamedHeadAnd304(t *testing.T) {
	t.Parallel()

	fix := newWebsiteTestFixture(t, s3.WebsiteHandlerConfig{}, storage.StorageCAS)

	smallJSON := []byte(strings.Repeat(`{"hello":"snowys3","n":42}`+"\n", 160)) // ~4 KiB (<= 64 KiB)
	largeJSON := []byte(strings.Repeat(`{"chunk":"streamed-website-asset","ok":true}`+"\n", 3200))
	incompressible := make([]byte, 4096)
	if _, err := rand.Read(incompressible); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	const cacheCtl = "public, max-age=300"
	const expires = "Wed, 21 Oct 2027 07:28:00 GMT"

	smallObj := fix.putObject(t, storage.PutObjectInput{
		Key:           "small.json",
		ContentLength: int64(len(smallJSON)),
		Body:          bytes.NewReader(smallJSON),
		ContentType:   "application/json; charset=utf-8",
		CacheControl:  cacheCtl,
		Expires:       expires,
	})
	largeObj := fix.putObject(t, storage.PutObjectInput{
		Key:           "large.json",
		ContentLength: int64(len(largeJSON)),
		Body:          bytes.NewReader(largeJSON),
		ContentType:   "application/json",
	})
	fix.putObject(t, storage.PutObjectInput{
		Key:           "random.txt",
		ContentLength: int64(len(incompressible)),
		Body:          bytes.NewReader(incompressible),
		ContentType:   "text/plain",
	})

	assertBufferedCompressedResponses(t, fix, smallObj, smallJSON, incompressible)
	assertStreamedAndHeadResponses(t, fix, smallObj, largeObj, largeJSON)
	assertUncompressedAnd304Responses(t, fix, smallObj, smallJSON, cacheCtl, expires)
}

func assertBufferedCompressedResponses(t *testing.T, fix *websiteTestFixture, smallObj storage.Object, smallJSON, incompressible []byte) {
	t.Helper()
	weakSmall := `W/"` + smallObj.ETag + `"`

	// Buffered <= 64 KiB GET with zstd: exact compressed Content-Length, weak ETag, Vary.
	res := fix.do(t, http.MethodGet, "/small.json", map[string]string{"Accept-Encoding": "gzip, zstd"})
	assertCompressedResponse(t, "small zstd", res, http.StatusOK, "zstd", weakSmall, true, smallJSON)

	// Buffered <= 64 KiB GET with gzip via q-value preference.
	res = fix.do(t, http.MethodGet, "/small.json", map[string]string{"Accept-Encoding": "zstd;q=0.5, gzip;q=0.9"})
	assertCompressedResponse(t, "small gzip", res, http.StatusOK, "gzip", weakSmall, true, smallJSON)

	// Incompressible <= 64 KiB text/plain MUST still honor negotiated encoding (no expand-abort).
	res = fix.do(t, http.MethodGet, "/random.txt", map[string]string{"Accept-Encoding": "zstd"})
	assertCompressedResponse(t, "incompressible zstd", res, http.StatusOK, "zstd", "", true, incompressible)
}

func assertStreamedAndHeadResponses(t *testing.T, fix *websiteTestFixture, smallObj, largeObj storage.Object, largeJSON []byte) {
	t.Helper()
	weakSmall := `W/"` + smallObj.ETag + `"`
	weakLarge := `W/"` + largeObj.ETag + `"`

	// Streamed > 64 KiB GET: chunked (Content-Length omitted), weak ETag, Vary, exact round-trip.
	res := fix.do(t, http.MethodGet, "/large.json", map[string]string{"Accept-Encoding": "zstd"})
	assertCompressedResponse(t, "large zstd", res, http.StatusOK, "zstd", weakLarge, false, largeJSON)

	// HEAD parity on both 4 KiB and 128 KiB: omits Content-Length, matches Content-Encoding/ETag/Vary.
	for _, tc := range []struct {
		path string
		etag string
	}{
		{"/small.json", weakSmall},
		{"/large.json", weakLarge},
	} {
		hres := fix.do(t, http.MethodHead, tc.path, map[string]string{"Accept-Encoding": "zstd"})
		if hres.status != http.StatusOK || len(hres.body) != 0 {
			t.Fatalf("HEAD %s = %d len=%d", tc.path, hres.status, len(hres.body))
		}
		if hres.header.Get("Content-Encoding") != "zstd" || hres.header.Get("ETag") != tc.etag || hres.header.Get("Vary") != "Accept-Encoding" {
			t.Fatalf("HEAD %s headers: ce=%q etag=%q vary=%q", tc.path, hres.header.Get("Content-Encoding"), hres.header.Get("ETag"), hres.header.Get("Vary"))
		}
		if hres.header.Get("Content-Length") != "" {
			t.Fatalf("HEAD %s Content-Length = %q, want omitted", tc.path, hres.header.Get("Content-Length"))
		}
	}
}

func assertUncompressedAnd304Responses(t *testing.T, fix *websiteTestFixture, smallObj storage.Object, smallJSON []byte, cacheCtl, expires string) {
	t.Helper()
	strongSmall := `"` + smallObj.ETag + `"`
	weakSmall := `W/"` + smallObj.ETag + `"`

	// Eligible object with no Accept-Encoding: uncompressed, strong ETag, exact Content-Length, Vary present.
	res := fix.do(t, http.MethodGet, "/small.json", nil)
	if res.status != http.StatusOK || res.header.Get("Content-Encoding") != "" {
		t.Fatalf("uncompressed GET = %d ce=%q", res.status, res.header.Get("Content-Encoding"))
	}
	if res.header.Get("ETag") != strongSmall || res.header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("uncompressed headers: ETag=%q Vary=%q", res.header.Get("ETag"), res.header.Get("Vary"))
	}
	if res.header.Get("Content-Length") != strconv.Itoa(len(smallJSON)) || !bytes.Equal(res.body, smallJSON) {
		t.Fatalf("uncompressed body mismatch: CL=%q len=%d", res.header.Get("Content-Length"), len(res.body))
	}

	// 304 Not Modified with weak ETag (compressed).
	res = fix.do(t, http.MethodGet, "/small.json", map[string]string{
		"Accept-Encoding": "zstd",
		"If-None-Match":   weakSmall,
	})
	if res.status != http.StatusNotModified || len(res.body) != 0 {
		t.Fatalf("304 compressed = %d len=%d", res.status, len(res.body))
	}
	if res.header.Get("ETag") != weakSmall ||
		res.header.Get("Vary") != "Accept-Encoding" ||
		res.header.Get("Cache-Control") != cacheCtl ||
		res.header.Get("Expires") != expires ||
		res.header.Get("Last-Modified") == "" {
		t.Fatalf("304 compressed headers = %v", res.header)
	}

	// 304 Not Modified without Accept-Encoding (eligible uncompressed -> strong ETag + Vary).
	res = fix.do(t, http.MethodGet, "/small.json", map[string]string{
		"If-Modified-Since": smallObj.UpdatedAt.UTC().Format(http.TimeFormat),
	})
	if res.status != http.StatusNotModified || res.header.Get("ETag") != strongSmall || res.header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("304 uncompressed IMS = %d ETag=%q Vary=%q", res.status, res.header.Get("ETag"), res.header.Get("Vary"))
	}

	// Strong If-Match with weak ETag -> 412 Precondition Failed.
	res = fix.do(t, http.MethodGet, "/small.json", map[string]string{
		"Accept-Encoding": "zstd",
		"If-Match":        weakSmall,
	})
	if res.status != http.StatusPreconditionFailed {
		t.Fatalf("If-Match weak ETag status = %d, want 412", res.status)
	}
}

func assertCompressedResponse(t *testing.T, label string, res websiteHTTPResult, wantStatus int, wantEnc, wantETag string, wantExactCL bool, wantPlain []byte) {
	t.Helper()
	if res.status != wantStatus || res.header.Get("Content-Encoding") != wantEnc {
		t.Fatalf("%s = %d ce=%q, want %d %q", label, res.status, res.header.Get("Content-Encoding"), wantStatus, wantEnc)
	}
	if res.header.Get("Vary") != "Accept-Encoding" {
		t.Fatalf("%s Vary = %q, want Accept-Encoding", label, res.header.Get("Vary"))
	}
	if wantETag != "" && res.header.Get("ETag") != wantETag {
		t.Fatalf("%s ETag = %q, want %q", label, res.header.Get("ETag"), wantETag)
	}
	if wantExactCL {
		if gotCL := res.header.Get("Content-Length"); gotCL != strconv.Itoa(len(res.body)) {
			t.Fatalf("%s Content-Length = %q, want %d", label, gotCL, len(res.body))
		}
	} else if gotCL := res.header.Get("Content-Length"); gotCL != "" {
		t.Fatalf("%s Content-Length = %q, want omitted", label, gotCL)
	}
	if !bytes.Equal(decodeCompressedBody(t, wantEnc, res.body), wantPlain) {
		t.Fatalf("%s decompressed body mismatch", label)
	}
}

func TestWebsiteHandlerCompressionSkipsAndErrorDocumentAndDisabled(t *testing.T) {
	t.Parallel()

	fix := newWebsiteTestFixture(t, s3.WebsiteHandlerConfig{}, storage.StorageFiletree)

	errDoc := []byte(strings.Repeat("<p>Custom 404 page</p>\n", 80))
	fix.putObject(t, storage.PutObjectInput{
		Key:           "404.html",
		ContentLength: int64(len(errDoc)),
		Body:          bytes.NewReader(errDoc),
		ContentType:   "text/html; charset=utf-8",
	})
	preEncoded := []byte(strings.Repeat("console.log('pre');\n", 80))
	fix.putObject(t, storage.PutObjectInput{
		Key:             "app.js",
		ContentLength:   int64(len(preEncoded)),
		Body:            bytes.NewReader(preEncoded),
		ContentType:     "text/javascript",
		ContentEncoding: "br",
	})
	bigHTML := []byte(strings.Repeat("<div>range test</div>\n", 80))
	fix.putObject(t, storage.PutObjectInput{
		Key:           "index.html",
		ContentLength: int64(len(bigHTML)),
		Body:          bytes.NewReader(bigHTML),
		ContentType:   "text/html",
	})
	fix.putObject(t, storage.PutObjectInput{
		Key:           "tiny.txt",
		ContentLength: 10,
		Body:          strings.NewReader("0123456789"),
		ContentType:   "text/plain",
	})
	fix.putObject(t, storage.PutObjectInput{
		Key:           "empty.txt",
		ContentLength: 0,
		Body:          http.NoBody,
		ContentType:   "text/plain",
	})
	pngData := bytes.Repeat([]byte{0x89, 0x50, 0x4e, 0x47}, 512)
	fix.putObject(t, storage.PutObjectInput{
		Key:           "logo.png",
		ContentLength: int64(len(pngData)),
		Body:          bytes.NewReader(pngData),
		ContentType:   "image/png",
	})

	assertErrorDocumentAndFallback(t, fix, errDoc)
	assertCompressionSkipsAndDisabled(t, fix, preEncoded, bigHTML)
}

func assertErrorDocumentAndFallback(t *testing.T, fix *websiteTestFixture, errDoc []byte) {
	t.Helper()

	// Custom 404.html ErrorDocument compresses on GET and matches on HEAD.
	res := fix.do(t, http.MethodGet, "/missing-page", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertCompressedResponse(t, "ErrorDocument GET", res, http.StatusNotFound, "zstd", "", true, errDoc)
	if !strings.HasPrefix(res.header.Get("ETag"), `W/"`) {
		t.Fatalf("ErrorDocument GET ETag = %q, want weak ETag", res.header.Get("ETag"))
	}

	hres := fix.do(t, http.MethodHead, "/missing-page", map[string]string{"Accept-Encoding": "zstd, gzip"})
	if hres.status != http.StatusNotFound || len(hres.body) != 0 ||
		hres.header.Get("Content-Encoding") != "zstd" ||
		hres.header.Get("Vary") != "Accept-Encoding" ||
		hres.header.Get("Content-Length") != "" {
		t.Fatalf("ErrorDocument HEAD = %d headers=%v", hres.status, hres.header)
	}

	// Synthetic fallback 404 HTML (no ErrorDocument present) remains uncompressed without Vary.
	if err := fix.env.svc.Store.PutBucketWebsite(fix.env.ctx(), fix.bucket, storage.WebsiteConfig{
		IndexDocument: &storage.WebsiteIndexDocument{Suffix: "index.html"},
	}); err != nil {
		t.Fatalf("PutBucketWebsite without ErrorDocument: %v", err)
	}
	res = fix.do(t, http.MethodGet, "/no-such-page", map[string]string{"Accept-Encoding": "zstd, gzip"})
	if res.status != http.StatusNotFound || res.header.Get("Content-Encoding") != "" || res.header.Get("Vary") != "" {
		t.Fatalf("synthetic fallback 404 = %d ce=%q vary=%q", res.status, res.header.Get("Content-Encoding"), res.header.Get("Vary"))
	}
}

func assertCompressionSkipsAndDisabled(t *testing.T, fix *websiteTestFixture, preEncoded, bigHTML []byte) {
	t.Helper()

	// Pre-encoded object preserves persisted Content-Encoding: br without re-encoding or Vary.
	res := fix.do(t, http.MethodGet, "/app.js", map[string]string{"Accept-Encoding": "zstd, gzip"})
	if res.status != http.StatusOK || res.header.Get("Content-Encoding") != "br" || res.header.Get("Vary") != "" || !bytes.Equal(res.body, preEncoded) {
		t.Fatalf("pre-encoded GET = %d ce=%q vary=%q", res.status, res.header.Get("Content-Encoding"), res.header.Get("Vary"))
	}

	// Range request serves 206 uncompressed without Content-Encoding or Vary.
	res = fix.do(t, http.MethodGet, "/index.html", map[string]string{
		"Accept-Encoding": "zstd, gzip",
		"Range":           "bytes=0-15",
	})
	if res.status != http.StatusPartialContent || res.header.Get("Content-Encoding") != "" || res.header.Get("Vary") != "" || !bytes.Equal(res.body, bigHTML[:16]) {
		t.Fatalf("range GET = %d ce=%q vary=%q body=%q", res.status, res.header.Get("Content-Encoding"), res.header.Get("Vary"), string(res.body))
	}

	// Small, 0-byte, and binary objects skip compression and omit Vary.
	for _, path := range []string{"/tiny.txt", "/empty.txt", "/logo.png"} {
		res = fix.do(t, http.MethodGet, path, map[string]string{"Accept-Encoding": "zstd, gzip"})
		if res.status != http.StatusOK || res.header.Get("Content-Encoding") != "" || res.header.Get("Vary") != "" {
			t.Fatalf("ineligible GET %s = %d ce=%q vary=%q", path, res.status, res.header.Get("Content-Encoding"), res.header.Get("Vary"))
		}
	}

	// Disabled website compression ([]string{}) skips compression and omits Vary.
	disabledFix := newWebsiteTestFixture(t, s3.WebsiteHandlerConfig{
		Compression: s3.WebsiteCompressionConfig{Encodings: []string{}},
	}, storage.StorageMemory)
	disabledFix.putObject(t, storage.PutObjectInput{
		Key:           "index.html",
		ContentLength: int64(len(bigHTML)),
		Body:          bytes.NewReader(bigHTML),
		ContentType:   "text/html",
	})
	res = disabledFix.do(t, http.MethodGet, "/", map[string]string{"Accept-Encoding": "zstd, gzip"})
	if res.status != http.StatusOK ||
		res.header.Get("Content-Encoding") != "" ||
		res.header.Get("Vary") != "" ||
		strings.HasPrefix(res.header.Get("ETag"), `W/`) ||
		!bytes.Equal(res.body, bigHTML) {
		t.Fatalf("disabled compression GET = %d headers=%v", res.status, res.header)
	}
}

func TestWebsiteHandlerBoundarySizesCustomOrderAndZeroMinBytes(t *testing.T) {
	t.Parallel()

	fix := newWebsiteTestFixture(t, s3.WebsiteHandlerConfig{
		Compression: s3.WebsiteCompressionConfig{
			Encodings: []string{s3.WebsiteCompressionGzip, s3.WebsiteCompressionZstd},
			MinBytes:  0,
		},
	}, storage.StorageFiletree)

	exact64KiB := bytes.Repeat([]byte("a"), 64*1024)
	over64KiB := bytes.Repeat([]byte("b"), 64*1024+1)
	tiny := []byte("tiny-body!")

	fix.putObject(t, storage.PutObjectInput{
		Key:           "exact64k.txt",
		ContentLength: int64(len(exact64KiB)),
		Body:          bytes.NewReader(exact64KiB),
		ContentType:   "text/plain",
	})
	fix.putObject(t, storage.PutObjectInput{
		Key:           "over64k.txt",
		ContentLength: int64(len(over64KiB)),
		Body:          bytes.NewReader(over64KiB),
		ContentType:   "text/plain",
	})
	fix.putObject(t, storage.PutObjectInput{
		Key:           "tiny.txt",
		ContentLength: int64(len(tiny)),
		Body:          bytes.NewReader(tiny),
		ContentType:   "text/plain",
	})
	fix.putObject(t, storage.PutObjectInput{
		Key:           "empty.txt",
		ContentLength: 0,
		Body:          http.NoBody,
		ContentType:   "text/plain",
	})

	// Exact 64 KiB hits buffered path with exact Content-Length; gzip wins tie-break.
	res := fix.do(t, http.MethodGet, "/exact64k.txt", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertCompressedResponse(t, "exact64k", res, http.StatusOK, "gzip", "", true, exact64KiB)

	// 64 KiB + 1 hits streamed chunked path (omits Content-Length).
	res = fix.do(t, http.MethodGet, "/over64k.txt", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertCompressedResponse(t, "over64k", res, http.StatusOK, "gzip", "", false, over64KiB)

	// MinBytes=0 compresses tiny 10B object, but still skips 0-byte object.
	res = fix.do(t, http.MethodGet, "/tiny.txt", map[string]string{"Accept-Encoding": "zstd, gzip"})
	assertCompressedResponse(t, "tiny MinBytes=0", res, http.StatusOK, "gzip", "", true, tiny)

	res = fix.do(t, http.MethodGet, "/empty.txt", map[string]string{"Accept-Encoding": "zstd, gzip"})
	if res.status != http.StatusOK || res.header.Get("Content-Encoding") != "" || res.header.Get("Vary") != "" || len(res.body) != 0 {
		t.Fatalf("empty MinBytes=0 GET = %d ce=%q vary=%q len=%d", res.status, res.header.Get("Content-Encoding"), res.header.Get("Vary"), len(res.body))
	}
}
