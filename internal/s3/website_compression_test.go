package s3

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

func TestParseWebsiteCompressionEncodings(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		raw  string
		want []string
	}{
		{"zstd,gzip", []string{"zstd", "gzip"}},
		{"gzip,zstd", []string{"gzip", "zstd"}},
		{" GZIP , ZSTD ", []string{"gzip", "zstd"}},
		{"zstd", []string{"zstd"}},
		{"GZIP", []string{"gzip"}},
		{"off", []string{}},
		{" OFF ", []string{}},
	}
	for _, tc := range validCases {
		got, err := ParseWebsiteCompressionEncodings(tc.raw)
		if err != nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got == nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) returned nil slice, want non-nil %v", tc.raw, tc.want)
			continue
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"zstd,",
		",gzip",
		"zstd,,gzip",
		"br",
		"deflate",
		"identity",
		"zstd,br",
		"zstd,zstd",
		"ZSTD,zstd",
		"off,gzip",
		"zstd,off",
		"off,off",
	}
	for _, raw := range invalidCases {
		if got, err := ParseWebsiteCompressionEncodings(raw); err == nil {
			t.Errorf("ParseWebsiteCompressionEncodings(%q) = %v, want error", raw, got)
		}
	}
}

func TestValidateWebsiteCompressionEncodings(t *testing.T) {
	t.Parallel()

	// nil -> default ["zstd", "gzip"] and caller mutation must not affect future defaults.
	def, err := ValidateWebsiteCompressionEncodings(nil)
	if err != nil || !slices.Equal(def, []string{"zstd", "gzip"}) {
		t.Fatalf("ValidateWebsiteCompressionEncodings(nil) = (%v, %v), want [zstd gzip]", def, err)
	}
	def[0] = "mutated"
	if again := DefaultWebsiteCompressionEncodings(); !slices.Equal(again, []string{"zstd", "gzip"}) {
		t.Fatalf("DefaultWebsiteCompressionEncodings() mutated to %v", again)
	}

	// Non-nil empty -> non-nil empty (disabled).
	disabled, err := ValidateWebsiteCompressionEncodings([]string{})
	if err != nil || disabled == nil || len(disabled) != 0 {
		t.Fatalf("ValidateWebsiteCompressionEncodings([]) = (%#v, %v), want non-nil empty", disabled, err)
	}

	// Preserves order and normalizes casing/whitespace.
	ordered, err := ValidateWebsiteCompressionEncodings([]string{" GZIP ", "Zstd"})
	if err != nil || !slices.Equal(ordered, []string{"gzip", "zstd"}) {
		t.Fatalf("ValidateWebsiteCompressionEncodings([GZIP Zstd]) = (%v, %v)", ordered, err)
	}

	for _, bad := range [][]string{
		{""},
		{"   "},
		{"off"},
		{"br"},
		{"zstd", "ZSTD"},
		{"gzip", "deflate"},
	} {
		if got, err := ValidateWebsiteCompressionEncodings(bad); err == nil {
			t.Errorf("ValidateWebsiteCompressionEncodings(%v) = %v, want error", bad, got)
		}
	}
}

func TestNormalizeWebsiteCompressionConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   WebsiteCompressionConfig
		want WebsiteCompressionConfig
	}{
		{
			name: "zero value gets defaults",
			in:   WebsiteCompressionConfig{},
			want: WebsiteCompressionConfig{Encodings: []string{"zstd", "gzip"}, MinBytes: DefaultWebsiteCompressionMinBytes},
		},
		{
			name: "nil encodings with custom min bytes",
			in:   WebsiteCompressionConfig{MinBytes: 512},
			want: WebsiteCompressionConfig{Encodings: []string{"zstd", "gzip"}, MinBytes: 512},
		},
		{
			name: "explicit zero min bytes with non-nil encodings",
			in:   WebsiteCompressionConfig{Encodings: DefaultWebsiteCompressionEncodings(), MinBytes: 0},
			want: WebsiteCompressionConfig{Encodings: []string{"zstd", "gzip"}, MinBytes: 0},
		},
		{
			name: "disabled non-nil empty slice",
			in:   WebsiteCompressionConfig{Encodings: []string{}, MinBytes: 0},
			want: WebsiteCompressionConfig{Encodings: []string{}, MinBytes: 0},
		},
		{
			name: "negative min bytes defaults to 1024",
			in:   WebsiteCompressionConfig{Encodings: []string{"gzip"}, MinBytes: -10},
			want: WebsiteCompressionConfig{Encodings: []string{"gzip"}, MinBytes: DefaultWebsiteCompressionMinBytes},
		},
		{
			name: "unvalidated slice sanitized safely",
			in:   WebsiteCompressionConfig{Encodings: []string{"br", " GZIP ", "gzip", "ZSTD"}, MinBytes: 256},
			want: WebsiteCompressionConfig{Encodings: []string{"gzip", "zstd"}, MinBytes: 256},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeWebsiteCompressionConfig(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizeWebsiteCompressionConfig(%#v) = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
}

func TestNegotiateWebsiteEncoding(t *testing.T) {
	t.Parallel()

	defaultOrder := []string{"zstd", "gzip"}
	gzipFirst := []string{"gzip", "zstd"}

	cases := []struct {
		name    string
		headers []string
		server  []string
		want    string
	}{
		{"missing header", nil, defaultOrder, ""},
		{"empty header", []string{""}, defaultOrder, ""},
		{"whitespace and commas", []string{" ,  , "}, defaultOrder, ""},
		{"disabled server", []string{"zstd, gzip"}, []string{}, ""},
		{"single gzip", []string{"gzip"}, defaultOrder, "gzip"},
		{"single zstd uppercase", []string{"ZSTD"}, defaultOrder, "zstd"},
		{"browser header tie-break zstd first", []string{"gzip, deflate, br, zstd"}, defaultOrder, "zstd"},
		{"browser header tie-break gzip first", []string{"gzip, deflate, br, zstd"}, gzipFirst, "gzip"},
		{"quality prefers gzip over zstd", []string{"zstd;q=0.5, gzip;q=0.9"}, defaultOrder, "gzip"},
		{"quality uppercase Q", []string{"zstd;Q=0.5, gzip;Q=0.75"}, defaultOrder, "gzip"},
		{"equal non-1 quality tie-break server order", []string{"gzip;q=0.8, zstd;q=0.8"}, defaultOrder, "zstd"},
		{"equal non-1 quality tie-break gzip first", []string{"zstd;q=0.8, gzip;q=0.8"}, gzipFirst, "gzip"},
		{"explicit zstd q=0 falls back to gzip", []string{"zstd;q=0, gzip"}, defaultOrder, "gzip"},
		{"explicit zstd q=0.000 rejected", []string{"zstd;q=0.000, gzip;q=0.001"}, defaultOrder, "gzip"},
		{"explicit zstd q=0. trailing dot rejected", []string{"zstd;q=0., gzip;q=1."}, defaultOrder, "gzip"},
		{"explicit q=1.000 accepted", []string{"zstd;q=1.000"}, defaultOrder, "zstd"},
		{"wildcard picks first server encoding", []string{"*"}, defaultOrder, "zstd"},
		{"wildcard picks gzip when gzip first", []string{"*;q=0.5"}, gzipFirst, "gzip"},
		{"wildcard q=0 rejects all", []string{"*;q=0"}, defaultOrder, ""},
		{"explicit coding overrides wildcard q=0", []string{"*;q=0, gzip;q=0.5"}, defaultOrder, "gzip"},
		{"explicit q=0 overrides wildcard", []string{"zstd;q=0, *"}, defaultOrder, "gzip"},
		{"both explicit q=0 override wildcard", []string{"zstd;q=0, gzip;q=0, *"}, defaultOrder, ""},
		{"higher wildcard beats lower explicit coding", []string{"zstd;q=0.2, *;q=0.8"}, defaultOrder, "gzip"},
		{"identity only returns uncompressed", []string{"identity"}, defaultOrder, ""},
		{"identity equal q prefers compressed", []string{"identity, gzip"}, defaultOrder, "gzip"},
		{"identity strictly higher q wins", []string{"identity;q=0.9, zstd;q=0.5"}, defaultOrder, ""},
		{"identity strictly lower q loses", []string{"identity;q=0.2, zstd;q=0.5"}, defaultOrder, "zstd"},
		{"identity higher than wildcard wins", []string{"*;q=0.5, identity;q=1.0"}, defaultOrder, ""},
		{"unlisted identity inherits wildcard q over lower explicit encodings", []string{"zstd;q=0.2, gzip;q=0.2, *;q=0.8"}, defaultOrder, ""},
		{"unlisted identity inherits wildcard q on single-encoding server", []string{"zstd;q=0.2, *;q=0.8"}, []string{"zstd"}, ""},
		{"explicit identity q=0 prevents wildcard identity win", []string{"zstd;q=0.2, gzip;q=0.2, *;q=0.8, identity;q=0"}, defaultOrder, "zstd"},
		{"unlisted gzip inherits wildcard q equal to identity prefers compressed", []string{"zstd;q=0.2, *;q=0.8"}, defaultOrder, "gzip"},
		{"unsupported encodings only", []string{"br, deflate"}, defaultOrder, ""},
		{"server only enables gzip", []string{"zstd, gzip"}, []string{"gzip"}, "gzip"},
		{"server only enables zstd", []string{"gzip, deflate"}, []string{"zstd"}, ""},
		{"multiple header lines", []string{"gzip;q=0.5", "zstd;q=0.8"}, defaultOrder, "zstd"},
		{"multiple header lines explicit q=0 overrides wildcard", []string{"*", "zstd;q=0"}, defaultOrder, "gzip"},
		{"duplicate coding with q=0 rejects coding", []string{"zstd, zstd;q=0, gzip"}, defaultOrder, "gzip"},
		{"duplicate coding takes highest non-zero q", []string{"gzip;q=0.3, zstd;q=0.5, gzip;q=0.9"}, defaultOrder, "gzip"},
		{"unknown parameters ignored", []string{"zstd;foo=bar;q=0.8, gzip;q=0.5"}, defaultOrder, "zstd"},
		{"malformed q > 1 ignored", []string{"zstd;q=1.5, gzip"}, defaultOrder, "gzip"},
		{"malformed q=1.001 ignored", []string{"zstd;q=1.001, gzip"}, defaultOrder, "gzip"},
		{"malformed negative q ignored", []string{"zstd;q=-0.5, gzip"}, defaultOrder, "gzip"},
		{"malformed non-numeric q ignored", []string{"zstd;q=abc, gzip"}, defaultOrder, "gzip"},
		{"malformed empty q ignored", []string{"zstd;q=, gzip"}, defaultOrder, "gzip"},
		{"malformed >3 fractional digits ignored", []string{"zstd;q=0.1234, gzip"}, defaultOrder, "gzip"},
		{"malformed duplicate q ignored", []string{"zstd;q=0.5;q=0.9, gzip"}, defaultOrder, "gzip"},
		{"malformed bare param ignored", []string{"zstd;level, gzip"}, defaultOrder, "gzip"},
		{"malformed trailing semicolon ignored", []string{"zstd;, gzip"}, defaultOrder, "gzip"},
		{"malformed token with space ignored", []string{"bad token, gzip"}, defaultOrder, "gzip"},
		{"malformed empty coding ignored", []string{";q=1.0, gzip"}, defaultOrder, "gzip"},
		{"all malformed returns uncompressed", []string{"zstd;q=9, gzip;q=nan"}, defaultOrder, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			for _, v := range tc.headers {
				h.Add("Accept-Encoding", v)
			}
			if got := negotiateWebsiteEncoding(h, tc.server); got != tc.want {
				t.Fatalf("negotiateWebsiteEncoding(%v, %v) = %q, want %q", tc.headers, tc.server, got, tc.want)
			}
		})
	}

	// Non-canonical header key in raw http.Header map still negotiates cleanly.
	rawHdr := http.Header{"accept-encoding": []string{"zstd"}}
	if got := negotiateWebsiteEncoding(rawHdr, defaultOrder); got != "zstd" {
		t.Fatalf("non-canonical accept-encoding = %q, want zstd", got)
	}

	// Many unsupported arbitrary tokens should be ignored without unbounded allocations.
	manyTokens := make([]string, 5000)
	for i := range manyTokens {
		manyTokens[i] = "enc" + string(rune('a'+(i%26))) + string(rune('0'+(i%10)))
	}
	manyTokens = append(manyTokens, "gzip")
	manyHdr := http.Header{"Accept-Encoding": []string{strings.Join(manyTokens, ", ")}}
	if got := negotiateWebsiteEncoding(manyHdr, defaultOrder); got != "gzip" {
		t.Fatalf("many unknown tokens + gzip = %q, want gzip", got)
	}
}

func TestIsCompressibleWebsiteMIME(t *testing.T) {
	t.Parallel()

	compressible := []string{
		"text/html",
		"TEXT/HTML; charset=utf-8",
		"text/css; charset=utf-8",
		"text/plain",
		"text/javascript",
		"text/csv",
		"text/markdown",
		"application/javascript",
		"application/ecmascript",
		"application/x-javascript",
		"application/json",
		"application/json; charset=utf-8",
		"application/manifest+json",
		"application/ld+json",
		"application/problem+json",
		"application/vnd.api+json",
		"application/xml",
		"application/xhtml+xml",
		"application/rss+xml",
		"application/atom+xml",
		"image/svg+xml",
		"image/svg+xml; charset=utf-8",
		"application/mathml+xml",
		"application/wasm",
		"application/x-ndjson",
		"application/yaml",
		"application/x-yaml",
		"application/toml",
		"image/x-icon",
		"image/vnd.microsoft.icon",
		"font/ttf",
		"font/otf",
		"application/vnd.ms-fontobject",
	}
	for _, ct := range compressible {
		if !isCompressibleWebsiteMIME(ct) {
			t.Errorf("isCompressibleWebsiteMIME(%q) = false, want true", ct)
		}
	}

	nonCompressible := []string{
		"",
		"application/octet-stream",
		"image/png",
		"image/jpeg",
		"image/gif",
		"image/webp",
		"image/avif",
		"video/mp4",
		"video/webm",
		"audio/mpeg",
		"audio/ogg",
		"font/woff",
		"font/woff2",
		"application/pdf",
		"application/zip",
		"application/gzip",
		"application/zstd",
		"application/x-tar",
		"text/",
		"text/*",
		"*/html",
		"application/+json",
		"application/+xml",
		"invalid-no-slash",
		"text/html/extra",
		"text/plain bad",
	}
	for _, ct := range nonCompressible {
		if isCompressibleWebsiteMIME(ct) {
			t.Errorf("isCompressibleWebsiteMIME(%q) = true, want false", ct)
		}
	}
}

func TestSelectWebsiteCompression(t *testing.T) {
	t.Parallel()

	cfg := normalizeWebsiteCompressionConfig(WebsiteCompressionConfig{})
	acceptAll := http.Header{"Accept-Encoding": []string{"zstd, gzip"}}

	// Eligible and negotiated.
	got := selectWebsiteCompression(cfg, acceptAll, 1024, "text/html; charset=utf-8", "", false)
	if !got.Eligible || got.Encoding != "zstd" {
		t.Fatalf("eligible 1024B text/html = %+v, want {Eligible:true Encoding:zstd}", got)
	}

	// Eligible but no Accept-Encoding -> Eligible stays true (so Vary is emitted), Encoding is "".
	got = selectWebsiteCompression(cfg, nil, 1024, "text/html", "", false)
	if !got.Eligible || got.Encoding != "" {
		t.Fatalf("eligible no Accept-Encoding = %+v, want {Eligible:true Encoding:\"\"}", got)
	}

	// Ineligible cases (all must have Eligible: false so Vary is omitted).
	ineligible := []struct {
		name      string
		cfg       WebsiteCompressionConfig
		size      int64
		ct        string
		persisted string
		hasRange  bool
	}{
		{"disabled config", WebsiteCompressionConfig{Encodings: []string{}, MinBytes: 0}, 4096, "text/html", "", false},
		{"range request", cfg, 4096, "text/html", "", true},
		{"zero byte even when minBytes=0", WebsiteCompressionConfig{Encodings: DefaultWebsiteCompressionEncodings(), MinBytes: 0}, 0, "text/html", "", false},
		{"below minBytes", cfg, 1023, "text/html", "", false},
		{"pre-compressed br", cfg, 4096, "text/javascript", "br", false},
		{"non-compressible png", cfg, 4096, "image/png", "", false},
		{"empty content-type defaults to octet-stream", cfg, 4096, "", "", false},
	}
	for _, tc := range ineligible {
		d := selectWebsiteCompression(tc.cfg, acceptAll, tc.size, tc.ct, tc.persisted, tc.hasRange)
		if d.Eligible || d.Encoding != "" {
			t.Errorf("%s: decision = %+v, want {Eligible:false Encoding:\"\"}", tc.name, d)
		}
	}
}

func TestAddVaryTokenAndFormatWebsiteETag(t *testing.T) {
	t.Parallel()

	// Add to empty header.
	h := make(http.Header)
	addVaryToken(h, "Accept-Encoding")
	if got := h.Get("Vary"); got != "Accept-Encoding" {
		t.Fatalf("Vary on empty header = %q, want Accept-Encoding", got)
	}

	// Deduplicates case-insensitively.
	addVaryToken(h, "accept-encoding")
	if got := h.Get("Vary"); got != "Accept-Encoding" {
		t.Fatalf("Vary after duplicate add = %q, want Accept-Encoding", got)
	}

	// Appends without clobbering existing tokens across multiple Vary header lines.
	h2 := make(http.Header)
	h2.Add("Vary", "Origin")
	h2.Add("Vary", "User-Agent, origin")
	addVaryToken(h2, "Accept-Encoding")
	if got := h2.Get("Vary"); got != "Origin, User-Agent, Accept-Encoding" {
		t.Fatalf("Vary merged = %q, want \"Origin, User-Agent, Accept-Encoding\"", got)
	}

	// Existing lowercase accept-encoding is preserved without adding a duplicate.
	h3 := http.Header{"Vary": []string{"Origin, accept-encoding"}}
	addVaryToken(h3, "Accept-Encoding")
	if got := h3.Get("Vary"); got != "Origin, accept-encoding" {
		t.Fatalf("Vary with existing lowercase = %q, want \"Origin, accept-encoding\"", got)
	}

	// Safe on nil header / empty token.
	addVaryToken(nil, "Accept-Encoding")
	addVaryToken(h3, "   ")

	// formatWebsiteETag strong vs weak.
	if got := formatWebsiteETag("abc123", false); got != `"abc123"` {
		t.Fatalf("strong ETag = %q, want %q", got, `"abc123"`)
	}
	if got := formatWebsiteETag("abc123", true); got != `W/"abc123"` {
		t.Fatalf("weak ETag = %q, want %q", got, `W/"abc123"`)
	}
	if got := formatWebsiteETag(`"abc123-2"`, true); got != `W/"abc123-2"` {
		t.Fatalf("weak multipart ETag = %q, want %q", got, `W/"abc123-2"`)
	}
	if got := formatWebsiteETag("", true); got != "" {
		t.Fatalf("empty ETag = %q, want empty", got)
	}
}

func decompressWebsitePayload(t *testing.T, encoding string, compressed []byte) []byte {
	t.Helper()
	switch encoding {
	case WebsiteCompressionZstd:
		dec, err := zstd.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("zstd.NewReader: %v", err)
		}
		defer dec.Close()
		out, err := io.ReadAll(dec)
		if err != nil {
			t.Fatalf("zstd decompress: %v", err)
		}
		return out
	case WebsiteCompressionGzip:
		gr, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer func() { _ = gr.Close() }()
		out, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("gzip decompress: %v", err)
		}
		return out
	default:
		t.Fatalf("unknown encoding %q", encoding)
		return nil
	}
}

func TestPooledCompressWebsiteBytesRoundTrip(t *testing.T) {
	t.Parallel()

	randomIncompressible := make([]byte, 4096)
	if _, err := rand.Read(randomIncompressible); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	payloads := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"small_html", []byte(strings.Repeat("<h1>Hello SnowyS3!</h1>\n", 80))},
		{"exact_64kib", bytes.Repeat([]byte("0123456789abcdef"), 4096)},
		{"incompressible_random", randomIncompressible},
	}

	for _, enc := range []string{WebsiteCompressionZstd, WebsiteCompressionGzip} {
		for _, p := range payloads {
			t.Run(enc+"/"+p.name, func(t *testing.T) {
				compressed, err := compressWebsiteBytes(enc, p.data)
				if err != nil {
					t.Fatalf("compressWebsiteBytes(%s): %v", enc, err)
				}
				if len(compressed) == 0 {
					t.Fatalf("compressWebsiteBytes(%s) produced 0 bytes", enc)
				}
				plain := decompressWebsitePayload(t, enc, compressed)
				if !bytes.Equal(plain, p.data) {
					t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(plain), len(p.data))
				}
			})
		}
	}

	if _, err := compressWebsiteBytes("br", []byte("hello")); err == nil {
		t.Fatal("compressWebsiteBytes(br) expected error, got nil")
	}
}

type failingAfterReader struct {
	data []byte
	pos  int
	err  error
}

func (r *failingAfterReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

type failingResponseWriter struct {
	http.ResponseWriter
	limit   int
	written int
	err     error
}

func (w *failingResponseWriter) Write(p []byte) (int, error) {
	if w.written >= w.limit {
		return 0, w.err
	}
	rem := w.limit - w.written
	if len(p) > rem {
		n, _ := w.ResponseWriter.Write(p[:rem])
		w.written += n
		return n, w.err
	}
	n, err := w.ResponseWriter.Write(p)
	w.written += n
	return n, err
}

func TestStreamCompressedObjectBodyRoundTripAndErrorSemantics(t *testing.T) {
	t.Parallel()

	first := bytes.Repeat([]byte("first-chunk-payload-"), 3200) // ~64 KiB
	rest := bytes.Repeat([]byte("remaining-stream-data-"), 8000)
	full := append(append([]byte(nil), first...), rest...)

	for _, enc := range []string{WebsiteCompressionZstd, WebsiteCompressionGzip} {
		t.Run(enc+"/round_trip", func(t *testing.T) {
			rec := httptest.NewRecorder()
			readErr, writeErr := streamCompressedObjectBodyWithIdleTimeout(rec, enc, first, bytes.NewReader(rest), time.Second)
			if readErr != nil || writeErr != nil {
				t.Fatalf("streamCompressedObjectBodyWithIdleTimeout = (readErr=%v, writeErr=%v), want nil", readErr, writeErr)
			}
			got := decompressWebsitePayload(t, enc, rec.Body.Bytes())
			if !bytes.Equal(got, full) {
				t.Fatalf("streamed round-trip mismatch: got %d bytes, want %d bytes", len(got), len(full))
			}
		})

		t.Run(enc+"/mid_stream_read_error_no_eof_trailer", func(t *testing.T) {
			assertMidStreamAbortSkipsEOFTrailer(t, enc, first, rest[:4096])
		})

		t.Run(enc+"/client_write_error", func(t *testing.T) {
			clientErr := errors.New("simulated client disconnect")
			fw := &failingResponseWriter{
				ResponseWriter: httptest.NewRecorder(),
				limit:          16,
				err:            clientErr,
			}
			readErr, writeErr := streamCompressedObjectBodyWithIdleTimeout(fw, enc, first, bytes.NewReader(rest), time.Second)
			if readErr != nil || !errors.Is(writeErr, clientErr) {
				t.Fatalf("client write error = (readErr=%v, writeErr=%v), want (nil, %v)", readErr, writeErr, clientErr)
			}
		})
	}
}

func assertMidStreamAbortSkipsEOFTrailer(t *testing.T, enc string, first, partialRest []byte) {
	t.Helper()
	rec := httptest.NewRecorder()
	sentinel := errors.New("simulated mid-stream storage corruption")
	src := &failingAfterReader{data: partialRest, err: sentinel}

	readErr, writeErr := streamCompressedObjectBodyWithIdleTimeout(rec, enc, first, src, time.Second)
	if !errors.Is(readErr, sentinel) || writeErr != nil {
		t.Fatalf("stream error = (readErr=%v, writeErr=%v), want (%v, nil)", readErr, writeErr, sentinel)
	}

	assertTruncatedCompressedStreamInvalid(t, enc, rec.Body.Bytes())

	// Encoder returned to pool must remain completely clean for subsequent streams.
	rec2 := httptest.NewRecorder()
	if rErr, wErr := streamCompressedObjectBodyWithIdleTimeout(rec2, enc, []byte("clean-after-abort"), nil, time.Second); rErr != nil || wErr != nil {
		t.Fatalf("subsequent pooled stream failed: readErr=%v writeErr=%v", rErr, wErr)
	}
	if got := decompressWebsitePayload(t, enc, rec2.Body.Bytes()); string(got) != "clean-after-abort" {
		t.Fatalf("subsequent pooled stream payload = %q, want clean-after-abort", string(got))
	}
}

func assertTruncatedCompressedStreamInvalid(t *testing.T, enc string, truncated []byte) {
	t.Helper()
	if len(truncated) == 0 {
		return
	}
	switch enc {
	case WebsiteCompressionZstd:
		dec, err := zstd.NewReader(bytes.NewReader(truncated))
		if err != nil {
			return
		}
		defer dec.Close()
		if _, derr := io.ReadAll(dec); derr == nil {
			t.Fatal("truncated zstd stream unexpectedly decompressed cleanly with a valid EOF trailer")
		}
	case WebsiteCompressionGzip:
		gr, err := gzip.NewReader(bytes.NewReader(truncated))
		if err != nil {
			return
		}
		defer func() { _ = gr.Close() }()
		if _, derr := io.ReadAll(gr); derr == nil {
			t.Fatal("truncated gzip stream unexpectedly decompressed cleanly with a valid EOF trailer")
		}
	}
}

func TestPooledCompressorsConcurrentRaceStress(t *testing.T) {
	t.Parallel()

	const workers = 16
	const iters = 40

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			if err := runPooledCompressorWorker(workerID, iters); err != nil {
				errCh <- err
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func runPooledCompressorWorker(workerID, iters int) error {
	for i := range iters {
		enc := WebsiteCompressionZstd
		if (workerID+i)%2 == 1 {
			enc = WebsiteCompressionGzip
		}
		plain := []byte(strings.Repeat(fmt.Sprintf("worker=%d-iter=%d-payload|", workerID, i), 120))
		if err := runPooledCompressorIteration(enc, plain, i%3); err != nil {
			return err
		}
	}
	return nil
}

func runPooledCompressorIteration(enc string, plain []byte, mode int) error {
	switch mode {
	case 0:
		compressed, err := compressWebsiteBytes(enc, plain)
		if err != nil {
			return fmt.Errorf("buffered %s: %w", enc, err)
		}
		return verifyDecompressEqual(enc, compressed, plain)
	case 1:
		rec := httptest.NewRecorder()
		rErr, wErr := streamCompressedObjectBodyWithIdleTimeout(rec, enc, plain[:512], bytes.NewReader(plain[512:]), time.Second)
		if rErr != nil || wErr != nil {
			return fmt.Errorf("stream %s: read=%w write=%w", enc, rErr, wErr)
		}
		return verifyDecompressEqual(enc, rec.Body.Bytes(), plain)
	default:
		rec := httptest.NewRecorder()
		src := &failingAfterReader{data: plain[512:768], err: io.ErrUnexpectedEOF}
		rErr, wErr := streamCompressedObjectBodyWithIdleTimeout(rec, enc, plain[:512], src, time.Second)
		if !errors.Is(rErr, io.ErrUnexpectedEOF) || wErr != nil {
			return fmt.Errorf("abort %s: read=%w write=%w", enc, rErr, wErr)
		}
		return nil
	}
}

func verifyDecompressEqual(encoding string, compressed, want []byte) error {
	var (
		got []byte
		err error
	)
	switch encoding {
	case WebsiteCompressionZstd:
		dec, derr := zstd.NewReader(bytes.NewReader(compressed))
		if derr != nil {
			return fmt.Errorf("zstd.NewReader: %w", derr)
		}
		got, err = io.ReadAll(dec)
		dec.Close()
	case WebsiteCompressionGzip:
		gr, gerr := gzip.NewReader(bytes.NewReader(compressed))
		if gerr != nil {
			return fmt.Errorf("gzip.NewReader: %w", gerr)
		}
		got, err = io.ReadAll(gr)
		_ = gr.Close()
	default:
		return fmt.Errorf("unknown encoding %q", encoding)
	}
	if err != nil {
		return fmt.Errorf("decompress %s: %w", encoding, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("round-trip mismatch for %s: got %d bytes, want %d bytes", encoding, len(got), len(want))
	}
	return nil
}
