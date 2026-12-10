package storage_test

import (
	"crypto/md5" // #nosec G501 -- S3 multipart ETag spec requires MD5
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestNormalizeContentType(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{in: "", want: storage.DefaultContentType},
		{in: "   \t\n ", want: storage.DefaultContentType},
		{in: "  text/plain; charset=utf-8 ", want: "text/plain; charset=utf-8"},
		{in: "application/json", want: "application/json"},
	}

	for _, tc := range cases {
		if got := storage.NormalizeContentType(tc.in); got != tc.want {
			t.Errorf("NormalizeContentType(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeAndValidateUserMetadata(t *testing.T) {
	t.Parallel()
	gotEmpty, err := storage.NormalizeAndValidateUserMetadata(nil)
	if err != nil {
		t.Fatalf("nil meta err = %v", err)
	}
	if len(gotEmpty) != 0 {
		t.Fatalf("nil meta got %v, want empty map", gotEmpty)
	}

	gotNorm, err := storage.NormalizeAndValidateUserMetadata(map[string]string{
		"X-Amz-Meta-Author": "Alice",
		"  Project ":        "SnowyS3",
	})
	if err != nil {
		t.Fatalf("normalize meta err = %v", err)
	}
	if gotNorm["author"] != "Alice" || gotNorm["project"] != "SnowyS3" || len(gotNorm) != 2 {
		t.Fatalf("unexpected normalized meta: %#v", gotNorm)
	}

	for _, badKey := range []string{"", "   ", "x-amz-meta-", "X-Amz-Meta-   "} {
		if _, err := storage.NormalizeAndValidateUserMetadata(map[string]string{badKey: "v"}); !errors.Is(err, storage.ErrInvalidArgument) {
			t.Fatalf("bad key %q err = %v, want ErrInvalidArgument", badKey, err)
		}
	}

	// Exact 2048-byte boundary: len("x-amz-meta-") = 11, key "k" = 1, value = 2036 -> 2048 bytes total.
	exactVal := strings.Repeat("a", storage.MaxUserMetadataBytes-len("x-amz-meta-")-1)
	exactOut, err := storage.NormalizeAndValidateUserMetadata(map[string]string{"x-amz-meta-k": exactVal})
	if err != nil {
		t.Fatalf("exact 2048-byte metadata err = %v", err)
	}
	if len(exactOut["k"]) != len(exactVal) {
		t.Fatalf("unexpected value length %d", len(exactOut["k"]))
	}

	// 2049 bytes must fail with ErrMetadataTooLarge.
	overVal := exactVal + "b"
	if _, err := storage.NormalizeAndValidateUserMetadata(map[string]string{"k": overVal}); !errors.Is(err, storage.ErrMetadataTooLarge) {
		t.Fatalf("2049-byte metadata err = %v, want ErrMetadataTooLarge", err)
	}

	// Multi-key sum exceeding 2048 bytes.
	if _, err := storage.NormalizeAndValidateUserMetadata(map[string]string{
		"a": strings.Repeat("x", 1012), // 11 + 1 + 1012 = 1024
		"b": strings.Repeat("y", 1013), // 11 + 1 + 1013 = 1025 -> total 2049
	}); !errors.Is(err, storage.ErrMetadataTooLarge) {
		t.Fatalf("multi-key 2049-byte metadata err = %v, want ErrMetadataTooLarge", err)
	}
}

func TestNormalizeETagAndComputeMultipartETag(t *testing.T) {
	t.Parallel()
	etagCases := []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "abc123", want: "abc123"},
		{raw: `"abc123"`, want: "abc123"},
		{raw: `W/"abc123"`, want: "abc123"},
		{raw: `  W/ "abc123"  `, want: "abc123"},
		{raw: `W/abc123`, want: "abc123"},
	}
	for _, tc := range etagCases {
		if got := storage.NormalizeETag(tc.raw); got != tc.want {
			t.Errorf("NormalizeETag(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	if _, err := storage.ComputeMultipartETag(nil); !errors.Is(err, storage.ErrInvalidPart) {
		t.Fatalf("empty ComputeMultipartETag err = %v, want ErrInvalidPart", err)
	}
	for _, bad := range []string{"not-hex", "abcd", "d41d8cd98f00b204e9800998ecf8427e-1"} {
		if _, err := storage.ComputeMultipartETag([]string{bad}); !errors.Is(err, storage.ErrInvalidPart) {
			t.Fatalf("invalid part ETag %q err = %v, want ErrInvalidPart", bad, err)
		}
	}

	p1 := md5.Sum([]byte("part-one"))
	p2 := md5.Sum([]byte("part-two"))
	combined := md5.New()
	_, _ = combined.Write(p1[:])
	_, _ = combined.Write(p2[:])
	wantETag := fmt.Sprintf("%x-2", combined.Sum(nil))

	gotETag, err := storage.ComputeMultipartETag([]string{
		`"` + hex.EncodeToString(p1[:]) + `"`,
		`W/"` + strings.ToUpper(hex.EncodeToString(p2[:])) + `"`,
	})
	if err != nil {
		t.Fatalf("ComputeMultipartETag: %v", err)
	}
	if gotETag != wantETag {
		t.Fatalf("ComputeMultipartETag = %q, want %q", gotETag, wantETag)
	}
}

func TestRangeParsingAndResolution(t *testing.T) {
	t.Parallel()
	// 0-byte object rejects all range requests with ErrInvalidRange.
	for _, spec := range []string{"bytes=0-0", "bytes=0-", "bytes=-1", "0-0"} {
		if _, err := storage.ParseByteRange(spec, 0); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("ParseByteRange(%q, 0) err = %v, want ErrInvalidRange", spec, err)
		}
	}

	validCases := []struct {
		spec       string
		size       int64
		wantStart  int64
		wantEnd    int64
		wantLen    int64
		wantHeader string
	}{
		{spec: "bytes=0-4", size: 10, wantStart: 0, wantEnd: 4, wantLen: 5, wantHeader: "bytes 0-4/10"},
		{spec: "0-4", size: 10, wantStart: 0, wantEnd: 4, wantLen: 5, wantHeader: "bytes 0-4/10"},
		{spec: "BYTES=5-999", size: 10, wantStart: 5, wantEnd: 9, wantLen: 5, wantHeader: "bytes 5-9/10"},
		{spec: "bytes=7-", size: 10, wantStart: 7, wantEnd: 9, wantLen: 3, wantHeader: "bytes 7-9/10"},
		{spec: "bytes=-4", size: 10, wantStart: 6, wantEnd: 9, wantLen: 4, wantHeader: "bytes 6-9/10"},
		{spec: "bytes=-999", size: 10, wantStart: 0, wantEnd: 9, wantLen: 10, wantHeader: "bytes 0-9/10"},
	}
	for _, tc := range validCases {
		got, err := storage.ParseByteRange(tc.spec, tc.size)
		if err != nil {
			t.Fatalf("ParseByteRange(%q, %d) err = %v", tc.spec, tc.size, err)
		}
		if got.Start != tc.wantStart || got.End != tc.wantEnd || got.Length != tc.wantLen || got.Total != tc.size {
			t.Fatalf("ParseByteRange(%q, %d) = %+v, want [%d-%d] len=%d", tc.spec, tc.size, got, tc.wantStart, tc.wantEnd, tc.wantLen)
		}
		if hdr := got.ContentRangeHeader(); hdr != tc.wantHeader {
			t.Fatalf("ContentRangeHeader() = %q, want %q", hdr, tc.wantHeader)
		}
	}

	invalidSpecs := []string{
		"",
		"bytes=",
		"bytes=-",
		"bytes=-0",
		"bytes=5-2",
		"bytes=10-12",
		"bytes=10-",
		"bytes=0-1,2-3",
		"bytes=0--1",
		"bytes=abc-1",
	}
	for _, spec := range invalidSpecs {
		if _, err := storage.ParseByteRange(spec, 10); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("ParseByteRange(%q, 10) err = %v, want ErrInvalidRange", spec, err)
		}
	}

	// ParseHTTPRange requires "bytes=" prefix and supports closed, open, suffix.
	if _, err := storage.ParseHTTPRange("0-4"); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("ParseHTTPRange(bare) err = %v, want ErrInvalidRange", err)
	}
	if _, err := storage.ParseHTTPRange("items=0-4"); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("ParseHTTPRange(items=) err = %v, want ErrInvalidRange", err)
	}
	for _, hdr := range []string{"bytes=1-3", "BYTES=2-", "bytes=-5"} {
		if _, err := storage.ParseHTTPRange(hdr); err != nil {
			t.Fatalf("ParseHTTPRange(%q) err = %v", hdr, err)
		}
	}

	// ParseCopySourceRange requires closed "bytes=start-end".
	br, err := storage.ParseCopySourceRange("BYTES=2-8")
	if err != nil {
		t.Fatalf("ParseCopySourceRange(BYTES=2-8) err = %v", err)
	}
	if br.Start != 2 || br.End != 8 || br.Suffix != 0 {
		t.Fatalf("unexpected ParseCopySourceRange result: %+v", br)
	}
	for _, badCopy := range []string{"0-4", "bytes=2-", "bytes=-4", "bytes=5-2", "bytes=0-1,2-3"} {
		if _, err := storage.ParseCopySourceRange(badCopy); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("ParseCopySourceRange(%q) err = %v, want ErrInvalidRange", badCopy, err)
		}
	}

	// ResolveCopyRange strictly rejects End >= objectSize without clamping.
	if rr, err := (storage.ByteRange{Start: 0, End: 4}).ResolveCopyRange(5); err != nil || rr.Start != 0 || rr.End != 4 || rr.Length != 5 {
		t.Fatalf("ResolveCopyRange(0-4, 5) = %+v, err=%v", rr, err)
	}
	for _, badRange := range []storage.ByteRange{
		{Start: 0, End: 5},
		{Start: 0, End: 21},
		{Start: 5, End: 6},
		{Start: 3, End: 2},
		{Start: 0, End: -1},
		{Suffix: 3, End: -1},
		{Suffix: -1, Start: 0, End: 0},
	} {
		if _, err := badRange.ResolveCopyRange(5); !errors.Is(err, storage.ErrInvalidRange) {
			t.Fatalf("ResolveCopyRange(%+v, 5) err = %v, want ErrInvalidRange", badRange, err)
		}
	}
	if _, err := (storage.ByteRange{Start: 0, End: 0}).ResolveCopyRange(0); !errors.Is(err, storage.ErrInvalidRange) {
		t.Fatalf("ResolveCopyRange(0-0, 0) err = %v, want ErrInvalidRange", err)
	}
}

func TestEvaluatePreconditions(t *testing.T) {
	t.Parallel()
	baseTime := time.Date(2026, 12, 6, 10, 0, 5, 900_000_000, time.UTC) // truncated to 10:00:05
	obj := &storage.Object{
		ETag:      "abc123",
		UpdatedAt: baseTime,
	}

	// Missing object cases: AWS S3 conditional writes (isWrite=true) with If-Match
	// on a nonexistent key return 404 NoSuchKey; read evaluation returns 412.
	if err := storage.EvaluatePreconditions(nil, storage.Preconditions{IfMatch: "*"}, true); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("nil obj write IfMatch=* err = %v, want ErrNoSuchKey", err)
	}
	if err := storage.EvaluatePreconditions(nil, storage.Preconditions{IfMatch: `"badetag"`}, true); !errors.Is(err, storage.ErrNoSuchKey) {
		t.Fatalf("nil obj write IfMatch=badetag err = %v, want ErrNoSuchKey", err)
	}
	if err := storage.EvaluatePreconditions(nil, storage.Preconditions{IfMatch: `"abc123"`}, false); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("nil obj read IfMatch=etag err = %v, want ErrPreconditionFailed", err)
	}
	if err := storage.EvaluatePreconditions(nil, storage.Preconditions{IfNoneMatch: "*"}, true); err != nil {
		t.Fatalf("nil obj IfNoneMatch=* err = %v, want nil", err)
	}
	past := baseTime.Add(-time.Hour)
	if err := storage.EvaluatePreconditions(nil, storage.Preconditions{IfUnmodifiedSince: &past, IfModifiedSince: &past}, false); err != nil {
		t.Fatalf("nil obj time preconditions err = %v, want nil", err)
	}

	// If-Match strong matching variants (weak validators are rejected below per RFC 9110).
	for _, hdr := range []string{"*", `"abc123"`, `"other", "abc123"`} {
		if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfMatch: hdr}, false); err != nil {
			t.Errorf("IfMatch=%q err = %v, want nil", hdr, err)
		}
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfMatch: `"nope"`}, false); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("IfMatch mismatch err = %v, want ErrPreconditionFailed", err)
	}

	// If-None-Match read vs write error mapping (read returns *NotModifiedError carrying ETag + LastModified).
	nmErr := storage.EvaluatePreconditions(obj, storage.Preconditions{IfNoneMatch: `W/"abc123"`}, false)
	if !errors.Is(nmErr, storage.ErrNotModified) {
		t.Fatalf("read IfNoneMatch match err = %v, want ErrNotModified", nmErr)
	}
	var notMod *storage.NotModifiedError
	if !errors.As(nmErr, &notMod) || notMod.ETag != "abc123" || !notMod.LastModified.Equal(baseTime) {
		t.Fatalf("read IfNoneMatch NotModifiedError = %+v, want ETag=abc123 LastModified=%v", notMod, baseTime)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfNoneMatch: "*"}, true); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("write IfNoneMatch=* err = %v, want ErrPreconditionFailed", err)
	}

	// 1-second timestamp truncation: obj.UpdatedAt (10:00:05.9) truncated to 10:00:05.
	sameSec := time.Date(2026, 12, 6, 10, 0, 5, 0, time.UTC)
	earlier := sameSec.Add(-time.Second)
	later := sameSec.Add(time.Second)

	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfUnmodifiedSince: &sameSec}, false); err != nil {
		t.Fatalf("IfUnmodifiedSince same second err = %v, want nil", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfUnmodifiedSince: &earlier}, false); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("IfUnmodifiedSince earlier err = %v, want ErrPreconditionFailed", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfModifiedSince: &sameSec}, false); !errors.Is(err, storage.ErrNotModified) {
		t.Fatalf("read IfModifiedSince same second err = %v, want ErrNotModified", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfModifiedSince: &sameSec}, true); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("write IfModifiedSince same second err = %v, want ErrPreconditionFailed", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfModifiedSince: &earlier}, false); err != nil {
		t.Fatalf("IfModifiedSince earlier err = %v, want nil", err)
	}

	// RFC 9110 precedence:
	// 1) If-Match suppresses If-Unmodified-Since.
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{
		IfMatch:           `"abc123"`,
		IfUnmodifiedSince: &earlier,
	}, false); err != nil {
		t.Fatalf("IfMatch passing should ignore IfUnmodifiedSince, got err = %v", err)
	}
	// 2) If-Match failure takes precedence over If-None-Match.
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{
		IfMatch:     `"wrong"`,
		IfNoneMatch: `"abc123"`,
	}, false); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("IfMatch failing should beat IfNoneMatch, got err = %v", err)
	}
	// 3) If-None-Match suppresses If-Modified-Since.
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{
		IfNoneMatch:     `"other"`,
		IfModifiedSince: &later,
	}, false); err != nil {
		t.Fatalf("IfNoneMatch non-matching should ignore IfModifiedSince, got err = %v", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{
		IfNoneMatch:     `"abc123"`,
		IfModifiedSince: &earlier,
	}, false); !errors.Is(err, storage.ErrNotModified) {
		t.Fatalf("IfNoneMatch matching should override IfModifiedSince, got err = %v", err)
	}

	// RFC 9110 strong vs weak comparison:
	// Weak validators (W/"...") MUST NOT satisfy If-Match, but MAY satisfy If-None-Match.
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfMatch: `W/"abc123"`}, false); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("If-Match with weak validator err = %v, want ErrPreconditionFailed", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfMatch: `W/"abc123", "other"`}, true); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("If-Match list with only weak matching validator err = %v, want ErrPreconditionFailed", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfMatch: `W/"abc123", "abc123"`}, false); err != nil {
		t.Fatalf("If-Match list containing strong matching validator err = %v, want nil", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfNoneMatch: `W/"abc123"`}, false); !errors.Is(err, storage.ErrNotModified) {
		t.Fatalf("read If-None-Match with weak validator err = %v, want ErrNotModified", err)
	}
	if err := storage.EvaluatePreconditions(obj, storage.Preconditions{IfNoneMatch: `W/"abc123"`}, true); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("write If-None-Match with weak validator err = %v, want ErrPreconditionFailed", err)
	}
	weakObj := &storage.Object{ETag: `W/"abc123"`, UpdatedAt: obj.UpdatedAt}
	if err := storage.EvaluatePreconditions(weakObj, storage.Preconditions{IfMatch: `"abc123"`}, false); !errors.Is(err, storage.ErrPreconditionFailed) {
		t.Fatalf("If-Match against weak stored ETag err = %v, want ErrPreconditionFailed", err)
	}
	if err := storage.EvaluatePreconditions(weakObj, storage.Preconditions{IfMatch: `*`}, false); err != nil {
		t.Fatalf("If-Match * against weak stored ETag err = %v, want nil", err)
	}
}
