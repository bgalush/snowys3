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
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestNormalizeContentType(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"", storage.DefaultContentType},
		{"   \t\n ", storage.DefaultContentType},
		{"  text/plain; charset=utf-8 ", "text/plain; charset=utf-8"},
		{"application/json", "application/json"},
	} {
		if got := storage.NormalizeContentType(tc.in); got != tc.want {
			t.Errorf("NormalizeContentType(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeAndValidateUserMetadata(t *testing.T) {
	t.Parallel()
	gotEmpty, err := storage.NormalizeAndValidateUserMetadata(nil)
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("nil meta = (%v, %v), want empty", gotEmpty, err)
	}

	gotNorm, err := storage.NormalizeAndValidateUserMetadata(map[string]string{
		"X-Amz-Meta-Author": "Alice",
		"  Project ":        "SnowyS3",
	})
	if err != nil || gotNorm["author"] != "Alice" || gotNorm["project"] != "SnowyS3" || len(gotNorm) != 2 {
		t.Fatalf("normalized meta = (%#v, %v)", gotNorm, err)
	}

	for _, badKey := range []string{"", "   ", "x-amz-meta-", "X-Amz-Meta-   "} {
		_, err := storage.NormalizeAndValidateUserMetadata(map[string]string{badKey: "v"})
		storagetest.AssertErrIs(t, err, storage.ErrInvalidArgument, "bad metadata key")
	}

	exactVal := strings.Repeat("a", storage.MaxUserMetadataBytes-len("x-amz-meta-")-1)
	if exactOut, err := storage.NormalizeAndValidateUserMetadata(map[string]string{"x-amz-meta-k": exactVal}); err != nil || len(exactOut["k"]) != len(exactVal) {
		t.Fatalf("exact 2048B meta = (%d, %v)", len(exactOut["k"]), err)
	}
	_, err = storage.NormalizeAndValidateUserMetadata(map[string]string{"k": exactVal + "b"})
	storagetest.AssertErrIs(t, err, storage.ErrMetadataTooLarge, "2049B metadata")

	_, err = storage.NormalizeAndValidateUserMetadata(map[string]string{
		"a": strings.Repeat("x", 1012),
		"b": strings.Repeat("y", 1013),
	})
	storagetest.AssertErrIs(t, err, storage.ErrMetadataTooLarge, "multi-key 2049B metadata")
}

func TestNormalizeETagAndComputeMultipartETag(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ raw, want string }{
		{"", ""},
		{"abc123", "abc123"},
		{`"abc123"`, "abc123"},
		{`W/"abc123"`, "abc123"},
		{`  W/ "abc123"  `, "abc123"},
		{`W/abc123`, "abc123"},
	} {
		if got := storage.NormalizeETag(tc.raw); got != tc.want {
			t.Errorf("NormalizeETag(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	_, err := storage.ComputeMultipartETag(nil)
	storagetest.AssertErrIs(t, err, storage.ErrInvalidPart, "empty ComputeMultipartETag")
	for _, bad := range []string{"not-hex", "abcd", "d41d8cd98f00b204e9800998ecf8427e-1"} {
		_, err := storage.ComputeMultipartETag([]string{bad})
		storagetest.AssertErrIs(t, err, storage.ErrInvalidPart, "invalid part ETag "+bad)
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
	if err != nil || gotETag != wantETag {
		t.Fatalf("ComputeMultipartETag = (%q, %v), want %q", gotETag, err, wantETag)
	}
}

func TestRangeParsingAndResolution(t *testing.T) {
	t.Parallel()
	t.Run("zero_byte_and_valid_ranges", testZeroByteAndValidRanges)
	t.Run("invalid_and_http_ranges", testInvalidAndHTTPRanges)
	t.Run("copy_source_range", testCopySourceRange)
}

func testZeroByteAndValidRanges(t *testing.T) {
	for _, spec := range []string{"bytes=0-0", "bytes=0-", "bytes=-1", "0-0"} {
		_, err := storage.ParseByteRange(spec, 0)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "0-byte "+spec)
	}
	for _, tc := range []struct {
		spec                      string
		size, start, end, wantLen int64
		wantHeader                string
	}{
		{"bytes=0-4", 10, 0, 4, 5, "bytes 0-4/10"},
		{"0-4", 10, 0, 4, 5, "bytes 0-4/10"},
		{"BYTES=5-999", 10, 5, 9, 5, "bytes 5-9/10"},
		{"bytes=7-", 10, 7, 9, 3, "bytes 7-9/10"},
		{"bytes=-4", 10, 6, 9, 4, "bytes 6-9/10"},
		{"bytes=-999", 10, 0, 9, 10, "bytes 0-9/10"},
	} {
		got, err := storage.ParseByteRange(tc.spec, tc.size)
		if err != nil || got.Start != tc.start || got.End != tc.end || got.Length != tc.wantLen || got.ContentRangeHeader() != tc.wantHeader {
			t.Fatalf("ParseByteRange(%q, %d) = (%+v, %v)", tc.spec, tc.size, got, err)
		}
	}
}

func testInvalidAndHTTPRanges(t *testing.T) {
	for _, spec := range []string{"", "bytes=", "bytes=-", "bytes=-0", "bytes=5-2", "bytes=10-12", "bytes=10-", "bytes=0-1,2-3", "bytes=0--1", "bytes=abc-1"} {
		_, err := storage.ParseByteRange(spec, 10)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "invalid "+spec)
	}
	for _, badHTTP := range []string{"0-4", "items=0-4"} {
		_, err := storage.ParseHTTPRange(badHTTP)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "ParseHTTPRange "+badHTTP)
	}
	for _, goodHTTP := range []string{"bytes=1-3", "BYTES=2-", "bytes=-5"} {
		if _, err := storage.ParseHTTPRange(goodHTTP); err != nil {
			t.Fatalf("ParseHTTPRange(%q): %v", goodHTTP, err)
		}
	}
}

func testCopySourceRange(t *testing.T) {
	br, err := storage.ParseCopySourceRange("BYTES=2-8")
	if err != nil || br.Start != 2 || br.End != 8 || br.Suffix != 0 {
		t.Fatalf("ParseCopySourceRange(BYTES=2-8) = (%+v, %v)", br, err)
	}
	for _, badCopy := range []string{"0-4", "bytes=2-", "bytes=-4", "bytes=5-2", "bytes=0-1,2-3"} {
		_, err := storage.ParseCopySourceRange(badCopy)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "ParseCopySourceRange "+badCopy)
	}
	if rr, err := (storage.ByteRange{Start: 0, End: 4}).ResolveCopyRange(5); err != nil || rr.Start != 0 || rr.End != 4 || rr.Length != 5 {
		t.Fatalf("ResolveCopyRange(0-4, 5) = (%+v, %v)", rr, err)
	}
	for _, bad := range []storage.ByteRange{
		{Start: 0, End: 5}, {Start: 0, End: 21}, {Start: 5, End: 6},
		{Start: 3, End: 2}, {Start: 0, End: -1}, {Suffix: 3, End: -1}, {Suffix: -1},
	} {
		_, err := bad.ResolveCopyRange(5)
		storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "ResolveCopyRange")
	}
	_, err = (storage.ByteRange{Start: 0, End: 0}).ResolveCopyRange(0)
	storagetest.AssertErrIs(t, err, storage.ErrInvalidRange, "ResolveCopyRange 0-byte")
}

func TestEvaluatePreconditions(t *testing.T) {
	t.Parallel()
	baseTime := time.Date(2026, 12, 6, 10, 0, 5, 900_000_000, time.UTC)
	sameSec := time.Date(2026, 12, 6, 10, 0, 5, 0, time.UTC)
	earlier := sameSec.Add(-time.Second)
	later := sameSec.Add(time.Second)
	past := baseTime.Add(-time.Hour)

	obj := &storage.Object{
		ETag:            "abc123",
		UpdatedAt:       baseTime,
		Size:            4096,
		ContentType:     "text/html; charset=utf-8",
		ContentEncoding: "br",
		CacheControl:    "public, max-age=300",
		Expires:         "Wed, 21 Oct 2027 07:28:00 GMT",
	}
	weakObj := &storage.Object{ETag: `W/"abc123"`, UpdatedAt: baseTime}

	cases := []struct {
		name    string
		obj     *storage.Object
		cond    storage.Preconditions
		isWrite bool
		wantErr error
	}{
		{"nil write IfMatch *", nil, storage.Preconditions{IfMatch: "*"}, true, storage.ErrNoSuchKey},
		{"nil write IfMatch etag", nil, storage.Preconditions{IfMatch: `"badetag"`}, true, storage.ErrNoSuchKey},
		{"nil read IfMatch etag", nil, storage.Preconditions{IfMatch: `"abc123"`}, false, storage.ErrPreconditionFailed},
		{"nil write IfNoneMatch *", nil, storage.Preconditions{IfNoneMatch: "*"}, true, nil},
		{"nil read time conds", nil, storage.Preconditions{IfUnmodifiedSince: &past, IfModifiedSince: &past}, false, nil},
		{"IfMatch *", obj, storage.Preconditions{IfMatch: "*"}, false, nil},
		{"IfMatch exact", obj, storage.Preconditions{IfMatch: `"abc123"`}, false, nil},
		{"IfMatch list", obj, storage.Preconditions{IfMatch: `"other", "abc123"`}, false, nil},
		{"IfMatch mismatch", obj, storage.Preconditions{IfMatch: `"nope"`}, false, storage.ErrPreconditionFailed},
		{"write IfNoneMatch *", obj, storage.Preconditions{IfNoneMatch: "*"}, true, storage.ErrPreconditionFailed},
		{"IfUnmodifiedSince same second", obj, storage.Preconditions{IfUnmodifiedSince: &sameSec}, false, nil},
		{"IfUnmodifiedSince earlier", obj, storage.Preconditions{IfUnmodifiedSince: &earlier}, false, storage.ErrPreconditionFailed},
		{"read IfModifiedSince same second", obj, storage.Preconditions{IfModifiedSince: &sameSec}, false, storage.ErrNotModified},
		{"write IfModifiedSince same second", obj, storage.Preconditions{IfModifiedSince: &sameSec}, true, storage.ErrPreconditionFailed},
		{"read IfModifiedSince earlier", obj, storage.Preconditions{IfModifiedSince: &earlier}, false, nil},
		{"IfMatch suppresses IfUnmodifiedSince", obj, storage.Preconditions{IfMatch: `"abc123"`, IfUnmodifiedSince: &earlier}, false, nil},
		{"IfMatch fail beats IfNoneMatch", obj, storage.Preconditions{IfMatch: `"wrong"`, IfNoneMatch: `"abc123"`}, false, storage.ErrPreconditionFailed},
		{"IfNoneMatch non-match ignores IfModifiedSince", obj, storage.Preconditions{IfNoneMatch: `"other"`, IfModifiedSince: &later}, false, nil},
		{"IfNoneMatch match overrides IfModifiedSince", obj, storage.Preconditions{IfNoneMatch: `"abc123"`, IfModifiedSince: &earlier}, false, storage.ErrNotModified},
		{"weak IfMatch rejected", obj, storage.Preconditions{IfMatch: `W/"abc123"`}, false, storage.ErrPreconditionFailed},
		{"weak-only IfMatch list rejected", obj, storage.Preconditions{IfMatch: `W/"abc123", "other"`}, true, storage.ErrPreconditionFailed},
		{"IfMatch list with strong passes", obj, storage.Preconditions{IfMatch: `W/"abc123", "abc123"`}, false, nil},
		{"weak IfNoneMatch read 304", obj, storage.Preconditions{IfNoneMatch: `W/"abc123"`}, false, storage.ErrNotModified},
		{"weak IfNoneMatch write 412", obj, storage.Preconditions{IfNoneMatch: `W/"abc123"`}, true, storage.ErrPreconditionFailed},
		{"weak stored ETag rejects IfMatch", weakObj, storage.Preconditions{IfMatch: `"abc123"`}, false, storage.ErrPreconditionFailed},
		{"weak stored ETag accepts IfMatch *", weakObj, storage.Preconditions{IfMatch: "*"}, false, nil},
	}

	for _, tc := range cases {
		err := storage.EvaluatePreconditions(tc.obj, tc.cond, tc.isWrite)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("%s: err = %v, want nil", tc.name, err)
			}
			continue
		}
		storagetest.AssertErrIs(t, err, tc.wantErr, tc.name)
	}

	// Verify *NotModifiedError carries full validator and HTTP representation metadata
	// on both If-None-Match and If-Modified-Since 304 results.
	for _, nmCase := range []struct {
		name string
		cond storage.Preconditions
	}{
		{"IfNoneMatch", storage.Preconditions{IfNoneMatch: `W/"abc123"`}},
		{"IfModifiedSince", storage.Preconditions{IfModifiedSince: &sameSec}},
	} {
		nmErr := storage.EvaluatePreconditions(obj, nmCase.cond, false)
		var notMod *storage.NotModifiedError
		if !errors.As(nmErr, &notMod) {
			t.Fatalf("%s: err = %v, want *NotModifiedError", nmCase.name, nmErr)
		}
		if notMod.ETag != obj.ETag ||
			!notMod.LastModified.Equal(baseTime) ||
			notMod.Size != obj.Size ||
			notMod.ContentType != obj.ContentType ||
			notMod.ContentEncoding != obj.ContentEncoding ||
			notMod.CacheControl != obj.CacheControl ||
			notMod.Expires != obj.Expires {
			t.Fatalf("%s: NotModifiedError = %+v, want ETag=%q LastModified=%v Size=%d ContentType=%q ContentEncoding=%q CacheControl=%q Expires=%q",
				nmCase.name, notMod, obj.ETag, baseTime, obj.Size, obj.ContentType, obj.ContentEncoding, obj.CacheControl, obj.Expires)
		}
	}
}
