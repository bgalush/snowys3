package s3_test

import (
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
)

// assertS3MappedError verifies err is non-nil, wraps every non-nil sentinel in
// wantTargets, and maps via s3.MapError to (wantStatus, wantCode).
func assertS3MappedError(t *testing.T, err error, wantStatus int, wantCode string, wantTargets ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d %s, got nil", wantStatus, wantCode)
	}
	for _, target := range wantTargets {
		if target != nil && !errors.Is(err, target) {
			t.Fatalf("errors.Is(%v, %v) = false", err, target)
		}
	}
	mapped := s3.MapError(err)
	if mapped == nil || mapped.Status != wantStatus || mapped.Code != wantCode {
		t.Fatalf("MapError(%v) = %+v, want %d %s", err, mapped, wantStatus, wantCode)
	}
}

// assertFuzzErrorClean verifies that an error returned during fuzzing maps to
// an allowed HTTP status (and, when non-empty, allowed S3 error code) and
// serializes to valid ErrorResponse XML via s3.WriteError.
func assertFuzzErrorClean(t *testing.T, err error, allowed map[int][]string) {
	t.Helper()
	mapped := s3.MapError(err)
	if mapped == nil {
		t.Fatalf("MapError(%v) = nil", err)
	}
	codes, ok := allowed[mapped.Status]
	if !ok || (len(codes) > 0 && !slices.Contains(codes, mapped.Code)) {
		t.Fatalf("unexpected mapped error (%d, %q) for err=%v, want one of %v", mapped.Status, mapped.Code, err, allowed)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "http://s3.test/bucket", nil)
	s3.WriteError(rec, req, mapped, "FUZZREQID")
	var parsed s3.ErrorResponse
	if uErr := xml.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
		t.Fatalf("WriteError produced unparseable XML: %v (body=%q)", uErr, rec.Body.String())
	}
}
