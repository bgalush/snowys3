package apireq

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.laravel.com/web"
)

type samplePayload struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name,omitempty"`
}

func makeRequest(body string) *web.Request {
	req := httptest.NewRequest(http.MethodPut, "/test", strings.NewReader(body))
	return &web.Request{Request: req}
}

func assertWebStatus(t *testing.T, err error, wantStatus int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with status %d, got nil", wantStatus)
	}
	var webErr *web.Error
	if !errors.As(err, &webErr) {
		t.Fatalf("expected *web.Error, got %T (%v)", err, err)
	}
	if webErr.Status != wantStatus {
		t.Fatalf("status = %d, want %d (err=%v)", webErr.Status, wantStatus, err)
	}
}

func TestDecodeStrictJSONSuccessAndAllowEmpty(t *testing.T) {
	t.Parallel()
	got, err := DecodeStrictJSON[samplePayload](makeRequest(`{"enabled":true,"name":"ok"}`), 1024, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Enabled || got.Name != "ok" {
		t.Fatalf("got = %+v, want {Enabled:true Name:ok}", got)
	}

	emptyGot, err := DecodeStrictJSON[samplePayload](makeRequest("   \n\t "), 1024, true)
	if err != nil {
		t.Fatalf("allowEmpty should succeed on whitespace body, got %v", err)
	}
	if emptyGot != (samplePayload{}) {
		t.Fatalf("emptyGot = %+v, want zero value", emptyGot)
	}
}

func TestDecodeStrictJSONRejectsMalformedUnknownTrailingEmptyAndOversized(t *testing.T) {
	t.Parallel()
	// Empty body rejected when allowEmpty=false -> 400.
	_, err := DecodeStrictJSON[samplePayload](makeRequest("  "), 1024, false)
	assertWebStatus(t, err, http.StatusBadRequest)

	// Malformed JSON -> 400.
	_, err = DecodeStrictJSON[samplePayload](makeRequest(`{"enabled":`), 1024, false)
	assertWebStatus(t, err, http.StatusBadRequest)

	// Wrong field type -> 400.
	_, err = DecodeStrictJSON[samplePayload](makeRequest(`{"enabled":"yes"}`), 1024, false)
	assertWebStatus(t, err, http.StatusBadRequest)

	// Unknown field -> 400.
	_, err = DecodeStrictJSON[samplePayload](makeRequest(`{"enabled":true,"extra":1}`), 1024, false)
	assertWebStatus(t, err, http.StatusBadRequest)

	// Non-object top-level JSON literals (including null) -> 400 (even when allowEmpty=true).
	for _, literal := range []string{"null", "  null  ", "[]", `"hello"`, "123", "true", "false"} {
		_, err = DecodeStrictJSON[samplePayload](makeRequest(literal), 1024, false)
		assertWebStatus(t, err, http.StatusBadRequest)
		_, err = DecodeStrictJSON[samplePayload](makeRequest(literal), 1024, true)
		assertWebStatus(t, err, http.StatusBadRequest)
	}

	// Trailing JSON token -> 400.
	_, err = DecodeStrictJSON[samplePayload](makeRequest(`{"enabled":true}{"enabled":false}`), 1024, false)
	assertWebStatus(t, err, http.StatusBadRequest)

	// Oversized body -> 413 Request Entity Too Large.
	big := `{"enabled":true,"name":"` + strings.Repeat("a", 128) + `"}`
	_, err = DecodeStrictJSON[samplePayload](makeRequest(big), 64, false)
	assertWebStatus(t, err, http.StatusRequestEntityTooLarge)

	// Upstream web.Error 413 (e.g. from go.laravel.com limitedBody) preserves 413 instead of turning into 400.
	limitedReq := httptest.NewRequest(http.MethodPost, "/test", errReadCloser{err: web.Errorf(http.StatusRequestEntityTooLarge, "too large")})
	_, err = DecodeStrictJSON[samplePayload](&web.Request{Request: limitedReq}, 64, false)
	assertWebStatus(t, err, http.StatusRequestEntityTooLarge)
}

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read(_ []byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error               { return nil }
