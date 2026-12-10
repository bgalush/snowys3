package s3_test

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bgalush/snowys3/internal/s3"
	"github.com/bgalush/snowys3/internal/sigv4"
	"github.com/bgalush/snowys3/internal/storage"
)

func TestMapErrorSigV4Sentinels(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"InvalidAccessKeyId", sigv4.ErrInvalidAccessKeyID, http.StatusForbidden, "InvalidAccessKeyId"},
		{"ExpiredToken", sigv4.ErrExpiredToken, http.StatusForbidden, "ExpiredToken"},
		{"InvalidToken", sigv4.ErrInvalidToken, http.StatusForbidden, "InvalidToken"},
		{"SignatureDoesNotMatch", sigv4.ErrSignatureDoesNotMatch, http.StatusForbidden, "SignatureDoesNotMatch"},
		{"RequestTimeTooSkewed", sigv4.ErrRequestTimeTooSkewed, http.StatusForbidden, "RequestTimeTooSkewed"},
		{"AccessDenied", sigv4.ErrAccessDenied, http.StatusForbidden, "AccessDenied"},
		{"AuthorizationHeaderMalformed", sigv4.ErrAuthorizationHeaderMalformed, http.StatusBadRequest, "AuthorizationHeaderMalformed"},
		{"InvalidPolicyDocument", sigv4.ErrInvalidPolicyDocument, http.StatusBadRequest, "InvalidPolicyDocument"},
		{"EntityTooLarge", sigv4.ErrEntityTooLarge, http.StatusBadRequest, "EntityTooLarge"},
		{"EntityTooSmall", sigv4.ErrEntityTooSmall, http.StatusBadRequest, "EntityTooSmall"},
		{"BadDigest", sigv4.ErrBadDigest, http.StatusBadRequest, "BadDigest"},
		{"InvalidDigest", sigv4.ErrInvalidDigest, http.StatusBadRequest, "InvalidDigest"},
		{"IncompleteBody", sigv4.ErrIncompleteBody, http.StatusBadRequest, "IncompleteBody"},
		{"MissingContentLength", sigv4.ErrMissingContentLength, http.StatusLengthRequired, "MissingContentLength"},
		{"InvalidArgument", sigv4.ErrInvalidArgument, http.StatusBadRequest, "InvalidArgument"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := fmt.Errorf("verify request: %w", tc.err)
			got := s3.MapError(wrapped)
			if got == nil {
				t.Fatalf("MapError(%v) = nil", tc.err)
			}
			if got.Status != tc.wantStatus || got.Code != tc.wantCode {
				t.Fatalf("MapError(%s) = (%d, %q), want (%d, %q)", tc.name, got.Status, got.Code, tc.wantStatus, tc.wantCode)
			}

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9000/bucket/key", nil)
			s3.WriteMappedError(rec, req, wrapped, "/bucket/key", "REQ123")
			if rec.Code != tc.wantStatus {
				t.Fatalf("HTTP status = %d, want %d", rec.Code, tc.wantStatus)
			}
			var doc s3.ErrorResponse
			if err := xml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("xml.Unmarshal(%q): %v", rec.Body.String(), err)
			}
			if doc.Code != tc.wantCode || doc.Resource != "/bucket/key" || doc.RequestID != "REQ123" {
				t.Fatalf("unexpected ErrorResponse: %+v", doc)
			}
		})
	}
}

func TestMapErrorObjectLockSentinels(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{"ObjectLockConfigurationNotFoundError", storage.ErrObjectLockConfigurationNotFound, http.StatusNotFound, "ObjectLockConfigurationNotFoundError"},
		{"NoSuchObjectLockConfiguration", storage.ErrNoSuchObjectLockConfiguration, http.StatusNotFound, "NoSuchObjectLockConfiguration"},
		{"ObjectLocked", storage.ErrObjectLocked, http.StatusForbidden, "AccessDenied"},
		{"InvalidRetentionDate", storage.ErrInvalidRetentionDate, http.StatusBadRequest, "InvalidArgument"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3.MapError(fmt.Errorf("wrapped: %w", tc.err))
			if got == nil || got.Status != tc.wantStatus || got.Code != tc.wantCode {
				t.Fatalf("MapError(%s) = %+v, want (%d, %q)", tc.name, got, tc.wantStatus, tc.wantCode)
			}
		})
	}
}
