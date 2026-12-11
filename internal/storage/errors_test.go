package storage_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/storage/storagetest"
)

func TestLookupErrorDeleteMarkerExplicit(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
		wantMsg    string
		sentinels  []error
	}{
		{
			name:       "unversioned delete marker maps to 404 NoSuchKey",
			err:        fmt.Errorf("wrap: %w", &storage.DeleteMarkerError{VersionID: "dm-1", IsLatest: true}),
			wantStatus: http.StatusNotFound,
			wantCode:   "NoSuchKey",
			sentinels:  []error{storage.ErrDeleteMarker, storage.ErrNoSuchKey},
		},
		{
			name:       "method-not-allowed delete marker maps to 405 MethodNotAllowed",
			err:        fmt.Errorf("wrap: %w", &storage.DeleteMarkerError{VersionID: "dm-2", MethodNotAllowed: true}),
			wantStatus: http.StatusMethodNotAllowed,
			wantCode:   "MethodNotAllowed",
			sentinels:  []error{storage.ErrDeleteMarker, storage.ErrMethodNotAllowed},
		},
		{
			name:       "retention date sentinel precedes parent ErrInvalidArgument",
			err:        storage.ErrInvalidRetentionDate,
			wantStatus: http.StatusBadRequest,
			wantCode:   "InvalidArgument",
			wantMsg:    "The retain until date must be in the future!",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			desc, ok := storage.LookupError(tc.err)
			if !ok || desc.HTTPStatus != tc.wantStatus || desc.Code != tc.wantCode {
				t.Fatalf("LookupError(%v) = (%+v, %v), want (%d, %q)", tc.err, desc, ok, tc.wantStatus, tc.wantCode)
			}
			if tc.wantMsg != "" && desc.Message != tc.wantMsg {
				t.Fatalf("desc.Message = %q, want %q", desc.Message, tc.wantMsg)
			}
			for _, s := range tc.sentinels {
				storagetest.AssertErrIs(t, tc.err, s, tc.name)
			}
		})
	}
}
