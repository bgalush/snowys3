package storage_test

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestLookupErrorDeleteMarkerExplicit(t *testing.T) {
	t.Parallel()

	t.Run("unversioned delete marker maps to 404 NoSuchKey", func(t *testing.T) {
		t.Parallel()
		err := fmt.Errorf("wrap: %w", &storage.DeleteMarkerError{
			VersionID:        "dm-1",
			IsLatest:         true,
			MethodNotAllowed: false,
		})
		desc, ok := storage.LookupError(err)
		if !ok {
			t.Fatalf("LookupError(%v) = false", err)
		}
		if desc.HTTPStatus != http.StatusNotFound || desc.Code != "NoSuchKey" {
			t.Fatalf("desc = %+v, want 404 NoSuchKey", desc)
		}
		if !errors.Is(err, storage.ErrDeleteMarker) || !errors.Is(err, storage.ErrNoSuchKey) {
			t.Fatalf("errors.Is mismatch for unversioned DeleteMarkerError")
		}
	})

	t.Run("method-not-allowed delete marker maps to 405 MethodNotAllowed", func(t *testing.T) {
		t.Parallel()
		err := fmt.Errorf("wrap: %w", &storage.DeleteMarkerError{
			VersionID:        "dm-2",
			IsLatest:         false,
			MethodNotAllowed: true,
		})
		desc, ok := storage.LookupError(err)
		if !ok {
			t.Fatalf("LookupError(%v) = false", err)
		}
		if desc.HTTPStatus != http.StatusMethodNotAllowed || desc.Code != "MethodNotAllowed" {
			t.Fatalf("desc = %+v, want 405 MethodNotAllowed", desc)
		}
		if !errors.Is(err, storage.ErrDeleteMarker) || !errors.Is(err, storage.ErrMethodNotAllowed) {
			t.Fatalf("errors.Is mismatch for versioned DeleteMarkerError")
		}
	})

	t.Run("retention date sentinel precedes parent ErrInvalidArgument", func(t *testing.T) {
		t.Parallel()
		desc, ok := storage.LookupError(storage.ErrInvalidRetentionDate)
		if !ok {
			t.Fatal("LookupError(ErrInvalidRetentionDate) = false")
		}
		if desc.HTTPStatus != http.StatusBadRequest || desc.Code != "InvalidArgument" || desc.Message != "The retain until date must be in the future!" {
			t.Fatalf("desc = %+v, want 400 InvalidArgument with future-date message", desc)
		}
	})
}
