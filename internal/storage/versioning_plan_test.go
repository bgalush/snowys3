package storage_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestVersioningStateHelpers(t *testing.T) {
	t.Parallel()

	t.Run("PlanObjectWrite", func(t *testing.T) {
		t.Parallel()

		unver, err := storage.PlanObjectWrite(storage.VersioningUnversioned)
		if err != nil || unver.Mode != storage.WriteVersionUnversioned || unver.VersionID != storage.NullVersionID {
			t.Fatalf("PlanObjectWrite(unversioned) = (%+v, %v)", unver, err)
		}

		susp, err := storage.PlanObjectWrite(storage.VersioningSuspended)
		if err != nil || susp.Mode != storage.WriteVersionSuspended || susp.VersionID != storage.NullVersionID {
			t.Fatalf("PlanObjectWrite(suspended) = (%+v, %v)", susp, err)
		}

		en, err := storage.PlanObjectWrite(storage.VersioningEnabled)
		if err != nil || en.Mode != storage.WriteVersionEnabled || en.VersionID == "" || en.VersionID == storage.NullVersionID {
			t.Fatalf("PlanObjectWrite(enabled) = (%+v, %v)", en, err)
		}
	})

	t.Run("PlanUnversionedDelete", func(t *testing.T) {
		t.Parallel()

		if got := storage.PlanUnversionedDelete(storage.VersioningUnversioned); got != storage.DeleteObjectUnversioned {
			t.Fatalf("got %v, want DeleteObjectUnversioned", got)
		}
		if got := storage.PlanUnversionedDelete(storage.VersioningEnabled); got != storage.DeleteObjectInsertEnabledMarker {
			t.Fatalf("got %v, want DeleteObjectInsertEnabledMarker", got)
		}
		if got := storage.PlanUnversionedDelete(storage.VersioningSuspended); got != storage.DeleteObjectInsertSuspendedMarker {
			t.Fatalf("got %v, want DeleteObjectInsertSuspendedMarker", got)
		}
	})

	t.Run("ValidateVersioningTransition", func(t *testing.T) {
		t.Parallel()

		if err := storage.ValidateVersioningTransition(false, storage.VersioningEnabled); err != nil {
			t.Fatalf("expected enabled valid, got %v", err)
		}
		if err := storage.ValidateVersioningTransition(false, storage.VersioningSuspended); err != nil {
			t.Fatalf("expected suspended valid without lock, got %v", err)
		}
		if err := storage.ValidateVersioningTransition(true, storage.VersioningEnabled); err != nil {
			t.Fatalf("expected enabled valid with lock, got %v", err)
		}
		if err := storage.ValidateVersioningTransition(true, storage.VersioningSuspended); !errors.Is(err, storage.ErrInvalidBucketState) || storage.StatusCode(err) != http.StatusConflict {
			t.Fatalf("expected 409 InvalidBucketState suspending locked bucket, got %v", err)
		}
		if err := storage.ValidateVersioningTransition(false, storage.VersioningUnversioned); !errors.Is(err, storage.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument reverting to unversioned, got %v", err)
		}
	})

	t.Run("PlanVersionDeletePromotion", func(t *testing.T) {
		t.Parallel()

		if !storage.PlanVersionDeletePromotion(true).PromoteNext {
			t.Fatal("deleting latest must promote next")
		}
		if storage.PlanVersionDeletePromotion(false).PromoteNext {
			t.Fatal("deleting noncurrent must not promote next")
		}
	})
}
