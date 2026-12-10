package storage

// WriteVersionMode describes how an object write (PutObject, CopyObject, CompleteMultipartUpload)
// mutates existing object versions for a key under the bucket's current VersioningStatus.
type WriteVersionMode int

const (
	// WriteVersionUnversioned overwrites the single "null" version in place.
	WriteVersionUnversioned WriteVersionMode = iota
	// WriteVersionEnabled demotes any current latest version to noncurrent and inserts a fresh opaque VersionID.
	WriteVersionEnabled
	// WriteVersionSuspended replaces any existing "null" version (object or delete marker) and demotes
	// any non-null latest version to noncurrent before inserting the new "null" latest version.
	WriteVersionSuspended
)

// ObjectWritePlan captures the explicit versioning state transition for a write operation.
type ObjectWritePlan struct {
	Mode      WriteVersionMode
	VersionID string
}

// PlanObjectWrite resolves the versioning write mode and target VersionID for a bucket's
// current VersioningStatus.
func PlanObjectWrite(status VersioningStatus) (ObjectWritePlan, error) {
	switch status {
	case VersioningEnabled:
		vid, err := GenerateVersionID()
		if err != nil {
			return ObjectWritePlan{}, err
		}
		return ObjectWritePlan{Mode: WriteVersionEnabled, VersionID: vid}, nil
	case VersioningSuspended:
		return ObjectWritePlan{Mode: WriteVersionSuspended, VersionID: NullVersionID}, nil
	case VersioningUnversioned:
		return ObjectWritePlan{Mode: WriteVersionUnversioned, VersionID: NullVersionID}, nil
	default:
		return ObjectWritePlan{Mode: WriteVersionUnversioned, VersionID: NullVersionID}, nil
	}
}

// DeleteObjectMode describes how an unversioned DeleteObject (empty VersionID) transitions
// key state under the bucket's current VersioningStatus.
type DeleteObjectMode int

const (
	// DeleteObjectUnversioned permanently removes the single "null" version if present.
	DeleteObjectUnversioned DeleteObjectMode = iota
	// DeleteObjectInsertEnabledMarker demotes any current latest version and inserts a fresh delete marker.
	DeleteObjectInsertEnabledMarker
	// DeleteObjectInsertSuspendedMarker replaces any prior "null" version, demotes any non-null latest
	// version, and inserts a "null" delete marker.
	DeleteObjectInsertSuspendedMarker
)

// PlanUnversionedDelete resolves the versioning delete mode for an unversioned DeleteObject request.
func PlanUnversionedDelete(status VersioningStatus) DeleteObjectMode {
	switch status {
	case VersioningEnabled:
		return DeleteObjectInsertEnabledMarker
	case VersioningSuspended:
		return DeleteObjectInsertSuspendedMarker
	case VersioningUnversioned:
		return DeleteObjectUnversioned
	default:
		return DeleteObjectUnversioned
	}
}

// ValidateVersioningTransition enforces bucket versioning state-machine transitions:
//   - Only VersioningEnabled and VersioningSuspended are valid target states (never back to unversioned).
//   - Object Lock-enabled buckets cannot suspend versioning (409 InvalidBucketState).
func ValidateVersioningTransition(objectLockEnabled bool, target VersioningStatus) error {
	if err := ValidateVersioningStatus(target); err != nil {
		return err
	}
	if objectLockEnabled && target == VersioningSuspended {
		return NewConflictBucketStateError("Cannot suspend versioning on a bucket with Object Lock enabled")
	}
	return nil
}

// NoncurrentPromotion describes the promotion decision after deleting a specific version row.
type NoncurrentPromotion struct {
	// PromoteNext reports whether the newest remaining version (if any) must become IsLatest=true
	// with NoncurrentSince cleared.
	PromoteNext bool
}

// PlanVersionDeletePromotion decides whether deleting a version requires promoting the next
// newest version to latest.
func PlanVersionDeletePromotion(deletedWasLatest bool) NoncurrentPromotion {
	return NoncurrentPromotion{PromoteNext: deletedWasLatest}
}
