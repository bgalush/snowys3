package storage

import (
	"fmt"
	"net/http"
	"time"
)

// LockMode represents an S3 Object Lock WORM retention mode.
type LockMode string

// LegalHoldStatus represents an S3 Object Lock legal hold status.
type LegalHoldStatus string

const (
	// RetentionModeGovernance allows retention shortening/clearing or version deletion
	// only when BypassGovernanceRetention is set by an authorized caller.
	RetentionModeGovernance LockMode = "GOVERNANCE"

	// RetentionModeCompliance strictly prevents shortening, downgrading, clearing,
	// or permanently deleting an object version before RetainUntilDate elapses.
	RetentionModeCompliance LockMode = "COMPLIANCE"

	// LegalHoldOn prevents permanent deletion of an object version regardless of
	// retention mode, RetainUntilDate, or BypassGovernanceRetention.
	LegalHoldOn LegalHoldStatus = "ON"

	// LegalHoldOff marks legal hold as explicitly disabled on an object version.
	LegalHoldOff LegalHoldStatus = "OFF"
)

// Valid reports whether m is a recognized Object Lock retention mode.
func (m LockMode) Valid() bool {
	return m == RetentionModeGovernance || m == RetentionModeCompliance
}

// String returns the canonical wire/SQL string representation of m.
func (m LockMode) String() string {
	return string(m)
}

// Valid reports whether s is a recognized Object Lock legal hold status.
func (s LegalHoldStatus) Valid() bool {
	return s == LegalHoldOn || s == LegalHoldOff
}

// String returns the canonical wire/SQL string representation of s.
func (s LegalHoldStatus) String() string {
	return string(s)
}

// ObjectLockDefaultRetention configures automatic bucket-level default retention
// stamped onto newly written object versions when explicit retention headers are omitted.
type ObjectLockDefaultRetention struct {
	Mode  LockMode
	Days  int
	Years int
}

// ObjectLockConfig represents a bucket's S3 Object Lock configuration.
type ObjectLockConfig struct {
	Enabled          bool
	DefaultRetention *ObjectLockDefaultRetention
}

// ObjectRetention represents an object version's WORM retention mode and UTC expiration instant.
type ObjectRetention struct {
	Mode            LockMode
	RetainUntilDate time.Time
}

// ObjectLegalHold represents an object version's legal hold status ("ON" or "OFF").
type ObjectLegalHold struct {
	Status LegalHoldStatus
}

// GetObjectRetentionInput identifies an object version for GetObjectRetention.
type GetObjectRetentionInput struct {
	Bucket    string
	Key       string
	VersionID string
}

// PutObjectRetentionInput updates or clears (when Retention == nil with BypassGovernanceRetention)
// an object version's retention configuration.
type PutObjectRetentionInput struct {
	Bucket                    string
	Key                       string
	VersionID                 string
	Retention                 *ObjectRetention
	BypassGovernanceRetention bool
}

// GetObjectLegalHoldInput identifies an object version for GetObjectLegalHold.
type GetObjectLegalHoldInput struct {
	Bucket    string
	Key       string
	VersionID string
}

// PutObjectLegalHoldInput sets an object version's legal hold status ("ON" or "OFF").
type PutObjectLegalHoldInput struct {
	Bucket    string
	Key       string
	VersionID string
	Status    LegalHoldStatus
}

// CloneObjectLockDefault returns a deep copy of d, or nil when d is nil.
func CloneObjectLockDefault(d *ObjectLockDefaultRetention) *ObjectLockDefaultRetention {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

// CloneObjectRetention returns a deep copy of r with RetainUntilDate normalized to UTC,
// or nil when r is nil.
func CloneObjectRetention(r *ObjectRetention) *ObjectRetention {
	if r == nil {
		return nil
	}
	return &ObjectRetention{
		Mode:            r.Mode,
		RetainUntilDate: r.RetainUntilDate.UTC(),
	}
}

// ValidateRetentionMode checks that mode is GOVERNANCE or COMPLIANCE.
func ValidateRetentionMode(mode LockMode) error {
	if mode.Valid() {
		return nil
	}
	return fmt.Errorf("%w: invalid object lock retention mode %q", ErrInvalidArgument, mode)
}

// ValidateLegalHoldStatus checks that status is ON or OFF.
func ValidateLegalHoldStatus(status LegalHoldStatus) error {
	if status.Valid() {
		return nil
	}
	return fmt.Errorf("%w: invalid object lock legal hold status %q", ErrInvalidArgument, status)
}

// ValidateObjectLockConfig validates a bucket ObjectLockConfig for PutObjectLockConfiguration.
func ValidateObjectLockConfig(cfg ObjectLockConfig) error {
	if !cfg.Enabled {
		return NewS3Error(ErrInvalidArgument, "ObjectLockEnabled must be Enabled")
	}
	if cfg.DefaultRetention == nil {
		return nil
	}
	if err := ValidateRetentionMode(cfg.DefaultRetention.Mode); err != nil {
		return err
	}
	if cfg.DefaultRetention.Days < 0 || cfg.DefaultRetention.Years < 0 {
		return &S3Error{
			HTTPStatus: http.StatusBadRequest,
			Code:       "InvalidRetentionPeriod",
			Message:    "Default retention period must be a positive integer value",
			Err:        ErrInvalidArgument,
		}
	}
	hasDays := cfg.DefaultRetention.Days > 0
	hasYears := cfg.DefaultRetention.Years > 0
	if hasDays && hasYears {
		return NewS3Error(ErrInvalidArgument, "Default retention period cannot specify both Days and Years")
	}
	if !hasDays && !hasYears {
		return &S3Error{
			HTTPStatus: http.StatusBadRequest,
			Code:       "InvalidRetentionPeriod",
			Message:    "Default retention period must be a positive integer value",
			Err:        ErrInvalidArgument,
		}
	}
	return nil
}

// ValidateWriteObjectLockSyntax validates explicit write-time retention and legal hold
// field values without inspecting bucket state or clock time.
func ValidateWriteObjectLockSyntax(retention *ObjectRetention, legalHold LegalHoldStatus) error {
	if retention != nil {
		if err := ValidateRetentionMode(retention.Mode); err != nil {
			return err
		}
		if retention.RetainUntilDate.IsZero() {
			return NewS3Error(ErrInvalidRetentionDate, "The retain until date must be in the future!")
		}
	}
	if legalHold != "" {
		if err := ValidateLegalHoldStatus(legalHold); err != nil {
			return err
		}
	}
	return nil
}

// ValidateWriteObjectLock validates explicit write-time retention and legal hold headers
// against the target bucket's Object Lock state and current UTC time.
func ValidateWriteObjectLock(bucketObjectLockEnabled bool, retention *ObjectRetention, legalHold LegalHoldStatus, now time.Time) error {
	if err := ValidateWriteObjectLockSyntax(retention, legalHold); err != nil {
		return err
	}
	if !bucketObjectLockEnabled && (retention != nil || legalHold != "") {
		return NewS3Error(ErrInvalidRequest, "Bucket is missing ObjectLockConfiguration")
	}
	if retention != nil && !retention.RetainUntilDate.UTC().After(now.UTC()) {
		return NewS3Error(ErrInvalidRetentionDate, "The retain until date must be in the future!")
	}
	return nil
}

// ComputeDefaultRetention computes an object's RetainUntilDate from a bucket's
// DefaultRetention rule at commit instant now.
func ComputeDefaultRetention(def *ObjectLockDefaultRetention, now time.Time) *ObjectRetention {
	if def == nil {
		return nil
	}
	nowUTC := now.UTC()
	var until time.Time
	switch {
	case def.Days > 0:
		until = nowUTC.AddDate(0, 0, def.Days)
	case def.Years > 0:
		until = nowUTC.AddDate(def.Years, 0, 0)
	default:
		return nil
	}
	return &ObjectRetention{
		Mode:            def.Mode,
		RetainUntilDate: until,
	}
}

// ResolveWriteRetention resolves the effective ObjectRetention to persist on a newly
// committed object version: explicit write retention takes precedence over bucket DefaultRetention.
func ResolveWriteRetention(bucketDefault *ObjectLockDefaultRetention, explicit *ObjectRetention, now time.Time) *ObjectRetention {
	if explicit != nil {
		return CloneObjectRetention(explicit)
	}
	return ComputeDefaultRetention(bucketDefault, now)
}

// ValidateRetentionTransition enforces S3 WORM state transitions for PutObjectRetention.
//
// Invariants enforced at instant now (UTC):
//   - Active COMPLIANCE retention can NEVER be cleared, downgraded to GOVERNANCE, or shortened
//     even when bypassGovernance is true; only extending RetainUntilDate forward (or keeping it
//     unchanged) in COMPLIANCE mode is permitted.
//   - Active GOVERNANCE retention cannot be cleared, shortened, or changed to COMPLIANCE
//     without bypassGovernance; extending RetainUntilDate forward in GOVERNANCE mode is permitted
//     without bypassGovernance. With bypassGovernance, clearing (next == nil), shortening to a
//     future timestamp, or changing mode (including GOVERNANCE -> COMPLIANCE) is permitted.
//   - Any non-nil next retention must specify a valid mode and a RetainUntilDate strictly after now.
func ValidateRetentionTransition(existing *ObjectRetention, next *ObjectRetention, bypassGovernance bool, now time.Time) (*ObjectRetention, error) {
	nowUTC := now.UTC()
	existingActive := existing != nil && existing.RetainUntilDate.UTC().After(nowUTC)

	if next == nil {
		if existingActive && existing.Mode == RetentionModeCompliance {
			return nil, NewS3Error(ErrObjectLocked, "Access Denied")
		}
		if !bypassGovernance {
			return nil, NewS3Error(ErrObjectLocked, "Access Denied")
		}
		return nil, nil
	}

	if err := ValidateRetentionMode(next.Mode); err != nil {
		return nil, err
	}
	if next.RetainUntilDate.IsZero() {
		return nil, NewS3Error(ErrInvalidRetentionDate, "The retain until date must be in the future!")
	}
	nextUntil := next.RetainUntilDate.UTC()
	if !nextUntil.After(nowUTC) {
		return nil, NewS3Error(ErrInvalidRetentionDate, "The retain until date must be in the future!")
	}

	if existingActive {
		existingUntil := existing.RetainUntilDate.UTC()
		if existing.Mode == RetentionModeCompliance {
			if next.Mode != RetentionModeCompliance || nextUntil.Before(existingUntil) {
				return nil, NewS3Error(ErrObjectLocked, "Access Denied")
			}
		} else if !bypassGovernance && (next.Mode != existing.Mode || nextUntil.Before(existingUntil)) {
			return nil, NewS3Error(ErrObjectLocked, "Access Denied")
		}
	}

	return &ObjectRetention{
		Mode:            next.Mode,
		RetainUntilDate: nextUntil,
	}, nil
}

// CheckObjectDeletable verifies whether an object version may be permanently deleted
// at instant now given bypassGovernance. Delete markers are always deletable.
func CheckObjectDeletable(obj Object, bypassGovernance bool, now time.Time) error {
	if obj.IsDeleteMarker {
		return nil
	}
	if obj.LegalHold == LegalHoldOn {
		return NewS3Error(ErrObjectLocked, "Access Denied")
	}
	if obj.Retention != nil && obj.Retention.RetainUntilDate.UTC().After(now.UTC()) {
		if obj.Retention.Mode == RetentionModeCompliance {
			return NewS3Error(ErrObjectLocked, "Access Denied")
		}
		if obj.Retention.Mode == RetentionModeGovernance && !bypassGovernance {
			return NewS3Error(ErrObjectLocked, "Access Denied")
		}
	}
	return nil
}

// IsObjectLockedAt reports whether an object version is protected from non-bypassed
// permanent deletion (such as Lifecycle NoncurrentVersionExpiration) at instant now.
func IsObjectLockedAt(isDeleteMarker bool, retainUntil *time.Time, legalHold LegalHoldStatus, now time.Time) bool {
	if isDeleteMarker {
		return false
	}
	if legalHold == LegalHoldOn {
		return true
	}
	return retainUntil != nil && retainUntil.UTC().After(now.UTC())
}

// ObjectLockDefaultFromColumns hydrates an ObjectLockDefaultRetention from nullable SQLite columns.
func ObjectLockDefaultFromColumns(mode *string, days *int, years *int) *ObjectLockDefaultRetention {
	if mode == nil || *mode == "" {
		return nil
	}
	def := &ObjectLockDefaultRetention{Mode: LockMode(*mode)}
	if days != nil {
		def.Days = *days
	}
	if years != nil {
		def.Years = *years
	}
	return def
}

// DefaultRetentionColumns converts an optional ObjectLockDefaultRetention into nullable SQLite column pointers.
func DefaultRetentionColumns(def *ObjectLockDefaultRetention) (mode *string, days *int, years *int) {
	if def == nil {
		return nil, nil, nil
	}
	m := string(def.Mode)
	mode = &m
	if def.Days > 0 {
		d := def.Days
		days = &d
	}
	if def.Years > 0 {
		y := def.Years
		years = &y
	}
	return mode, days, years
}

// ObjectRetentionFromColumns hydrates an ObjectRetention from nullable SQLite columns.
func ObjectRetentionFromColumns(mode *string, retainUntil *time.Time) *ObjectRetention {
	if mode == nil || *mode == "" || retainUntil == nil {
		return nil
	}
	return &ObjectRetention{
		Mode:            LockMode(*mode),
		RetainUntilDate: retainUntil.UTC(),
	}
}

// RetentionColumns converts an optional ObjectRetention into nullable SQLite column pointers.
func RetentionColumns(r *ObjectRetention) (mode *string, retainUntil *time.Time) {
	if r == nil {
		return nil, nil
	}
	m := string(r.Mode)
	t := r.RetainUntilDate.UTC()
	return &m, &t
}
