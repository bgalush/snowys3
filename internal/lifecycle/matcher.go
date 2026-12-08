package lifecycle

import (
	"strings"
	"time"
)

// VersionRef identifies a noncurrent object version evaluated by NoncurrentVersionExpiration.
// Callers supply slices ordered newest-first for a single object key.
type VersionRef struct {
	Key             string
	VersionID       string
	NoncurrentSince time.Time
}

// MatchesObject reports whether f matches an object with the given key, byte size, and tags.
//
// Matching semantics follow AWS S3 Lifecycle v2:
//   - Prefix (when non-empty): strings.HasPrefix(key, f.Prefix).
//   - ObjectSizeGreaterThan (when set): strictly greater (size > *ObjectSizeGreaterThan).
//   - ObjectSizeLessThan (when set): strictly less (size < *ObjectSizeLessThan).
//   - Tags (when non-empty): every filter tag key must exist in tags with the exact value.
//
// All configured predicates are combined with logical AND. An empty filter matches all objects.
func (f Filter) MatchesObject(key string, size int64, tags map[string]string) bool {
	if !f.matchesKeyAndSize(key, size) {
		return false
	}
	return f.matchesTags(tags)
}

func (f Filter) matchesKeyAndSize(key string, size int64) bool {
	if f.Prefix != "" && !strings.HasPrefix(key, f.Prefix) {
		return false
	}
	if f.ObjectSizeGreaterThan != nil && size <= *f.ObjectSizeGreaterThan {
		return false
	}
	if f.ObjectSizeLessThan != nil && size >= *f.ObjectSizeLessThan {
		return false
	}
	return true
}

func (f Filter) matchesTags(tags map[string]string) bool {
	for _, want := range f.Tags {
		got, ok := tags[want.Key]
		if !ok || got != want.Value {
			return false
		}
	}
	return true
}

// MatchesMultipart reports whether f matches an incomplete multipart upload for key.
// Filters with tag or object-size constraints never match multipart uploads (and are
// rejected during validation when combined with AbortIncompleteMultipartUpload).
func (f Filter) MatchesMultipart(key string) bool {
	if f.HasTagOrSizeConstraints() {
		return false
	}
	if f.Prefix == "" {
		return true
	}
	return strings.HasPrefix(key, f.Prefix)
}

// MatchesObject reports whether an Enabled rule's filter matches an object with
// the given key, byte size, and tags. Disabled rules always return false.
func (r Rule) MatchesObject(key string, size int64, tags map[string]string) bool {
	if !r.IsEnabled() {
		return false
	}
	return r.Filter.MatchesObject(key, size, tags)
}

// MatchesMultipart reports whether an Enabled rule's filter matches an incomplete
// multipart upload for key. Disabled rules and rules with tag or size constraints
// always return false.
func (r Rule) MatchesMultipart(key string) bool {
	if !r.IsEnabled() {
		return false
	}
	return r.Filter.MatchesMultipart(key)
}

// ShouldExpireCurrent reports whether an Enabled rule's Expiration action (Days or Date)
// marks a current object version created at createdAt as expired at instant now.
//
// Exact expiration timing rule:
//   - Expiration.Days: expires once elapsed time in UTC satisfies
//     (now - createdAt) >= Days * 24h (using overflow-safe nanosecond-exact UTC arithmetic).
//     When createdAt is at UTC midnight, this aligns identically with UTC midnight boundaries,
//     and guarantees deterministic behavior for time-travel tests at any time of day.
//   - Expiration.Date: Date is validated to exact UTC midnight (00:00:00Z); expires once
//     now.UTC() >= Date.UTC() (i.e. !now.UTC().Before(Date.UTC())).
//   - Disabled rules, rules without Expiration, and rules with only ExpiredObjectDeleteMarker
//     return false.
func (r Rule) ShouldExpireCurrent(createdAt, now time.Time) bool {
	if !r.IsEnabled() || r.Expiration == nil {
		return false
	}
	if r.Expiration.Days != nil {
		return hasElapsedDays(createdAt, now, *r.Expiration.Days)
	}
	if r.Expiration.Date != nil {
		if now.IsZero() || r.Expiration.Date.IsZero() {
			return false
		}
		return !now.UTC().Before(r.Expiration.Date.UTC())
	}
	return false
}

// ShouldExpireDeleteMarker reports whether an Enabled rule with
// Expiration.ExpiredObjectDeleteMarker=true should permanently remove a delete marker.
//
// Per AWS S3 semantics, a delete marker is an "expired object delete marker" only when
// it is the latest version (isLatest == true) and no noncurrent versions remain beneath
// it (hasNoncurrentVersions == false). Rules with tag or size filters return false.
func (r Rule) ShouldExpireDeleteMarker(isLatest bool, hasNoncurrentVersions bool) bool {
	if !r.IsEnabled() || r.Expiration == nil {
		return false
	}
	if r.Expiration.ExpiredObjectDeleteMarker == nil || !*r.Expiration.ExpiredObjectDeleteMarker {
		return false
	}
	if r.Filter.HasTagOrSizeConstraints() {
		return false
	}
	return isLatest && !hasNoncurrentVersions
}

// NoncurrentVersionsToExpire returns the subset of noncurrent versions (supplied in
// newest-first order for a single key) eligible for permanent deletion at instant now
// under an Enabled rule's NoncurrentVersionExpiration action.
//
// Semantics:
//   - If NewerNoncurrentVersions is set to K (> 0), the K newest noncurrent versions
//     (indices 0..K-1) are always retained regardless of age.
//   - Each remaining version (indices K..) is returned if elapsed UTC time since
//     v.NoncurrentSince is >= NoncurrentDays * 24h (versions with zero NoncurrentSince
//     are never expired).
//   - Returned versions preserve their newest-first input order.
//   - Per-version filter matching (MatchesObject) is evaluated by the caller.
func (r Rule) NoncurrentVersionsToExpire(noncurrent []VersionRef, now time.Time) []VersionRef {
	if !r.IsEnabled() || r.NoncurrentVersionExpiration == nil || len(noncurrent) == 0 {
		return nil
	}
	retain := 0
	if r.NoncurrentVersionExpiration.NewerNoncurrentVersions != nil && *r.NoncurrentVersionExpiration.NewerNoncurrentVersions > 0 {
		retain = *r.NoncurrentVersionExpiration.NewerNoncurrentVersions
	}
	if retain >= len(noncurrent) {
		return nil
	}

	days := r.NoncurrentVersionExpiration.NoncurrentDays
	var expired []VersionRef
	for _, v := range noncurrent[retain:] {
		if hasElapsedDays(v.NoncurrentSince, now, days) {
			expired = append(expired, v)
		}
	}
	return expired
}

// ShouldAbortMultipart reports whether an Enabled rule's AbortIncompleteMultipartUpload
// action marks an incomplete multipart upload initiated at initiatedAt as expired at now.
//
// Exact timing rule: aborts once elapsed UTC time satisfies
// (now - initiatedAt) >= DaysAfterInitiation * 24h.
// Disabled rules and rules with tag or size constraints return false.
func (r Rule) ShouldAbortMultipart(initiatedAt, now time.Time) bool {
	if !r.IsEnabled() || r.AbortIncompleteMultipartUpload == nil {
		return false
	}
	if r.Filter.HasTagOrSizeConstraints() {
		return false
	}
	return hasElapsedDays(initiatedAt, now, r.AbortIncompleteMultipartUpload.DaysAfterInitiation)
}

// hasElapsedDays reports whether at least days*24h have elapsed between since and now
// in UTC using overflow-safe nanosecond-exact integer arithmetic.
func hasElapsedDays(since, now time.Time, days int) bool {
	if days <= 0 || since.IsZero() || now.IsZero() {
		return false
	}
	sinceUTC := since.UTC()
	nowUTC := now.UTC()
	if nowUTC.Before(sinceUTC) {
		return false
	}

	const secondsPerDay int64 = 86400
	secDiff := nowUTC.Unix() - sinceUTC.Unix()
	nsecDiff := int64(nowUTC.Nanosecond() - sinceUTC.Nanosecond())
	if nsecDiff < 0 {
		secDiff--
	}
	if secDiff < 0 {
		return false
	}
	return secDiff/secondsPerDay >= int64(days)
}
