package lifecycle_test

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/lifecycle"
)

func TestRuleMatchesObject(t *testing.T) {
	t.Parallel()
	gt100 := int64(100)
	lt500 := int64(500)

	cases := []struct {
		name string
		rule lifecycle.Rule
		key  string
		size int64
		tags map[string]string
		want bool
	}{
		{
			name: "empty filter matches any object",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled},
			key:  "anything/key.bin",
			size: 0,
			tags: nil,
			want: true,
		},
		{
			name: "disabled rule never matches",
			rule: lifecycle.Rule{Status: lifecycle.StatusDisabled},
			key:  "anything/key.bin",
			size: 10,
			tags: map[string]string{"env": "prod"},
			want: false,
		},
		{
			name: "prefix match",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "logs/"}},
			key:  "logs/2026/app.log",
			want: true,
		},
		{
			name: "prefix mismatch",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "logs/"}},
			key:  "metrics/2026/app.log",
			want: false,
		},
		{
			name: "size strictly greater than boundary fails at equal",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: &gt100}},
			key:  "a",
			size: 100,
			want: false,
		},
		{
			name: "size strictly greater than boundary passes at plus 1",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: &gt100}},
			key:  "a",
			size: 101,
			want: true,
		},
		{
			name: "size strictly less than boundary fails at equal",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeLessThan: &lt500}},
			key:  "a",
			size: 500,
			want: false,
		},
		{
			name: "size strictly less than boundary passes at minus 1",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeLessThan: &lt500}},
			key:  "a",
			size: 499,
			want: true,
		},
		{
			name: "combined prefix, tags, and size range matches",
			rule: lifecycle.Rule{
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Prefix: "logs/",
					Tags: []lifecycle.Tag{
						{Key: "env", Value: "prod"},
						{Key: "empty", Value: ""},
					},
					ObjectSizeGreaterThan: &gt100,
					ObjectSizeLessThan:    &lt500,
				},
			},
			key:  "logs/a.txt",
			size: 250,
			tags: map[string]string{"env": "prod", "empty": "", "extra": "ignored"},
			want: true,
		},
		{
			name: "empty tag value requires key presence",
			rule: lifecycle.Rule{
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Tags: []lifecycle.Tag{{Key: "flag", Value: ""}},
				},
			},
			key:  "a",
			tags: map[string]string{"other": "1"},
			want: false,
		},
		{
			name: "tag value mismatch fails",
			rule: lifecycle.Rule{
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}},
				},
			},
			key:  "a",
			tags: map[string]string{"env": "staging"},
			want: false,
		},
		{
			name: "nil object tags fails tag filter",
			rule: lifecycle.Rule{
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}},
				},
			},
			key:  "a",
			tags: nil,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.rule.MatchesObject(tc.key, tc.size, tc.tags); got != tc.want {
				t.Fatalf("MatchesObject(%q, %d, %v) = %v, want %v", tc.key, tc.size, tc.tags, got, tc.want)
			}
		})
	}
}

func TestRuleMatchesMultipart(t *testing.T) {
	t.Parallel()
	gt0 := int64(0)
	cases := []struct {
		name string
		rule lifecycle.Rule
		key  string
		want bool
	}{
		{
			name: "empty filter matches any key",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled},
			key:  "uploads/part.bin",
			want: true,
		},
		{
			name: "prefix filter matches",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "uploads/"}},
			key:  "uploads/part.bin",
			want: true,
		},
		{
			name: "prefix filter mismatches",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "uploads/"}},
			key:  "other/part.bin",
			want: false,
		},
		{
			name: "disabled rule returns false",
			rule: lifecycle.Rule{Status: lifecycle.StatusDisabled, Filter: lifecycle.Filter{Prefix: "uploads/"}},
			key:  "uploads/part.bin",
			want: false,
		},
		{
			name: "tag filter returns false",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}}},
			key:  "uploads/part.bin",
			want: false,
		},
		{
			name: "size filter returns false",
			rule: lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: &gt0}},
			key:  "uploads/part.bin",
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.rule.MatchesMultipart(tc.key); got != tc.want {
				t.Fatalf("MatchesMultipart(%q) = %v, want %v", tc.key, got, tc.want)
			}
		})
	}
}

func TestShouldExpireCurrent(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, 6, 1, 14, 30, 0, 500_000_000, time.UTC)
	days7 := 7
	hugeDays := math.MaxInt32
	expDate := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

	ruleDays := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{Days: &days7},
	}
	ruleDate := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{Date: &expDate},
	}
	ruleEODM := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
	}
	ruleDisabled := lifecycle.Rule{
		Status:     lifecycle.StatusDisabled,
		Expiration: &lifecycle.Expiration{Days: &days7},
	}
	ruleHugeDays := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{Days: &hugeDays},
	}

	// Just before 7*24h (1ns shy) -> false.
	before7d := created.Add(7*24*time.Hour - time.Nanosecond)
	if ruleDays.ShouldExpireCurrent(created, before7d) {
		t.Fatal("ShouldExpireCurrent returned true 1ns before 7d boundary")
	}

	// Exact 7*24h boundary -> true.
	exact7d := created.Add(7 * 24 * time.Hour)
	if !ruleDays.ShouldExpireCurrent(created, exact7d) {
		t.Fatal("ShouldExpireCurrent returned false at exact 7d boundary")
	}

	// Same check with non-UTC timezone on now (converted cleanly to UTC).
	plus5 := time.FixedZone("UTC+5", 5*3600)
	if !ruleDays.ShouldExpireCurrent(created, exact7d.In(plus5)) {
		t.Fatal("ShouldExpireCurrent failed with equivalent non-UTC now")
	}

	// Clock behind createdAt -> false.
	if ruleDays.ShouldExpireCurrent(created, created.Add(-time.Hour)) {
		t.Fatal("ShouldExpireCurrent returned true when now < createdAt")
	}

	// Zero timestamps -> false.
	if ruleDays.ShouldExpireCurrent(time.Time{}, exact7d) || ruleDays.ShouldExpireCurrent(created, time.Time{}) {
		t.Fatal("ShouldExpireCurrent returned true for zero timestamp")
	}

	// Huge Days value must not overflow time.Duration.
	if ruleHugeDays.ShouldExpireCurrent(created, created.Add(365*24*time.Hour)) {
		t.Fatal("ShouldExpireCurrent overflowed on huge Days value")
	}

	// Expiration.Date checks UTC midnight boundary.
	if ruleDate.ShouldExpireCurrent(created, expDate.Add(-time.Nanosecond)) {
		t.Fatal("ShouldExpireCurrent(Date) returned true 1ns before Date")
	}
	if !ruleDate.ShouldExpireCurrent(created, expDate) {
		t.Fatal("ShouldExpireCurrent(Date) returned false at exact Date")
	}
	if !ruleDate.ShouldExpireCurrent(created, expDate.Add(24*time.Hour)) {
		t.Fatal("ShouldExpireCurrent(Date) returned false after Date")
	}

	// ExpiredObjectDeleteMarker never expires live current objects.
	if ruleEODM.ShouldExpireCurrent(created, exact7d) {
		t.Fatal("ExpiredObjectDeleteMarker rule must not expire live current objects")
	}

	// Disabled rule never expires.
	if ruleDisabled.ShouldExpireCurrent(created, exact7d) {
		t.Fatal("Disabled rule must not expire current objects")
	}
}

func TestShouldExpireDeleteMarker(t *testing.T) {
	t.Parallel()
	ruleTrue := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
	}
	ruleFalse := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(false)},
	}
	ruleDays := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{Days: intPtr(1)},
	}
	ruleDisabled := lifecycle.Rule{
		Status:     lifecycle.StatusDisabled,
		Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
	}
	ruleWithTag := lifecycle.Rule{
		Status:     lifecycle.StatusEnabled,
		Filter:     lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}},
		Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
	}

	if !ruleTrue.ShouldExpireDeleteMarker(true, false) {
		t.Fatal("latest delete marker with no noncurrent versions must expire")
	}
	if ruleTrue.ShouldExpireDeleteMarker(true, true) {
		t.Fatal("delete marker with noncurrent versions must not expire")
	}
	if ruleTrue.ShouldExpireDeleteMarker(false, false) {
		t.Fatal("non-latest delete marker must not expire via ExpiredObjectDeleteMarker")
	}
	if ruleFalse.ShouldExpireDeleteMarker(true, false) {
		t.Fatal("ExpiredObjectDeleteMarker=false must not expire")
	}
	if ruleDays.ShouldExpireDeleteMarker(true, false) {
		t.Fatal("Days expiration rule must not expire delete marker via ShouldExpireDeleteMarker")
	}
	if ruleDisabled.ShouldExpireDeleteMarker(true, false) {
		t.Fatal("Disabled rule must not expire delete marker")
	}
	if ruleWithTag.ShouldExpireDeleteMarker(true, false) {
		t.Fatal("Rule with tag constraints must not expire delete marker")
	}
}

func TestNoncurrentVersionsToExpire(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)

	// Newest-first noncurrent versions for a single key.
	versions := []lifecycle.VersionRef{
		{Key: "k", VersionID: "v4", NoncurrentSince: now.Add(-2 * 24 * time.Hour)},  // 2d old
		{Key: "k", VersionID: "v3", NoncurrentSince: now.Add(-10 * 24 * time.Hour)}, // 10d old
		{Key: "k", VersionID: "v2", NoncurrentSince: now.Add(-15 * 24 * time.Hour)}, // 15d old
		{Key: "k", VersionID: "v1", NoncurrentSince: now.Add(-30 * 24 * time.Hour)}, // 30d old
		{Key: "k", VersionID: "v0", NoncurrentSince: time.Time{}},                   // zero timestamp -> never expire
	}

	// NoncurrentDays=7, no NewerNoncurrentVersions -> expires v3, v2, v1 (skips v4 and zero v0).
	ruleNoRetain := lifecycle.Rule{
		Status:                      lifecycle.StatusEnabled,
		NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7},
	}
	got := ruleNoRetain.NoncurrentVersionsToExpire(versions, now)
	want := []lifecycle.VersionRef{versions[1], versions[2], versions[3]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("no-retain expired = %+v, want %+v", got, want)
	}

	// NoncurrentDays=7, NewerNoncurrentVersions=2 -> retains v4 & v3, expires v2 & v1.
	ruleRetain2 := lifecycle.Rule{
		Status: lifecycle.StatusEnabled,
		NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
			NoncurrentDays:          7,
			NewerNoncurrentVersions: intPtr(2),
		},
	}
	got = ruleRetain2.NoncurrentVersionsToExpire(versions, now)
	want = []lifecycle.VersionRef{versions[2], versions[3]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("retain-2 expired = %+v, want %+v", got, want)
	}

	// NewerNoncurrentVersions >= len(versions) -> nothing expires.
	ruleRetain10 := lifecycle.Rule{
		Status: lifecycle.StatusEnabled,
		NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
			NoncurrentDays:          1,
			NewerNoncurrentVersions: intPtr(10),
		},
	}
	if got := ruleRetain10.NoncurrentVersionsToExpire(versions, now); len(got) != 0 {
		t.Fatalf("retain-10 expired = %+v, want empty", got)
	}

	// Disabled rule -> nothing expires.
	ruleDisabled := lifecycle.Rule{
		Status:                      lifecycle.StatusDisabled,
		NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1},
	}
	if got := ruleDisabled.NoncurrentVersionsToExpire(versions, now); len(got) != 0 {
		t.Fatalf("disabled rule expired = %+v, want empty", got)
	}
}

func TestShouldAbortMultipart(t *testing.T) {
	t.Parallel()
	initiated := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)

	rule := lifecycle.Rule{
		Status:                         lifecycle.StatusEnabled,
		Filter:                         lifecycle.Filter{Prefix: "tmp/"},
		AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3},
	}
	ruleDisabled := lifecycle.Rule{
		Status:                         lifecycle.StatusDisabled,
		AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3},
	}
	ruleWithTag := lifecycle.Rule{
		Status:                         lifecycle.StatusEnabled,
		Filter:                         lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}},
		AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3},
	}

	if rule.ShouldAbortMultipart(initiated, initiated.Add(3*24*time.Hour-time.Second)) {
		t.Fatal("ShouldAbortMultipart returned true before 3d boundary")
	}
	if !rule.ShouldAbortMultipart(initiated, initiated.Add(3*24*time.Hour)) {
		t.Fatal("ShouldAbortMultipart returned false at exact 3d boundary")
	}
	if ruleDisabled.ShouldAbortMultipart(initiated, initiated.Add(10*24*time.Hour)) {
		t.Fatal("Disabled rule must not abort multipart upload")
	}
	if ruleWithTag.ShouldAbortMultipart(initiated, initiated.Add(10*24*time.Hour)) {
		t.Fatal("Rule with tag filter must not abort multipart upload")
	}
}
