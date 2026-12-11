package lifecycle_test

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/lifecycle"
)

func TestRuleMatchesObjectAndMultipart(t *testing.T) {
	t.Parallel()
	gt100, lt500, gt0 := int64(100), int64(500), int64(0)

	objCases := []struct {
		name string
		rule lifecycle.Rule
		key  string
		size int64
		tags map[string]string
		want bool
	}{
		{"empty filter", lifecycle.Rule{Status: lifecycle.StatusEnabled}, "any/key", 0, nil, true},
		{"disabled", lifecycle.Rule{Status: lifecycle.StatusDisabled}, "any/key", 10, nil, false},
		{"prefix match", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "logs/"}}, "logs/a", 0, nil, true},
		{"prefix mismatch", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "logs/"}}, "other/a", 0, nil, false},
		{"size GT equal fails", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: &gt100}}, "a", 100, nil, false},
		{"size GT +1 passes", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: &gt100}}, "a", 101, nil, true},
		{"size LT equal fails", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeLessThan: &lt500}}, "a", 500, nil, false},
		{"size LT -1 passes", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeLessThan: &lt500}}, "a", 499, nil, true},
		{"empty tag value requires key presence", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "flag", Value: ""}}}}, "a", 0, map[string]string{"other": "1"}, false},
		{"combined prefix tags size matches", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "logs/", Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}, {Key: "empty", Value: ""}}, ObjectSizeGreaterThan: &gt100, ObjectSizeLessThan: &lt500}}, "logs/a", 250, map[string]string{"env": "prod", "empty": "", "extra": "x"}, true},
		{"nil tags fails tag filter", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}}}}, "a", 0, nil, false},
	}
	for _, tc := range objCases {
		if got := tc.rule.MatchesObject(tc.key, tc.size, tc.tags); got != tc.want {
			t.Errorf("%s: MatchesObject = %v, want %v", tc.name, got, tc.want)
		}
	}

	mpCases := []struct {
		name string
		rule lifecycle.Rule
		key  string
		want bool
	}{
		{"prefix match", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "uploads/"}}, "uploads/part", true},
		{"disabled", lifecycle.Rule{Status: lifecycle.StatusDisabled, Filter: lifecycle.Filter{Prefix: "uploads/"}}, "uploads/part", false},
		{"tag filter rejected", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}}}, "uploads/part", false},
		{"size filter rejected", lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: &gt0}}, "uploads/part", false},
	}
	for _, tc := range mpCases {
		if got := tc.rule.MatchesMultipart(tc.key); got != tc.want {
			t.Errorf("%s: MatchesMultipart = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestShouldExpireCurrent(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, 6, 1, 14, 30, 0, 500_000_000, time.UTC)
	exact7d := created.Add(7 * 24 * time.Hour)
	expDate := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

	ruleDays := lifecycle.Rule{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(7)}}
	ruleDate := lifecycle.Rule{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Date: &expDate}}
	ruleHuge := lifecycle.Rule{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(math.MaxInt32)}}
	ruleEODM := lifecycle.Rule{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)}}

	cases := []struct {
		name    string
		rule    lifecycle.Rule
		created time.Time
		now     time.Time
		want    bool
	}{
		{"1ns before 7d", ruleDays, created, exact7d.Add(-time.Nanosecond), false},
		{"exact 7d", ruleDays, created, exact7d, true},
		{"non-UTC equivalent now", ruleDays, created, exact7d.In(time.FixedZone("UTC+5", 5*3600)), true},
		{"now < createdAt", ruleDays, created, created.Add(-time.Hour), false},
		{"zero createdAt", ruleDays, time.Time{}, exact7d, false},
		{"zero now", ruleDays, created, time.Time{}, false},
		{"MaxInt32 Days overflow guard", ruleHuge, created, created.Add(365 * 24 * time.Hour), false},
		{"Date 1ns before", ruleDate, created, expDate.Add(-time.Nanosecond), false},
		{"Date exact", ruleDate, created, expDate, true},
		{"EODM never expires live object", ruleEODM, created, exact7d, false},
	}
	for _, tc := range cases {
		if got := tc.rule.ShouldExpireCurrent(tc.created, tc.now); got != tc.want {
			t.Errorf("%s: ShouldExpireCurrent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestShouldExpireDeleteMarkerAndAbortMultipart(t *testing.T) {
	t.Parallel()
	ruleEODM := lifecycle.Rule{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)}}
	ruleEODMFalse := lifecycle.Rule{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(false)}}
	ruleEODMTag := lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}}, Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)}}

	if !ruleEODM.ShouldExpireDeleteMarker(true, false) || ruleEODM.ShouldExpireDeleteMarker(true, true) ||
		ruleEODM.ShouldExpireDeleteMarker(false, false) || ruleEODMFalse.ShouldExpireDeleteMarker(true, false) ||
		ruleEODMTag.ShouldExpireDeleteMarker(true, false) {
		t.Fatal("ShouldExpireDeleteMarker boundary mismatch")
	}

	initAt := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	mpRule := lifecycle.Rule{Status: lifecycle.StatusEnabled, AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3}}
	mpTagRule := lifecycle.Rule{Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}}, AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3}}
	if mpRule.ShouldAbortMultipart(initAt, initAt.Add(3*24*time.Hour-time.Second)) ||
		!mpRule.ShouldAbortMultipart(initAt, initAt.Add(3*24*time.Hour)) ||
		mpTagRule.ShouldAbortMultipart(initAt, initAt.Add(10*24*time.Hour)) {
		t.Fatal("ShouldAbortMultipart boundary mismatch")
	}
}

func TestNoncurrentVersionsToExpire(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	versions := []lifecycle.VersionRef{
		{Key: "k", VersionID: "v4", NoncurrentSince: now.Add(-2 * 24 * time.Hour)},
		{Key: "k", VersionID: "v3", NoncurrentSince: now.Add(-10 * 24 * time.Hour)},
		{Key: "k", VersionID: "v2", NoncurrentSince: now.Add(-15 * 24 * time.Hour)},
		{Key: "k", VersionID: "v1", NoncurrentSince: now.Add(-30 * 24 * time.Hour)},
		{Key: "k", VersionID: "v0", NoncurrentSince: time.Time{}}, // zero NoncurrentSince never expires
	}

	ruleNoRetain := lifecycle.Rule{Status: lifecycle.StatusEnabled, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7}}
	if got := ruleNoRetain.NoncurrentVersionsToExpire(versions, now); !reflect.DeepEqual(got, versions[1:4]) {
		t.Fatalf("no-retain = %+v, want %+v", got, versions[1:4])
	}

	ruleRetain2 := lifecycle.Rule{Status: lifecycle.StatusEnabled, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7, NewerNoncurrentVersions: intPtr(2)}}
	if got := ruleRetain2.NoncurrentVersionsToExpire(versions, now); !reflect.DeepEqual(got, versions[2:4]) {
		t.Fatalf("retain-2 = %+v, want %+v", got, versions[2:4])
	}

	ruleRetain10 := lifecycle.Rule{Status: lifecycle.StatusEnabled, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1, NewerNoncurrentVersions: intPtr(10)}}
	if got := ruleRetain10.NoncurrentVersionsToExpire(versions, now); len(got) != 0 {
		t.Fatalf("retain-10 = %+v, want empty", got)
	}
}
