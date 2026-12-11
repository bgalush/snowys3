package lifecycle_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/lifecycle"
	"github.com/google/uuid"
)

func intPtr(v int) *int              { return &v }
func int64Ptr(v int64) *int64        { return &v }
func boolPtr(v bool) *bool           { return &v }
func timePtr(t time.Time) *time.Time { u := t.UTC(); return &u }

func validRule(opts ...func(*lifecycle.Rule)) lifecycle.Rule {
	r := lifecycle.Rule{
		ID:         "r1",
		Status:     lifecycle.StatusEnabled,
		Expiration: &lifecycle.Expiration{Days: intPtr(1)},
	}
	for _, opt := range opts {
		opt(&r)
	}
	return r
}

func cfgWith(rules ...lifecycle.Rule) lifecycle.Configuration {
	return lifecycle.Configuration{Rules: rules}
}

func TestConfigurationNormalizeAndValidateHappyPaths(t *testing.T) {
	t.Parallel()
	midnight := time.Date(2027, 1, 15, 0, 0, 0, 0, time.FixedZone("UTC+0", 0))

	cfg := cfgWith(
		lifecycle.Rule{
			Status: lifecycle.StatusEnabled,
			Filter: lifecycle.Filter{
				Prefix:                "logs/",
				Tags:                  []lifecycle.Tag{{Key: "z-team", Value: "infra"}, {Key: "a-env", Value: "prod"}},
				ObjectSizeGreaterThan: int64Ptr(0),
				ObjectSizeLessThan:    int64Ptr(1024),
			},
			Expiration:                  &lifecycle.Expiration{Days: intPtr(30)},
			NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 14, NewerNoncurrentVersions: intPtr(3)},
		},
		lifecycle.Rule{
			ID:                             "expire-by-date",
			Status:                         lifecycle.StatusDisabled,
			Expiration:                     &lifecycle.Expiration{Date: &midnight},
			AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 7},
		},
		lifecycle.Rule{
			ID:         "cleanup-delete-markers",
			Status:     lifecycle.StatusEnabled,
			Filter:     lifecycle.Filter{Prefix: "tmp/"},
			Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
		},
	)

	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}
	if _, err := uuid.Parse(norm.Rules[0].ID); err != nil {
		t.Fatalf("generated rule ID %q invalid UUID: %v", norm.Rules[0].ID, err)
	}
	normAgain, err := cfg.NormalizeAndValidate()
	if err != nil || !reflect.DeepEqual(norm, normAgain) {
		t.Fatalf("NormalizeAndValidate not deterministic: err=%v", err)
	}
	if cfg.Rules[0].ID != "" || cfg.Rules[0].Filter.Tags[0].Key != "z-team" {
		t.Fatal("NormalizeAndValidate mutated caller input")
	}
	wantTags := []lifecycle.Tag{{Key: "a-env", Value: "prod"}, {Key: "z-team", Value: "infra"}}
	if !reflect.DeepEqual(norm.Rules[0].Filter.Tags, wantTags) || norm.Rules[1].Expiration.Date.Location() != time.UTC {
		t.Fatalf("normalization mismatch: tags=%+v loc=%v", norm.Rules[0].Filter.Tags, norm.Rules[1].Expiration.Date.Location())
	}
	if err := norm.Validate(); err != nil {
		t.Fatalf("Validate on normalized config: %v", err)
	}
	if !norm.HasActiveRules() || len(norm.EnabledRules()) != 2 || !norm.HasCurrentExpirationRules() ||
		!norm.HasDeleteMarkerExpirationRules() || !norm.HasNoncurrentRules() || norm.HasMultipartAbortRules() ||
		norm.Rules[0].Filter.PredicateCount() != 5 || !norm.Rules[1].Filter.IsEmpty() {
		t.Fatalf("helper predicates mismatch on %+v", norm)
	}
}

func TestGeneratedIDAvoidsCollisionWithExplicitID(t *testing.T) {
	t.Parallel()
	seedNorm, err := cfgWith(validRule(func(r *lifecycle.Rule) { r.ID = "" })).NormalizeAndValidate()
	if err != nil {
		t.Fatalf("seed NormalizeAndValidate: %v", err)
	}
	collidingID := seedNorm.Rules[0].ID

	norm, err := cfgWith(
		validRule(func(r *lifecycle.Rule) { r.ID = "" }),
		validRule(func(r *lifecycle.Rule) { r.ID = collidingID; r.Expiration = &lifecycle.Expiration{Days: intPtr(2)} }),
	).NormalizeAndValidate()
	if err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}
	if norm.Rules[0].ID == collidingID || norm.Rules[1].ID != collidingID {
		t.Fatalf("ID collision handling failed: r0=%q r1=%q", norm.Rules[0].ID, norm.Rules[1].ID)
	}
}

func TestConfigurationValidationErrors(t *testing.T) {
	t.Parallel()
	tooManyRules := make([]lifecycle.Rule, lifecycle.MaxRules+1)
	for i := range tooManyRules {
		tooManyRules[i] = validRule(func(r *lifecycle.Rule) { r.ID = fmt.Sprintf("r-%04d", i) })
	}

	nonMidnight := time.Date(2027, 1, 15, 0, 0, 1, 0, time.UTC)
	nonUTC := time.Date(2027, 1, 15, 0, 0, 0, 0, time.FixedZone("UTC+2", 2*3600))
	nonZeroNanos := time.Date(2027, 1, 15, 0, 0, 0, 1, time.UTC)

	cases := []struct {
		name   string
		cfg    lifecycle.Configuration
		target error
	}{
		{"empty rules", lifecycle.Configuration{}, lifecycle.ErrInvalidConfiguration},
		{"more than 1000 rules", lifecycle.Configuration{Rules: tooManyRules}, lifecycle.ErrInvalidArgument},
		{"duplicate rule ID", cfgWith(validRule(), validRule(func(r *lifecycle.Rule) { r.Status = lifecycle.StatusDisabled })), lifecycle.ErrInvalidArgument},
		{"rule ID > 255", cfgWith(validRule(func(r *lifecycle.Rule) { r.ID = strings.Repeat("a", lifecycle.MaxRuleIDLength+1) })), lifecycle.ErrInvalidArgument},
		{"rule ID NUL byte", cfgWith(validRule(func(r *lifecycle.Rule) { r.ID = "bad\x00id" })), lifecycle.ErrInvalidArgument},
		{"invalid status", cfgWith(validRule(func(r *lifecycle.Rule) { r.Status = "Active" })), lifecycle.ErrInvalidConfiguration},
		{"no actions", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration = nil })), lifecycle.ErrInvalidConfiguration},
		{"prefix > 1024", cfgWith(validRule(func(r *lifecycle.Rule) { r.Filter.Prefix = strings.Repeat("p", lifecycle.MaxPrefixLength+1) })), lifecycle.ErrInvalidArgument},
		{"duplicate tag keys", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.Tags = []lifecycle.Tag{{Key: "env", Value: "a"}, {Key: "env", Value: "b"}}
		})), lifecycle.ErrInvalidArgument},
		{"empty tag key", cfgWith(validRule(func(r *lifecycle.Rule) { r.Filter.Tags = []lifecycle.Tag{{Key: "", Value: "v"}} })), lifecycle.ErrInvalidTag},
		{"tag key > max", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.Tags = []lifecycle.Tag{{Key: strings.Repeat("k", lifecycle.MaxTagKeyLength+1), Value: "v"}}
		})), lifecycle.ErrInvalidTag},
		{"tag value > max", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.Tags = []lifecycle.Tag{{Key: "k", Value: strings.Repeat("v", lifecycle.MaxTagValueLength+1)}}
		})), lifecycle.ErrInvalidTag},
		{"tag control char", cfgWith(validRule(func(r *lifecycle.Rule) { r.Filter.Tags = []lifecycle.Tag{{Key: "k", Value: "bad\nval"}} })), lifecycle.ErrInvalidTag},
		{"negative SizeGT", cfgWith(validRule(func(r *lifecycle.Rule) { r.Filter.ObjectSizeGreaterThan = int64Ptr(-1) })), lifecycle.ErrInvalidArgument},
		{"zero SizeLT", cfgWith(validRule(func(r *lifecycle.Rule) { r.Filter.ObjectSizeLessThan = int64Ptr(0) })), lifecycle.ErrInvalidArgument},
		{"SizeGT == SizeLT", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.ObjectSizeGreaterThan = int64Ptr(100)
			r.Filter.ObjectSizeLessThan = int64Ptr(100)
		})), lifecycle.ErrInvalidArgument},
		{"SizeGT > SizeLT", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.ObjectSizeGreaterThan = int64Ptr(200)
			r.Filter.ObjectSizeLessThan = int64Ptr(100)
		})), lifecycle.ErrInvalidArgument},
		{"empty Expiration", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration = &lifecycle.Expiration{} })), lifecycle.ErrInvalidConfiguration},
		{"Days+Date mutually exclusive", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration.Date = timePtr(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) })), lifecycle.ErrInvalidConfiguration},
		{"EODM+Days mutually exclusive", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration.ExpiredObjectDeleteMarker = boolPtr(true) })), lifecycle.ErrInvalidConfiguration},
		{"Days zero", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration.Days = intPtr(0) })), lifecycle.ErrInvalidArgument},
		{"Date non-midnight", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration = &lifecycle.Expiration{Date: &nonMidnight} })), lifecycle.ErrInvalidArgument},
		{"Date non-UTC", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration = &lifecycle.Expiration{Date: &nonUTC} })), lifecycle.ErrInvalidArgument},
		{"Date non-zero nanos", cfgWith(validRule(func(r *lifecycle.Rule) { r.Expiration = &lifecycle.Expiration{Date: &nonZeroNanos} })), lifecycle.ErrInvalidArgument},
		{"EODM with tag filter", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.Tags = []lifecycle.Tag{{Key: "k", Value: "v"}}
			r.Expiration = &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)}
		})), lifecycle.ErrInvalidConfiguration},
		{"EODM with size filter", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Filter.ObjectSizeGreaterThan = int64Ptr(10)
			r.Expiration = &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(false)}
		})), lifecycle.ErrInvalidConfiguration},
		{"NoncurrentDays zero", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Expiration = nil
			r.NoncurrentVersionExpiration = &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 0}
		})), lifecycle.ErrInvalidArgument},
		{"NewerNoncurrentVersions zero", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Expiration = nil
			r.NoncurrentVersionExpiration = &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7, NewerNoncurrentVersions: intPtr(0)}
		})), lifecycle.ErrInvalidArgument},
		{"Abort Days zero", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Expiration = nil
			r.AbortIncompleteMultipartUpload = &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 0}
		})), lifecycle.ErrInvalidArgument},
		{"Abort with tag filter", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Expiration = nil
			r.Filter.Tags = []lifecycle.Tag{{Key: "k", Value: "v"}}
			r.AbortIncompleteMultipartUpload = &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 7}
		})), lifecycle.ErrInvalidConfiguration},
		{"Abort with size filter", cfgWith(validRule(func(r *lifecycle.Rule) {
			r.Expiration = nil
			r.Filter.ObjectSizeLessThan = int64Ptr(1024)
			r.AbortIncompleteMultipartUpload = &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 7}
		})), lifecycle.ErrInvalidConfiguration},
	}

	for _, tc := range cases {
		if _, err := tc.cfg.NormalizeAndValidate(); !errors.Is(err, tc.target) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.target)
		}
	}
}

func TestMaxRulesExactBoundary(t *testing.T) {
	t.Parallel()
	rules := make([]lifecycle.Rule, lifecycle.MaxRules)
	for i := range rules {
		rules[i] = validRule(func(r *lifecycle.Rule) { r.ID = fmt.Sprintf("rule-%04d", i) })
	}
	if _, err := (lifecycle.Configuration{Rules: rules}).NormalizeAndValidate(); err != nil {
		t.Fatalf("exactly %d rules failed validation: %v", lifecycle.MaxRules, err)
	}
}

func TestJSONRoundTripAndErrors(t *testing.T) {
	t.Parallel()
	date := time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)
	cfg := cfgWith(
		lifecycle.Rule{
			ID:     "rule-1",
			Status: lifecycle.StatusEnabled,
			Filter: lifecycle.Filter{
				Prefix: "data/", Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}},
				ObjectSizeGreaterThan: int64Ptr(100), ObjectSizeLessThan: int64Ptr(200),
			},
			Expiration:                  &lifecycle.Expiration{Date: &date},
			NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 10, NewerNoncurrentVersions: intPtr(2)},
		},
		lifecycle.Rule{
			ID:                             "rule-2",
			Status:                         lifecycle.StatusEnabled,
			Filter:                         lifecycle.Filter{Prefix: "uploads/"},
			AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3},
		},
	)

	encoded, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	decoded, err := lifecycle.DecodeConfigurationJSON(encoded)
	if err != nil || !reflect.DeepEqual(decoded, cfg) {
		t.Fatalf("JSON round-trip mismatch: err=%v got=%+v", err, decoded)
	}

	for _, raw := range []string{
		"", "   ", "{}", `{"rules":[]}`,
		`{"rules":[{"id":"r1","status":"Enabled","expiration":{"days":1}}],"unknown":true}`,
		`{"rules":[{"id":"r1","status":"Enabled","expiration":{"days":1}}]} trailing`,
		"{\xff}",
	} {
		if _, err := lifecycle.DecodeConfigurationJSON(raw); err == nil {
			t.Errorf("DecodeConfigurationJSON(%q) succeeded, want error", raw)
		}
	}
}
