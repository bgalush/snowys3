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
func timePtr(t time.Time) *time.Time { return &t }

func TestConfigurationNormalizeAndValidateHappyPaths(t *testing.T) {
	t.Parallel()
	midnight := time.Date(2027, 1, 15, 0, 0, 0, 0, time.FixedZone("UTC+0", 0))

	cfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				// Omitted ID -> deterministic UUID generated.
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Prefix: "logs/",
					Tags: []lifecycle.Tag{
						{Key: "z-team", Value: "infra"},
						{Key: "a-env", Value: "prod"},
					},
					ObjectSizeGreaterThan: int64Ptr(0),
					ObjectSizeLessThan:    int64Ptr(1024),
				},
				Expiration: &lifecycle.Expiration{Days: intPtr(30)},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
					NoncurrentDays:          14,
					NewerNoncurrentVersions: intPtr(3),
				},
			},
			{
				ID:     "expire-by-date",
				Status: lifecycle.StatusDisabled,
				Filter: lifecycle.Filter{},
				Expiration: &lifecycle.Expiration{
					Date: timePtr(midnight),
				},
				AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{
					DaysAfterInitiation: 7,
				},
			},
			{
				ID:     "cleanup-delete-markers",
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{Prefix: "tmp/"},
				Expiration: &lifecycle.Expiration{
					ExpiredObjectDeleteMarker: boolPtr(true),
				},
			},
		},
	}

	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("NormalizeAndValidate failed: %v", err)
	}

	// Deterministic UUID generated for omitted ID.
	if _, parseErr := uuid.Parse(norm.Rules[0].ID); parseErr != nil {
		t.Fatalf("generated rule ID %q is not a valid UUID: %v", norm.Rules[0].ID, parseErr)
	}
	// Repeating NormalizeAndValidate yields identical IDs.
	normAgain, err := cfg.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("second NormalizeAndValidate failed: %v", err)
	}
	if !reflect.DeepEqual(norm, normAgain) {
		t.Fatalf("NormalizeAndValidate not deterministic:\nfirst:  %+v\nsecond: %+v", norm, normAgain)
	}

	// Caller input must not be mutated (deep copy).
	if cfg.Rules[0].ID != "" {
		t.Fatalf("caller rule ID mutated to %q", cfg.Rules[0].ID)
	}
	if cfg.Rules[0].Filter.Tags[0].Key != "z-team" {
		t.Fatalf("caller filter tags mutated: %+v", cfg.Rules[0].Filter.Tags)
	}

	// Normalized tags are sorted lexicographically by Key.
	wantTags := []lifecycle.Tag{
		{Key: "a-env", Value: "prod"},
		{Key: "z-team", Value: "infra"},
	}
	if !reflect.DeepEqual(norm.Rules[0].Filter.Tags, wantTags) {
		t.Fatalf("normalized tags = %+v, want %+v", norm.Rules[0].Filter.Tags, wantTags)
	}

	// Date normalized to time.UTC.
	if norm.Rules[1].Expiration.Date.Location() != time.UTC {
		t.Fatalf("normalized Date location = %v, want UTC", norm.Rules[1].Expiration.Date.Location())
	}

	// Validate passes on normalized config.
	if err := norm.Validate(); err != nil {
		t.Fatalf("Validate on normalized config failed: %v", err)
	}

	// Helper predicates on Configuration & Filter.
	if !norm.HasActiveRules() || len(norm.EnabledRules()) != 2 {
		t.Fatalf("EnabledRules = %d, want 2", len(norm.EnabledRules()))
	}
	if !norm.HasCurrentExpirationRules() {
		t.Fatal("HasCurrentExpirationRules = false, want true")
	}
	if !norm.HasDeleteMarkerExpirationRules() {
		t.Fatal("HasDeleteMarkerExpirationRules = false, want true")
	}
	if !norm.HasNoncurrentRules() {
		t.Fatal("HasNoncurrentRules = false, want true")
	}
	if norm.HasMultipartAbortRules() {
		// Rule 1 is Disabled, so no enabled multipart abort rules.
		t.Fatal("HasMultipartAbortRules = true for disabled rule, want false")
	}
	if norm.Rules[0].Filter.PredicateCount() != 5 {
		t.Fatalf("PredicateCount = %d, want 5", norm.Rules[0].Filter.PredicateCount())
	}
	if !norm.Rules[1].Filter.IsEmpty() {
		t.Fatal("rule 1 filter should be empty")
	}
}

func TestGeneratedIDAvoidsCollisionWithExplicitID(t *testing.T) {
	t.Parallel()
	// Obtain what ID index 0 normally generates.
	seedCfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
		},
	}
	seedNorm, err := seedCfg.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("seed NormalizeAndValidate: %v", err)
	}
	collidingID := seedNorm.Rules[0].ID

	// Put that exact ID on rule 1 while leaving rule 0 empty.
	cfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
			{ID: collidingID, Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(2)}},
		},
	}
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		t.Fatalf("NormalizeAndValidate with colliding explicit ID: %v", err)
	}
	if norm.Rules[0].ID == norm.Rules[1].ID {
		t.Fatalf("generated ID collided with explicit ID %q", collidingID)
	}
	if norm.Rules[1].ID != collidingID {
		t.Fatalf("explicit ID changed from %q to %q", collidingID, norm.Rules[1].ID)
	}
}

func TestConfigurationValidationErrors(t *testing.T) {
	t.Parallel()
	tooManyRules := make([]lifecycle.Rule, lifecycle.MaxRules+1)
	for i := range tooManyRules {
		tooManyRules[i] = lifecycle.Rule{
			ID:         fmt.Sprintf("r-%04d", i),
			Status:     lifecycle.StatusEnabled,
			Expiration: &lifecycle.Expiration{Days: intPtr(1)},
		}
	}

	nonMidnight := time.Date(2027, 1, 15, 0, 0, 1, 0, time.UTC)
	nonUTC := time.Date(2027, 1, 15, 0, 0, 0, 0, time.FixedZone("UTC+2", 2*3600))
	nonZeroNanos := time.Date(2027, 1, 15, 0, 0, 0, 1, time.UTC)

	cases := []struct {
		name   string
		cfg    lifecycle.Configuration
		target error
	}{
		{
			name:   "empty rules",
			cfg:    lifecycle.Configuration{},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name:   "more than 1000 rules",
			cfg:    lifecycle.Configuration{Rules: tooManyRules},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "duplicate rule ID",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "dup", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
					{ID: "dup", Status: lifecycle.StatusDisabled, Expiration: &lifecycle.Expiration{Days: intPtr(2)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "rule ID exceeds 255 bytes",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: strings.Repeat("a", lifecycle.MaxRuleIDLength+1), Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "rule ID contains NUL byte",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "bad\x00id", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "invalid status",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: "Active", Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "no actions",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "prefix exceeds 1024 bytes",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: strings.Repeat("p", lifecycle.MaxPrefixLength+1)}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "duplicate filter tag keys",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "r1",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{
							Tags: []lifecycle.Tag{{Key: "env", Value: "a"}, {Key: "env", Value: "b"}},
						},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "empty filter tag key",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "r1",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "", Value: "v"}}},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidTag,
		},
		{
			name: "filter tag key too long",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "r1",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Tags: []lifecycle.Tag{{Key: strings.Repeat("k", lifecycle.MaxTagKeyLength+1), Value: "v"}}},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidTag,
		},
		{
			name: "filter tag value too long",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "r1",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: strings.Repeat("v", lifecycle.MaxTagValueLength+1)}}},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidTag,
		},
		{
			name: "filter tag control char",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "r1",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "bad\nval"}}},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidTag,
		},
		{
			name: "negative ObjectSizeGreaterThan",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeGreaterThan: int64Ptr(-1)}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "zero ObjectSizeLessThan",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{ObjectSizeLessThan: int64Ptr(0)}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "ObjectSizeGreaterThan equals ObjectSizeLessThan",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "r1",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{
							ObjectSizeGreaterThan: int64Ptr(100),
							ObjectSizeLessThan:    int64Ptr(100),
						},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "ObjectSizeGreaterThan greater than ObjectSizeLessThan",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "r1",
						Status: lifecycle.StatusEnabled,
						Filter: lifecycle.Filter{
							ObjectSizeGreaterThan: int64Ptr(200),
							ObjectSizeLessThan:    int64Ptr(100),
						},
						Expiration: &lifecycle.Expiration{Days: intPtr(1)},
					},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "empty Expiration",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{}},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "Expiration Days and Date mutually exclusive",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "r1",
						Status: lifecycle.StatusEnabled,
						Expiration: &lifecycle.Expiration{
							Days: intPtr(1),
							Date: timePtr(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)),
						},
					},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "Expiration ExpiredObjectDeleteMarker with Days",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:     "r1",
						Status: lifecycle.StatusEnabled,
						Expiration: &lifecycle.Expiration{
							Days:                      intPtr(1),
							ExpiredObjectDeleteMarker: boolPtr(true),
						},
					},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "Expiration Days zero",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Days: intPtr(0)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "Expiration Date non-midnight",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Date: timePtr(nonMidnight)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "Expiration Date non-UTC timezone",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Date: timePtr(nonUTC)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "Expiration Date non-zero nanoseconds",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, Expiration: &lifecycle.Expiration{Date: timePtr(nonZeroNanos)}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "ExpiredObjectDeleteMarker with tag filter",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "r1",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}},
						Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
					},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "ExpiredObjectDeleteMarker with size filter",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:         "r1",
						Status:     lifecycle.StatusEnabled,
						Filter:     lifecycle.Filter{ObjectSizeGreaterThan: int64Ptr(10)},
						Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: boolPtr(false)},
					},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "NoncurrentDays zero",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 0}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "NewerNoncurrentVersions zero",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:                          "r1",
						Status:                      lifecycle.StatusEnabled,
						NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 7, NewerNoncurrentVersions: intPtr(0)},
					},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "AbortIncompleteMultipartUpload DaysAfterInitiation zero",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{ID: "r1", Status: lifecycle.StatusEnabled, AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 0}},
				},
			},
			target: lifecycle.ErrInvalidArgument,
		},
		{
			name: "AbortIncompleteMultipartUpload with tag filter",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:                             "r1",
						Status:                         lifecycle.StatusEnabled,
						Filter:                         lifecycle.Filter{Tags: []lifecycle.Tag{{Key: "k", Value: "v"}}},
						AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 7},
					},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
		{
			name: "AbortIncompleteMultipartUpload with size filter",
			cfg: lifecycle.Configuration{
				Rules: []lifecycle.Rule{
					{
						ID:                             "r1",
						Status:                         lifecycle.StatusEnabled,
						Filter:                         lifecycle.Filter{ObjectSizeLessThan: int64Ptr(1024)},
						AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 7},
					},
				},
			},
			target: lifecycle.ErrInvalidConfiguration,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.cfg.NormalizeAndValidate()
			if err == nil {
				t.Fatalf("NormalizeAndValidate succeeded, want error matching %v", tc.target)
			}
			if !errors.Is(err, tc.target) {
				t.Fatalf("NormalizeAndValidate error = %v, want %v", err, tc.target)
			}
		})
	}
}

func TestMaxRulesExactBoundary(t *testing.T) {
	t.Parallel()
	rules := make([]lifecycle.Rule, lifecycle.MaxRules)
	for i := range rules {
		rules[i] = lifecycle.Rule{
			ID:         fmt.Sprintf("rule-%04d", i),
			Status:     lifecycle.StatusEnabled,
			Expiration: &lifecycle.Expiration{Days: intPtr(1)},
		}
	}
	if _, err := (lifecycle.Configuration{Rules: rules}).NormalizeAndValidate(); err != nil {
		t.Fatalf("exactly %d rules failed validation: %v", lifecycle.MaxRules, err)
	}
}

func TestJSONRoundTripAndErrors(t *testing.T) {
	t.Parallel()
	date := time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)
	cfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:     "rule-1",
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Prefix:                "data/",
					Tags:                  []lifecycle.Tag{{Key: "env", Value: "prod"}},
					ObjectSizeGreaterThan: int64Ptr(100),
					ObjectSizeLessThan:    int64Ptr(200),
				},
				Expiration: &lifecycle.Expiration{Date: &date},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
					NoncurrentDays:          10,
					NewerNoncurrentVersions: intPtr(2),
				},
			},
			{
				ID:                             "rule-2",
				Status:                         lifecycle.StatusEnabled,
				Filter:                         lifecycle.Filter{Prefix: "uploads/"},
				AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 3},
			},
		},
	}

	encoded, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	decoded, err := lifecycle.DecodeConfigurationJSON(encoded)
	if err != nil {
		t.Fatalf("DecodeConfigurationJSON: %v", err)
	}
	if !reflect.DeepEqual(decoded, cfg) {
		t.Fatalf("JSON round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, cfg)
	}

	// Invalid JSON payloads.
	invalidJSONs := []string{
		"",
		"   ",
		"{}",
		`{"rules":[]}`,
		`{"rules":[{"id":"r1","status":"Enabled","expiration":{"days":1}}],"unknown":true}`,
		`{"rules":[{"id":"r1","status":"Enabled","expiration":{"days":1}}]} trailing`,
		"{\xff}",
	}
	for _, raw := range invalidJSONs {
		if _, err := lifecycle.DecodeConfigurationJSON(raw); err == nil {
			t.Fatalf("DecodeConfigurationJSON(%q) succeeded, want error", raw)
		}
	}
}
