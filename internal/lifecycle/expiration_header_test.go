package lifecycle_test

import (
	"errors"
	"testing"
	"time"

	"github.com/bgalush/snowys3/internal/lifecycle"
)

func mustEncodeLC(t *testing.T, cfg lifecycle.Configuration) string {
	t.Helper()
	raw, err := lifecycle.EncodeConfigurationJSON(cfg)
	if err != nil {
		t.Fatalf("EncodeConfigurationJSON: %v", err)
	}
	return raw
}

func TestExpectedExpirationTime(t *testing.T) {
	t.Parallel()
	est := time.FixedZone("EST", -5*3600)

	cases := []struct {
		name    string
		lastMod time.Time
		days    int
		want    time.Time
	}{
		{"midday utc 1d", time.Date(2026, 12, 8, 14, 30, 45, 123, time.UTC), 1, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)},
		{"aws docs jan 15 + 3d", time.Date(2014, 1, 15, 10, 30, 0, 0, time.UTC), 3, time.Date(2014, 1, 19, 0, 0, 0, 0, time.UTC)},
		{"exact utc midnight rounds next day", time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), 1, time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)},
		{"non-utc converts to utc first", time.Date(2026, 12, 8, 22, 0, 0, 0, est), 2, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)},
		{"leap year rollover", time.Date(2024, 2, 28, 12, 0, 0, 0, time.UTC), 1, time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)},
		{"zero days", time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC), 0, time.Time{}},
		{"zero lastMod", time.Time{}, 5, time.Time{}},
	}
	for _, tc := range cases {
		if got := lifecycle.ExpectedExpirationTime(tc.lastMod, tc.days); !got.Equal(tc.want) {
			t.Errorf("%s: ExpectedExpirationTime = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFormatExpirationHeaderEscapesRuleID(t *testing.T) {
	t.Parallel()
	exp := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	const prefix = `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="`

	for ruleID, wantID := range map[string]string{
		"rule1":                    "rule1",
		"expire-logs_v2.0":         "expire-logs_v2.0",
		"my rule with spaces":      "my%20rule%20with%20spaces",
		`quote"comma,eq=plus+pct%`: "quote%22comma%2Ceq%3Dplus%2Bpct%25",
		"line\r\nbreak":            "line%0D%0Abreak",
		"café":                     "caf%C3%A9",
	} {
		if got, want := lifecycle.FormatExpirationHeader(exp, ruleID), prefix+wantID+`"`; got != want {
			t.Errorf("FormatExpirationHeader(%q) = %q, want %q", ruleID, got, want)
		}
	}
}

func TestEvaluateExpirationHeaderLazyTagLookupAndErrors(t *testing.T) {
	t.Parallel()
	lastMod := time.Date(2026, 12, 8, 14, 30, 0, 0, time.UTC)

	// 1. Empty/whitespace config fast-path never invokes getTags.
	calls := 0
	countTags := func() (map[string]string, error) {
		calls++
		return map[string]string{"env": "prod", "tier": "hot"}, nil
	}
	for _, raw := range []string{"", "   \t\n"} {
		if got, err := lifecycle.EvaluateExpirationHeader(raw, "any/key", 50, lastMod, countTags); err != nil || got != "" {
			t.Fatalf("empty config (%q): got=%q err=%v", raw, got, err)
		}
	}
	if calls != 0 {
		t.Fatalf("getTags called %d times on empty config, want 0", calls)
	}

	// 2. Prefix mismatch skips getTags; 2 eligible tag rules invoke getTags exactly once.
	tagCfg := mustEncodeLC(t, cfgWith(
		lifecycle.Rule{ID: "tag-1", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "tmp/", Tags: []lifecycle.Tag{{Key: "env", Value: "staging"}}}, Expiration: &lifecycle.Expiration{Days: intPtr(5)}},
		lifecycle.Rule{ID: "tag-2", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "tmp/", Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}, {Key: "tier", Value: "hot"}}}, Expiration: &lifecycle.Expiration{Days: intPtr(2)}},
	))
	if got, err := lifecycle.EvaluateExpirationHeader(tagCfg, "keep/file.txt", 50, lastMod, countTags); err != nil || got != "" || calls != 0 {
		t.Fatalf("prefix mismatch: got=%q err=%v calls=%d", got, err, calls)
	}
	wantTag2 := `expiry-date="Fri, 11 Dec 2026 00:00:00 GMT", rule-id="tag-2"`
	if got, err := lifecycle.EvaluateExpirationHeader(tagCfg, "tmp/file.txt", 50, lastMod, countTags); err != nil || got != wantTag2 || calls != 1 {
		t.Fatalf("tag match: got=%q err=%v calls=%d", got, err, calls)
	}

	// 3. Earlier non-tag rule prunes later tag rule -> 0 getTags calls.
	calls = 0
	prunedCfg := mustEncodeLC(t, cfgWith(
		lifecycle.Rule{ID: "fast", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "tmp/"}, Expiration: &lifecycle.Expiration{Days: intPtr(1)}},
		lifecycle.Rule{ID: "slow-tag", Status: lifecycle.StatusEnabled, Filter: lifecycle.Filter{Prefix: "tmp/", Tags: []lifecycle.Tag{{Key: "env", Value: "prod"}}}, Expiration: &lifecycle.Expiration{Days: intPtr(5)}},
	))
	wantFast := `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="fast"`
	if got, err := lifecycle.EvaluateExpirationHeader(prunedCfg, "tmp/file.txt", 50, lastMod, countTags); err != nil || got != wantFast || calls != 0 {
		t.Fatalf("pruned tag lookup: got=%q err=%v calls=%d", got, err, calls)
	}

	// 4. Strict size bounds (10 < size < 20).
	sizeCfg := mustEncodeLC(t, cfgWith(lifecycle.Rule{
		ID: "size-band", Status: lifecycle.StatusEnabled,
		Filter:     lifecycle.Filter{Prefix: "data/", ObjectSizeGreaterThan: int64Ptr(10), ObjectSizeLessThan: int64Ptr(20)},
		Expiration: &lifecycle.Expiration{Days: intPtr(2)},
	}))
	wantBand := `expiry-date="Fri, 11 Dec 2026 00:00:00 GMT", rule-id="size-band"`
	for _, tc := range []struct {
		size int64
		want string
	}{{10, ""}, {11, wantBand}, {19, wantBand}, {20, ""}} {
		if got, err := lifecycle.EvaluateExpirationHeader(sizeCfg, "data/blob", tc.size, lastMod, nil); err != nil || got != tc.want {
			t.Errorf("size=%d got=%q err=%v want=%q", tc.size, got, err, tc.want)
		}
	}

	// 5. Propagates getTags error and malformed lifecycle JSON error.
	wantErr := errors.New("db unavailable")
	if _, err := lifecycle.EvaluateExpirationHeader(tagCfg, "tmp/a", 1, lastMod, func() (map[string]string, error) { return nil, wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("getTags err = %v, want %v", err, wantErr)
	}
	if _, err := lifecycle.EvaluateExpirationHeader("{not valid json", "a", 1, lastMod, nil); err == nil {
		t.Fatal("expected error for malformed lifecycle JSON")
	}
}
