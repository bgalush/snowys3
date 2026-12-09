package lifecycle

import (
	"errors"
	"testing"
	"time"
)

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }
func boolPtr(v bool) *bool    { return &v }
func timePtr(v time.Time) *time.Time {
	u := v.UTC()
	return &u
}

func mustEncodeConfig(t *testing.T, cfg Configuration) string {
	t.Helper()
	raw, err := EncodeConfigurationJSON(cfg)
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
		{
			name:    "midday utc 1 day rounds to next day midnight utc",
			lastMod: time.Date(2026, 12, 8, 14, 30, 45, 123, time.UTC),
			days:    1,
			want:    time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "aws docs example jan 15 10:30 + 3 days -> jan 19 midnight",
			lastMod: time.Date(2014, 1, 15, 10, 30, 0, 0, time.UTC),
			days:    3,
			want:    time.Date(2014, 1, 19, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "exact utc midnight still rounds to next day midnight utc",
			lastMod: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
			days:    1,
			want:    time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "non-utc timezone converts to utc before calendar day truncation",
			lastMod: time.Date(2026, 12, 8, 22, 0, 0, 0, est), // 2026-12-09T03:00:00Z
			days:    2,
			want:    time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "leap year rollover",
			lastMod: time.Date(2024, 2, 28, 12, 0, 0, 0, time.UTC),
			days:    1,
			want:    time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "zero days returns zero time",
			lastMod: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
			days:    0,
			want:    time.Time{},
		},
		{
			name:    "zero lastMod returns zero time",
			lastMod: time.Time{},
			days:    5,
			want:    time.Time{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExpectedExpirationTime(tc.lastMod, tc.days)
			if !got.Equal(tc.want) {
				t.Fatalf("ExpectedExpirationTime(%v, %d) = %v, want %v", tc.lastMod, tc.days, got, tc.want)
			}
		})
	}
}

func TestFormatExpirationHeaderEscapesRuleID(t *testing.T) {
	t.Parallel()
	exp := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		ruleID string
		want   string
	}{
		{
			ruleID: "rule1",
			want:   `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="rule1"`,
		},
		{
			ruleID: "expire-logs_v2.0",
			want:   `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="expire-logs_v2.0"`,
		},
		{
			ruleID: "my rule with spaces",
			want:   `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="my%20rule%20with%20spaces"`,
		},
		{
			ruleID: `quote"comma,eq=plus+pct%`,
			want:   `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="quote%22comma%2Ceq%3Dplus%2Bpct%25"`,
		},
		{
			ruleID: "line\r\nbreak",
			want:   `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="line%0D%0Abreak"`,
		},
		{
			ruleID: "café",
			want:   `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="caf%C3%A9"`,
		},
	}

	for _, tc := range cases {
		if got := FormatExpirationHeader(exp, tc.ruleID); got != tc.want {
			t.Errorf("FormatExpirationHeader(%q) = %q, want %q", tc.ruleID, got, tc.want)
		}
	}
}

func TestEvaluateExpirationHeaderEmptyConfigFastPath(t *testing.T) {
	t.Parallel()
	called := 0
	getTags := func() (map[string]string, error) {
		called++
		return nil, errors.New("should not be called")
	}

	for _, raw := range []string{"", "   \t\n"} {
		got, err := EvaluateExpirationHeader(raw, "any/key", 123, time.Now(), getTags)
		if err != nil {
			t.Fatalf("EvaluateExpirationHeader(%q) err = %v, want nil", raw, err)
		}
		if got != "" {
			t.Fatalf("EvaluateExpirationHeader(%q) = %q, want empty", raw, got)
		}
	}
	if called != 0 {
		t.Fatalf("getTags called %d times on empty config, want 0", called)
	}
}

func TestEvaluateExpirationHeaderRulesAndFilters(t *testing.T) {
	t.Parallel()
	lastMod := time.Date(2026, 12, 8, 14, 30, 0, 0, time.UTC)

	t.Run("ignores disabled, noncurrent, delete-marker, and abort-multipart rules", func(t *testing.T) {
		raw := mustEncodeConfig(t, Configuration{
			Rules: []Rule{
				{
					ID:         "disabled",
					Status:     StatusDisabled,
					Expiration: &Expiration{Days: intPtr(1)},
				},
				{
					ID:         "eodm-only",
					Status:     StatusEnabled,
					Expiration: &Expiration{ExpiredObjectDeleteMarker: boolPtr(true)},
				},
				{
					ID:                          "noncurrent-only",
					Status:                      StatusEnabled,
					NoncurrentVersionExpiration: &NoncurrentVersionExpiration{NoncurrentDays: 1},
				},
				{
					ID:                             "abort-only",
					Status:                         StatusEnabled,
					AbortIncompleteMultipartUpload: &AbortIncompleteMultipartUpload{DaysAfterInitiation: 1},
				},
			},
		})
		called := 0
		got, err := EvaluateExpirationHeader(raw, "logs/a.txt", 100, lastMod, func() (map[string]string, error) {
			called++
			return map[string]string{"env": "prod"}, nil
		})
		if err != nil {
			t.Fatalf("EvaluateExpirationHeader: %v", err)
		}
		if got != "" {
			t.Fatalf("got %q, want empty", got)
		}
		if called != 0 {
			t.Fatalf("getTags called %d times, want 0", called)
		}
	})

	t.Run("picks earliest matching rule across Days and Date with deterministic tie-breaking", func(t *testing.T) {
		dateExp := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
		raw := mustEncodeConfig(t, Configuration{
			Rules: []Rule{
				{
					ID:         "ten-days",
					Status:     StatusEnabled,
					Filter:     Filter{Prefix: "logs/"},
					Expiration: &Expiration{Days: intPtr(10)}, // 2026-12-19
				},
				{
					ID:         "date-rule-first",
					Status:     StatusEnabled,
					Filter:     Filter{Prefix: "logs/"},
					Expiration: &Expiration{Date: timePtr(dateExp)}, // 2026-12-12
				},
				{
					ID:         "date-rule-tie",
					Status:     StatusEnabled,
					Filter:     Filter{Prefix: "logs/"},
					Expiration: &Expiration{Days: intPtr(3)}, // 2026-12-12 (tie with date-rule-first)
				},
				{
					ID:         "unmatched-earlier",
					Status:     StatusEnabled,
					Filter:     Filter{Prefix: "other/"},
					Expiration: &Expiration{Days: intPtr(1)}, // 2026-12-10, wrong prefix
				},
			},
		})
		got, err := EvaluateExpirationHeader(raw, "logs/app.log", 100, lastMod, nil)
		if err != nil {
			t.Fatalf("EvaluateExpirationHeader: %v", err)
		}
		want := `expiry-date="Sat, 12 Dec 2026 00:00:00 GMT", rule-id="date-rule-first"`
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("size bounds are strictly greater and strictly less", func(t *testing.T) {
		raw := mustEncodeConfig(t, Configuration{
			Rules: []Rule{
				{
					ID:     "size-band",
					Status: StatusEnabled,
					Filter: Filter{
						Prefix:                "data/",
						ObjectSizeGreaterThan: int64Ptr(10),
						ObjectSizeLessThan:    int64Ptr(20),
					},
					Expiration: &Expiration{Days: intPtr(2)},
				},
			},
		})
		want := `expiry-date="Fri, 11 Dec 2026 00:00:00 GMT", rule-id="size-band"`
		for _, tc := range []struct {
			size int64
			want string
		}{
			{size: 10, want: ""},
			{size: 11, want: want},
			{size: 19, want: want},
			{size: 20, want: ""},
		} {
			got, err := EvaluateExpirationHeader(raw, "data/blob", tc.size, lastMod, nil)
			if err != nil {
				t.Fatalf("size=%d err=%v", tc.size, err)
			}
			if got != tc.want {
				t.Errorf("size=%d got %q, want %q", tc.size, got, tc.want)
			}
		}
	})

	t.Run("lazy tag lookup called at most once and skipped when prefix/size or earlier rule prunes", func(t *testing.T) {
		raw := mustEncodeConfig(t, Configuration{
			Rules: []Rule{
				{
					ID:     "tag-rule-1",
					Status: StatusEnabled,
					Filter: Filter{
						Prefix: "tmp/",
						Tags:   []Tag{{Key: "env", Value: "staging"}},
					},
					Expiration: &Expiration{Days: intPtr(5)},
				},
				{
					ID:     "tag-rule-2",
					Status: StatusEnabled,
					Filter: Filter{
						Prefix: "tmp/",
						Tags:   []Tag{{Key: "env", Value: "prod"}, {Key: "tier", Value: "hot"}},
					},
					Expiration: &Expiration{Days: intPtr(2)},
				},
			},
		})

		// Prefix mismatch -> getTags NOT called.
		calls := 0
		got, err := EvaluateExpirationHeader(raw, "keep/file.txt", 50, lastMod, func() (map[string]string, error) {
			calls++
			return map[string]string{"env": "prod", "tier": "hot"}, nil
		})
		if err != nil || got != "" || calls != 0 {
			t.Fatalf("prefix mismatch: got=%q err=%v calls=%d, want empty/nil/0", got, err, calls)
		}

		// Both tag rules eligible -> getTags called exactly once; rule 2 wins.
		calls = 0
		got, err = EvaluateExpirationHeader(raw, "tmp/file.txt", 50, lastMod, func() (map[string]string, error) {
			calls++
			return map[string]string{"env": "prod", "tier": "hot"}, nil
		})
		want := `expiry-date="Fri, 11 Dec 2026 00:00:00 GMT", rule-id="tag-rule-2"`
		if err != nil || got != want || calls != 1 {
			t.Fatalf("tag match: got=%q err=%v calls=%d, want %q/nil/1", got, err, calls, want)
		}

		// Earlier non-tag rule beats later tag rule -> getTags NOT called at all.
		rawPruned := mustEncodeConfig(t, Configuration{
			Rules: []Rule{
				{
					ID:         "fast-prefix",
					Status:     StatusEnabled,
					Filter:     Filter{Prefix: "tmp/"},
					Expiration: &Expiration{Days: intPtr(1)},
				},
				{
					ID:     "slower-tagged",
					Status: StatusEnabled,
					Filter: Filter{
						Prefix: "tmp/",
						Tags:   []Tag{{Key: "env", Value: "prod"}},
					},
					Expiration: &Expiration{Days: intPtr(5)},
				},
			},
		})
		calls = 0
		got, err = EvaluateExpirationHeader(rawPruned, "tmp/file.txt", 50, lastMod, func() (map[string]string, error) {
			calls++
			return map[string]string{"env": "prod"}, nil
		})
		wantFast := `expiry-date="Thu, 10 Dec 2026 00:00:00 GMT", rule-id="fast-prefix"`
		if err != nil || got != wantFast || calls != 0 {
			t.Fatalf("pruned tag lookup: got=%q err=%v calls=%d, want %q/nil/0", got, err, calls, wantFast)
		}
	})

	t.Run("propagates getTags error and invalid lifecycle JSON error", func(t *testing.T) {
		raw := mustEncodeConfig(t, Configuration{
			Rules: []Rule{
				{
					ID:         "tag-err",
					Status:     StatusEnabled,
					Filter:     Filter{Tags: []Tag{{Key: "k", Value: "v"}}},
					Expiration: &Expiration{Days: intPtr(1)},
				},
			},
		})
		wantErr := errors.New("db unavailable")
		if _, err := EvaluateExpirationHeader(raw, "a.txt", 1, lastMod, func() (map[string]string, error) {
			return nil, wantErr
		}); !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}

		if _, err := EvaluateExpirationHeader("{not valid json", "a.txt", 1, lastMod, nil); err == nil {
			t.Fatal("expected error for malformed lifecycle JSON")
		}
	})
}
