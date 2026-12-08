package lifecycle

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ExpectedExpirationTime computes the AWS S3 midnight-UTC expiration timestamp
// for a current object version with the given lastModified timestamp and positive
// Expiration.Days value.
//
// Per AWS S3 Lifecycle semantics (matching Ceph RGW and MinIO), S3 adds Days to
// the object timestamp and rounds up to the next day's midnight UTC:
//
//	floor_utc_midnight(lastModified) + (days + 1) calendar days
//
// Returns the zero time when days <= 0 or lastModified is zero.
func ExpectedExpirationTime(lastModified time.Time, days int) time.Time {
	if days <= 0 || lastModified.IsZero() {
		return time.Time{}
	}
	u := lastModified.UTC()
	midnight := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	return midnight.AddDate(0, 0, days+1)
}

// FormatExpirationHeader formats an AWS S3 x-amz-expiration response header value:
//
//	expiry-date="Mon, 02 Jan 2006 00:00:00 GMT", rule-id="<url-encoded-rule-id>"
//
// The rule-id value is RFC 3986 percent-encoded (spaces as %20, quotes/control
// characters/non-ASCII percent-encoded) to match AWS S3 and prevent header injection.
func FormatExpirationHeader(expiry time.Time, ruleID string) string {
	return fmt.Sprintf(`expiry-date="%s", rule-id="%s"`, expiry.UTC().Format(http.TimeFormat), encodeExpirationRuleID(ruleID))
}

func encodeExpirationRuleID(ruleID string) string {
	return strings.ReplaceAll(url.QueryEscape(ruleID), "+", "%20")
}

// EvaluateExpirationHeader parses rawConfig (stored canonical buckets.lifecycle_json)
// and computes the AWS S3 x-amz-expiration response header value for a current,
// non-delete-marker object with the given key, byte size, and lastModified timestamp.
//
// Fast paths and guarantees:
//   - Returns ("", nil) immediately without JSON decoding or calling getTags when
//     rawConfig is empty or whitespace-only.
//   - Considers only Enabled rules with a current-object Expiration action
//     (Days > 0 or non-zero Date); ignores Disabled rules, ExpiredObjectDeleteMarker-only
//     rules, NoncurrentVersionExpiration-only rules, and AbortIncompleteMultipartUpload-only rules.
//   - Calls getTags lazily at most once, ONLY when an enabled Expiration rule has tag
//     filters, passes prefix and size checks, and could produce an earlier expiry than
//     any rule already matched.
//   - When multiple rules match, selects the earliest expiry timestamp (tie-breaking
//     deterministically in configuration rule order).
func EvaluateExpirationHeader(
	rawConfig string,
	key string,
	size int64,
	lastModified time.Time,
	getTags func() (map[string]string, error),
) (string, error) {
	if rawConfig == "" || strings.TrimSpace(rawConfig) == "" {
		return "", nil
	}
	cfg, err := DecodeConfigurationJSON(rawConfig)
	if err != nil {
		return "", err
	}
	return cfg.EvaluateExpirationHeader(key, size, lastModified, getTags)
}

// EvaluateExpirationHeader computes the AWS S3 x-amz-expiration response header value
// for a current, non-delete-marker object against c. See EvaluateExpirationHeader for
// full evaluation, lazy tag loading, and tie-breaking semantics.
func (c Configuration) EvaluateExpirationHeader(
	key string,
	size int64,
	lastModified time.Time,
	getTags func() (map[string]string, error),
) (string, error) {
	var (
		matched    bool
		bestExpiry time.Time
		bestRuleID string
		tagsLoaded bool
		tags       map[string]string
	)

	for _, r := range c.Rules {
		if !r.IsEnabled() || r.Expiration == nil {
			continue
		}

		candidate, ok := ruleCurrentExpirationTime(r.Expiration, lastModified)
		if !ok {
			continue
		}

		// Strictly earlier expiry wins; ties keep the first matching rule in config order.
		// Prune before checking filters/tags so later-expiring tag-filtered rules never
		// trigger unnecessary tag lookups.
		if matched && !candidate.Before(bestExpiry) {
			continue
		}

		if !r.Filter.matchesKeyAndSize(key, size) {
			continue
		}

		if r.Filter.HasTags() {
			if !tagsLoaded {
				tagsLoaded = true
				if getTags != nil {
					var err error
					tags, err = getTags()
					if err != nil {
						return "", err
					}
				}
			}
			if !r.Filter.matchesTags(tags) {
				continue
			}
		}

		matched = true
		bestExpiry = candidate
		bestRuleID = r.ID
	}

	if !matched {
		return "", nil
	}
	return FormatExpirationHeader(bestExpiry, bestRuleID), nil
}

func ruleCurrentExpirationTime(exp *Expiration, lastModified time.Time) (time.Time, bool) {
	if exp == nil {
		return time.Time{}, false
	}
	if exp.Date != nil && !exp.Date.IsZero() {
		d := exp.Date.UTC()
		return time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, time.UTC), true
	}
	if exp.Days != nil && *exp.Days > 0 {
		t := ExpectedExpirationTime(lastModified, *exp.Days)
		return t, !t.IsZero()
	}
	return time.Time{}, false
}
