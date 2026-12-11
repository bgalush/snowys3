package lifecycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	// MaxRules is the AWS S3 maximum number of lifecycle rules per bucket.
	MaxRules = 1000

	// MaxRuleIDLength is the AWS S3 maximum byte length of a lifecycle rule ID.
	MaxRuleIDLength = 255

	// MaxPrefixLength is the AWS S3 maximum byte length of a lifecycle key prefix.
	MaxPrefixLength = 1024

	// MaxTagKeyLength is the AWS S3 maximum rune length of a filter tag key.
	MaxTagKeyLength = 128

	// MaxTagValueLength is the AWS S3 maximum rune length of a filter tag value.
	MaxTagValueLength = 256

	// MaxLifecycleJSONBytes caps serialized lifecycle JSON stored in bucket metadata.
	MaxLifecycleJSONBytes = 512 << 10
)

// Status represents whether a lifecycle rule is active or inactive.
type Status string

const (
	// StatusEnabled marks a lifecycle rule as active.
	StatusEnabled Status = "Enabled"

	// StatusDisabled marks a lifecycle rule as inactive.
	StatusDisabled Status = "Disabled"
)

// Sentinel errors classifying lifecycle validation failures so transport layers
// (e.g. S3 XML and Control-Plane JSON) can map them to canonical error codes.
var (
	// ErrInvalidConfiguration indicates a structurally malformed lifecycle configuration.
	ErrInvalidConfiguration = errors.New("invalid lifecycle configuration")

	// ErrInvalidArgument indicates a semantically invalid lifecycle parameter
	// (such as duplicate rule ID, ID > 255 bytes, non-positive day count,
	// non-UTC-midnight date, invalid size bounds, or disallowed filter/action combination).
	ErrInvalidArgument = errors.New("invalid lifecycle argument")

	// ErrInvalidTag indicates an invalid tag key or value in a lifecycle filter.
	ErrInvalidTag = errors.New("invalid lifecycle filter tag")

	// ErrUnsupportedAction indicates an unsupported lifecycle action such as
	// storage-class transitions.
	ErrUnsupportedAction = errors.New("unsupported lifecycle action")
)

// lifecycleRuleIDNamespace is a fixed UUIDv5 namespace used to generate
// deterministic UUIDs when a lifecycle rule omits <ID>.
var lifecycleRuleIDNamespace = uuid.MustParse("6f8d4e12-9b34-4a7c-8e21-5c9a7b3d1e40")

// Configuration represents a canonical S3 bucket lifecycle configuration.
type Configuration struct {
	Rules []Rule `json:"rules" yaml:"rules"`
}

// Rule represents a canonical S3 Lifecycle v2 rule.
type Rule struct {
	ID                             string                          `json:"id" yaml:"id"`
	Status                         Status                          `json:"status" yaml:"status"`
	Filter                         Filter                          `json:"filter" yaml:"filter"`
	Expiration                     *Expiration                     `json:"expiration,omitempty" yaml:"expiration,omitempty"`
	NoncurrentVersionExpiration    *NoncurrentVersionExpiration    `json:"noncurrent_version_expiration,omitempty" yaml:"noncurrent_version_expiration,omitempty"`
	AbortIncompleteMultipartUpload *AbortIncompleteMultipartUpload `json:"abort_incomplete_multipart_upload,omitempty" yaml:"abort_incomplete_multipart_upload,omitempty"`
}

// Filter scopes a lifecycle rule to matching objects or multipart uploads.
type Filter struct {
	Prefix                string `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Tags                  []Tag  `json:"tags,omitempty" yaml:"tags,omitempty"`
	ObjectSizeGreaterThan *int64 `json:"object_size_greater_than,omitempty" yaml:"object_size_greater_than,omitempty"`
	ObjectSizeLessThan    *int64 `json:"object_size_less_than,omitempty" yaml:"object_size_less_than,omitempty"`
}

// Tag represents a single key/value tag predicate in a lifecycle filter.
type Tag struct {
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
}

// Expiration defines current-version expiration (Days or UTC-midnight Date)
// or expired delete marker cleanup (ExpiredObjectDeleteMarker).
type Expiration struct {
	Days                      *int       `json:"days,omitempty" yaml:"days,omitempty"`
	Date                      *time.Time `json:"date,omitempty" yaml:"date,omitempty"`
	ExpiredObjectDeleteMarker *bool      `json:"expired_object_delete_marker,omitempty" yaml:"expired_object_delete_marker,omitempty"`
}

// NoncurrentVersionExpiration expires noncurrent object versions after NoncurrentDays,
// optionally retaining the NewerNoncurrentVersions most recent noncurrent versions.
type NoncurrentVersionExpiration struct {
	NoncurrentDays          int  `json:"noncurrent_days" yaml:"noncurrent_days"`
	NewerNoncurrentVersions *int `json:"newer_noncurrent_versions,omitempty" yaml:"newer_noncurrent_versions,omitempty"`
}

// AbortIncompleteMultipartUpload aborts incomplete multipart uploads after DaysAfterInitiation.
type AbortIncompleteMultipartUpload struct {
	DaysAfterInitiation int `json:"days_after_initiation" yaml:"days_after_initiation"`
}

// IsEnabled reports whether the rule status is Enabled.
func (r Rule) IsEnabled() bool {
	return r.Status == StatusEnabled
}

// HasTags reports whether the filter contains any tag predicates.
func (f Filter) HasTags() bool {
	return len(f.Tags) > 0
}

// HasSizeConstraints reports whether the filter contains ObjectSizeGreaterThan or ObjectSizeLessThan.
func (f Filter) HasSizeConstraints() bool {
	return f.ObjectSizeGreaterThan != nil || f.ObjectSizeLessThan != nil
}

// HasTagOrSizeConstraints reports whether the filter contains any tag or object-size predicates.
func (f Filter) HasTagOrSizeConstraints() bool {
	return f.HasTags() || f.HasSizeConstraints()
}

// IsEmpty reports whether the filter matches the whole bucket (no prefix, tags, or size bounds).
func (f Filter) IsEmpty() bool {
	return f.Prefix == "" && !f.HasTagOrSizeConstraints()
}

// PredicateCount returns the number of active predicates in the filter
// (counting a non-empty Prefix as 1, each Tag as 1, and each set size bound as 1).
func (f Filter) PredicateCount() int {
	n := len(f.Tags)
	if f.Prefix != "" {
		n++
	}
	if f.ObjectSizeGreaterThan != nil {
		n++
	}
	if f.ObjectSizeLessThan != nil {
		n++
	}
	return n
}

// EnabledRules returns a slice containing only the Enabled rules in configuration order.
func (c Configuration) EnabledRules() []Rule {
	out := make([]Rule, 0, len(c.Rules))
	for _, r := range c.Rules {
		if r.IsEnabled() {
			out = append(out, r)
		}
	}
	return out
}

// HasActiveRules reports whether at least one rule in the configuration is Enabled.
func (c Configuration) HasActiveRules() bool {
	for _, r := range c.Rules {
		if r.IsEnabled() {
			return true
		}
	}
	return false
}

// HasCurrentExpirationRules reports whether any Enabled rule expires current object versions
// via Expiration.Days or Expiration.Date.
func (c Configuration) HasCurrentExpirationRules() bool {
	for _, r := range c.Rules {
		if r.IsEnabled() && r.Expiration != nil && (r.Expiration.Days != nil || r.Expiration.Date != nil) {
			return true
		}
	}
	return false
}

// HasDeleteMarkerExpirationRules reports whether any Enabled rule removes expired object delete markers.
func (c Configuration) HasDeleteMarkerExpirationRules() bool {
	for _, r := range c.Rules {
		if r.IsEnabled() && r.Expiration != nil && r.Expiration.ExpiredObjectDeleteMarker != nil && *r.Expiration.ExpiredObjectDeleteMarker {
			return true
		}
	}
	return false
}

// HasNoncurrentRules reports whether any Enabled rule expires noncurrent object versions.
func (c Configuration) HasNoncurrentRules() bool {
	for _, r := range c.Rules {
		if r.IsEnabled() && r.NoncurrentVersionExpiration != nil {
			return true
		}
	}
	return false
}

// HasMultipartAbortRules reports whether any Enabled rule aborts incomplete multipart uploads.
func (c Configuration) HasMultipartAbortRules() bool {
	for _, r := range c.Rules {
		if r.IsEnabled() && r.AbortIncompleteMultipartUpload != nil {
			return true
		}
	}
	return false
}

// NormalizeAndValidate returns a normalized, deep-copied Configuration and validates
// all AWS S3 lifecycle rules, constraints, IDs, filters, and actions.
//
// Normalization performs:
//   - Deterministic UUID generation for any rule with an empty ID (avoiding collisions
//     with explicit IDs in the configuration).
//   - Sorting filter tags lexicographically by Key for deterministic serialization.
//   - Normalizing Expiration.Date values to time.UTC.
func (c Configuration) NormalizeAndValidate() (Configuration, error) {
	if len(c.Rules) == 0 {
		return Configuration{}, fmt.Errorf("%w: lifecycle configuration must contain at least one rule", ErrInvalidConfiguration)
	}
	if len(c.Rules) > MaxRules {
		return Configuration{}, fmt.Errorf("%w: lifecycle configuration cannot exceed %d rules", ErrInvalidArgument, MaxRules)
	}

	explicitIDs := make(map[string]struct{}, len(c.Rules))
	for i, r := range c.Rules {
		if r.ID == "" {
			continue
		}
		if err := validateRuleID(r.ID); err != nil {
			return Configuration{}, fmt.Errorf("rule[%d]: %w", i, err)
		}
		if _, dup := explicitIDs[r.ID]; dup {
			return Configuration{}, fmt.Errorf("%w: duplicate rule ID %q", ErrInvalidArgument, r.ID)
		}
		explicitIDs[r.ID] = struct{}{}
	}

	out := Configuration{
		Rules: make([]Rule, len(c.Rules)),
	}
	seenIDs := make(map[string]struct{}, len(c.Rules))
	for id := range explicitIDs {
		seenIDs[id] = struct{}{}
	}

	for i, r := range c.Rules {
		norm, err := normalizeAndValidateRule(r, i, seenIDs)
		if err != nil {
			return Configuration{}, fmt.Errorf("rule[%d]: %w", i, err)
		}
		out.Rules[i] = norm
	}

	return out, nil
}

// Validate validates c without modifying it. Unlike NormalizeAndValidate, every rule
// must already carry a non-empty valid unique ID.
func (c Configuration) Validate() error {
	if len(c.Rules) == 0 {
		return fmt.Errorf("%w: lifecycle configuration must contain at least one rule", ErrInvalidConfiguration)
	}
	if len(c.Rules) > MaxRules {
		return fmt.Errorf("%w: lifecycle configuration cannot exceed %d rules", ErrInvalidArgument, MaxRules)
	}

	seenIDs := make(map[string]struct{}, len(c.Rules))
	for i, r := range c.Rules {
		if r.ID == "" {
			return fmt.Errorf("rule[%d]: %w: rule ID must not be empty", i, ErrInvalidArgument)
		}
		if err := validateRuleID(r.ID); err != nil {
			return fmt.Errorf("rule[%d]: %w", i, err)
		}
		if _, dup := seenIDs[r.ID]; dup {
			return fmt.Errorf("%w: duplicate rule ID %q", ErrInvalidArgument, r.ID)
		}
		seenIDs[r.ID] = struct{}{}

		if err := validateRuleBody(r); err != nil {
			return fmt.Errorf("rule[%d]: %w", i, err)
		}
	}
	return nil
}

func normalizeAndValidateRule(r Rule, idx int, seenIDs map[string]struct{}) (Rule, error) {
	cp := cloneRule(r)
	if cp.ID == "" {
		cp.ID = generateDeterministicRuleID(idx, seenIDs)
		seenIDs[cp.ID] = struct{}{}
	}
	if len(cp.Filter.Tags) > 1 {
		sort.Slice(cp.Filter.Tags, func(i, j int) bool {
			if cp.Filter.Tags[i].Key != cp.Filter.Tags[j].Key {
				return cp.Filter.Tags[i].Key < cp.Filter.Tags[j].Key
			}
			return cp.Filter.Tags[i].Value < cp.Filter.Tags[j].Value
		})
	}
	if err := validateRuleBody(cp); err != nil {
		return Rule{}, err
	}
	if cp.Expiration != nil && cp.Expiration.Date != nil {
		utc := cp.Expiration.Date.UTC()
		cp.Expiration.Date = &utc
	}
	return cp, nil
}

func cloneRule(r Rule) Rule {
	cp := Rule{
		ID:     r.ID,
		Status: r.Status,
		Filter: Filter{
			Prefix: r.Filter.Prefix,
		},
	}
	if len(r.Filter.Tags) > 0 {
		cp.Filter.Tags = make([]Tag, len(r.Filter.Tags))
		copy(cp.Filter.Tags, r.Filter.Tags)
	}
	if r.Filter.ObjectSizeGreaterThan != nil {
		v := *r.Filter.ObjectSizeGreaterThan
		cp.Filter.ObjectSizeGreaterThan = &v
	}
	if r.Filter.ObjectSizeLessThan != nil {
		v := *r.Filter.ObjectSizeLessThan
		cp.Filter.ObjectSizeLessThan = &v
	}
	if r.Expiration != nil {
		exp := &Expiration{}
		if r.Expiration.Days != nil {
			v := *r.Expiration.Days
			exp.Days = &v
		}
		if r.Expiration.Date != nil {
			v := *r.Expiration.Date
			exp.Date = &v
		}
		if r.Expiration.ExpiredObjectDeleteMarker != nil {
			v := *r.Expiration.ExpiredObjectDeleteMarker
			exp.ExpiredObjectDeleteMarker = &v
		}
		cp.Expiration = exp
	}
	if r.NoncurrentVersionExpiration != nil {
		nc := &NoncurrentVersionExpiration{
			NoncurrentDays: r.NoncurrentVersionExpiration.NoncurrentDays,
		}
		if r.NoncurrentVersionExpiration.NewerNoncurrentVersions != nil {
			v := *r.NoncurrentVersionExpiration.NewerNoncurrentVersions
			nc.NewerNoncurrentVersions = &v
		}
		cp.NoncurrentVersionExpiration = nc
	}
	if r.AbortIncompleteMultipartUpload != nil {
		cp.AbortIncompleteMultipartUpload = &AbortIncompleteMultipartUpload{
			DaysAfterInitiation: r.AbortIncompleteMultipartUpload.DaysAfterInitiation,
		}
	}
	return cp
}

func generateDeterministicRuleID(idx int, seenIDs map[string]struct{}) string {
	for attempt := 0; ; attempt++ {
		seed := fmt.Sprintf("rule:%d", idx)
		if attempt > 0 {
			seed = fmt.Sprintf("rule:%d:%d", idx, attempt)
		}
		candidate := uuid.NewSHA1(lifecycleRuleIDNamespace, []byte(seed)).String()
		if _, exists := seenIDs[candidate]; !exists {
			return candidate
		}
	}
}

func validateRuleID(id string) error {
	if !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
		return fmt.Errorf("%w: rule ID must be valid UTF-8 without NUL bytes", ErrInvalidArgument)
	}
	if len(id) > MaxRuleIDLength {
		return fmt.Errorf("%w: rule ID length must not exceed %d bytes", ErrInvalidArgument, MaxRuleIDLength)
	}
	return nil
}

func validateRuleBody(r Rule) error {
	switch r.Status {
	case StatusEnabled, StatusDisabled:
	default:
		return fmt.Errorf("%w: rule Status must be Enabled or Disabled", ErrInvalidConfiguration)
	}

	if err := validateFilter(r.Filter); err != nil {
		return err
	}

	if r.Expiration == nil && r.NoncurrentVersionExpiration == nil && r.AbortIncompleteMultipartUpload == nil {
		return fmt.Errorf("%w: rule must specify at least one lifecycle action", ErrInvalidConfiguration)
	}

	if r.Expiration != nil {
		if err := validateExpiration(r.Expiration, r.Filter); err != nil {
			return err
		}
	}

	if r.NoncurrentVersionExpiration != nil {
		if err := validateNoncurrentVersionExpiration(r.NoncurrentVersionExpiration); err != nil {
			return err
		}
	}

	if r.AbortIncompleteMultipartUpload != nil {
		if err := validateAbortIncompleteMultipartUpload(r.AbortIncompleteMultipartUpload, r.Filter); err != nil {
			return err
		}
	}

	return nil
}

func validateFilter(f Filter) error {
	if !utf8.ValidString(f.Prefix) || strings.ContainsRune(f.Prefix, 0) {
		return fmt.Errorf("%w: filter Prefix must be valid UTF-8 without NUL bytes", ErrInvalidArgument)
	}
	if len(f.Prefix) > MaxPrefixLength {
		return fmt.Errorf("%w: filter Prefix length must not exceed %d bytes", ErrInvalidArgument, MaxPrefixLength)
	}

	if len(f.Tags) > 0 {
		seenKeys := make(map[string]struct{}, len(f.Tags))
		for _, tag := range f.Tags {
			if err := validateFilterTag(tag); err != nil {
				return err
			}
			if _, dup := seenKeys[tag.Key]; dup {
				return fmt.Errorf("%w: duplicate tag key %q in filter", ErrInvalidArgument, tag.Key)
			}
			seenKeys[tag.Key] = struct{}{}
		}
	}

	if f.ObjectSizeGreaterThan != nil && *f.ObjectSizeGreaterThan < 0 {
		return fmt.Errorf("%w: ObjectSizeGreaterThan must be >= 0", ErrInvalidArgument)
	}
	if f.ObjectSizeLessThan != nil && *f.ObjectSizeLessThan <= 0 {
		return fmt.Errorf("%w: ObjectSizeLessThan must be > 0", ErrInvalidArgument)
	}
	if f.ObjectSizeGreaterThan != nil && f.ObjectSizeLessThan != nil && *f.ObjectSizeGreaterThan >= *f.ObjectSizeLessThan {
		return fmt.Errorf("%w: ObjectSizeGreaterThan must be less than ObjectSizeLessThan", ErrInvalidArgument)
	}
	return nil
}

func validateFilterTag(tag Tag) error {
	if !utf8.ValidString(tag.Key) || hasControlChar(tag.Key) {
		return fmt.Errorf("%w: filter tag key contains invalid characters", ErrInvalidTag)
	}
	keyLen := utf8.RuneCountInString(tag.Key)
	if keyLen < 1 || keyLen > MaxTagKeyLength {
		return fmt.Errorf("%w: filter tag key length must be between 1 and %d characters", ErrInvalidTag, MaxTagKeyLength)
	}
	if !utf8.ValidString(tag.Value) || hasControlChar(tag.Value) {
		return fmt.Errorf("%w: filter tag value contains invalid characters", ErrInvalidTag)
	}
	if utf8.RuneCountInString(tag.Value) > MaxTagValueLength {
		return fmt.Errorf("%w: filter tag value length must not exceed %d characters", ErrInvalidTag, MaxTagValueLength)
	}
	return nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateExpiration(exp *Expiration, filter Filter) error {
	hasDays := exp.Days != nil
	hasDate := exp.Date != nil
	hasEODM := exp.ExpiredObjectDeleteMarker != nil

	if !hasDays && !hasDate && !hasEODM {
		return fmt.Errorf("%w: Expiration must specify Days, Date, or ExpiredObjectDeleteMarker", ErrInvalidConfiguration)
	}
	if hasDays && hasDate {
		return fmt.Errorf("%w: Expiration cannot specify both Days and Date", ErrInvalidConfiguration)
	}
	if hasEODM && (hasDays || hasDate) {
		return fmt.Errorf("%w: ExpiredObjectDeleteMarker cannot be specified with Days or Date", ErrInvalidConfiguration)
	}

	if hasDays && *exp.Days <= 0 {
		return fmt.Errorf("%w: Expiration Days must be a positive integer", ErrInvalidArgument)
	}
	if hasDate {
		if err := ValidateUTCMidnight(*exp.Date); err != nil {
			return err
		}
	}
	if hasEODM && filter.HasTagOrSizeConstraints() {
		return fmt.Errorf("%w: ExpiredObjectDeleteMarker cannot be combined with tag or object-size filters", ErrInvalidConfiguration)
	}
	return nil
}

// ValidateUTCMidnight verifies that t is non-zero, carries a zero UTC offset,
// and represents exact midnight (00:00:00.000000000 UTC).
func ValidateUTCMidnight(t time.Time) error {
	if t.IsZero() {
		return fmt.Errorf("%w: Expiration Date must not be zero", ErrInvalidArgument)
	}
	_, offset := t.Zone()
	if offset != 0 {
		return fmt.Errorf("%w: Expiration Date must be in UTC", ErrInvalidArgument)
	}
	if t.Hour() != 0 || t.Minute() != 0 || t.Second() != 0 || t.Nanosecond() != 0 {
		return fmt.Errorf("%w: Expiration Date must be at midnight UTC (00:00:00Z)", ErrInvalidArgument)
	}
	return nil
}

func validateNoncurrentVersionExpiration(nc *NoncurrentVersionExpiration) error {
	if nc.NoncurrentDays <= 0 {
		return fmt.Errorf("%w: NoncurrentDays must be a positive integer", ErrInvalidArgument)
	}
	if nc.NewerNoncurrentVersions != nil && *nc.NewerNoncurrentVersions <= 0 {
		return fmt.Errorf("%w: NewerNoncurrentVersions must be a positive integer", ErrInvalidArgument)
	}
	return nil
}

func validateAbortIncompleteMultipartUpload(abort *AbortIncompleteMultipartUpload, filter Filter) error {
	if abort.DaysAfterInitiation <= 0 {
		return fmt.Errorf("%w: DaysAfterInitiation must be a positive integer", ErrInvalidArgument)
	}
	if filter.HasTagOrSizeConstraints() {
		return fmt.Errorf("%w: AbortIncompleteMultipartUpload cannot be combined with tag or object-size filters", ErrInvalidConfiguration)
	}
	return nil
}

// EncodeConfigurationJSON normalizes, validates, and serializes cfg into a compact
// deterministic JSON string suitable for storage in buckets.lifecycle_json.
func EncodeConfigurationJSON(cfg Configuration) (string, error) {
	norm, err := cfg.NormalizeAndValidate()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(norm)
	if err != nil {
		return "", fmt.Errorf("%w: marshal lifecycle json: %w", ErrInvalidConfiguration, err)
	}
	if len(data) > MaxLifecycleJSONBytes {
		return "", fmt.Errorf("%w: lifecycle configuration JSON exceeds maximum size of %d bytes", ErrInvalidArgument, MaxLifecycleJSONBytes)
	}
	return string(data), nil
}

// DecodeConfigurationJSON parses a stored buckets.lifecycle_json string with strict
// unknown-field rejection and validates the resulting Configuration.
func DecodeConfigurationJSON(raw string) (Configuration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Configuration{}, fmt.Errorf("%w: lifecycle JSON must not be empty", ErrInvalidConfiguration)
	}
	if len(raw) > MaxLifecycleJSONBytes {
		return Configuration{}, fmt.Errorf("%w: lifecycle JSON exceeds maximum size of %d bytes", ErrInvalidArgument, MaxLifecycleJSONBytes)
	}
	if !utf8.ValidString(raw) {
		return Configuration{}, fmt.Errorf("%w: lifecycle JSON must be valid UTF-8", ErrInvalidConfiguration)
	}

	var cfg Configuration
	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Configuration{}, fmt.Errorf("%w: decode lifecycle json: %w", ErrInvalidConfiguration, err)
	}
	// Reject any trailing tokens or garbage after the root JSON object.
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Configuration{}, fmt.Errorf("%w: unexpected trailing data in lifecycle json", ErrInvalidConfiguration)
	}

	return cfg.NormalizeAndValidate()
}
