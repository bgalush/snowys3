package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.laravel.com/db"

	"github.com/bgalush/snowys3/internal/webhook"
)

const (
	// MaxNotificationRules caps the number of notification rules per bucket.
	MaxNotificationRules = 100
	// MaxNotificationRuleIDBytes caps the length of a notification rule ID.
	MaxNotificationRuleIDBytes = 255
	// MaxNotificationFilterBytes caps prefix/suffix filter lengths.
	MaxNotificationFilterBytes = 1024
)

// Supported S3 notification event patterns (for bucket notification rule configs).
const (
	EventObjectCreatedAll                     = "s3:ObjectCreated:*"
	EventObjectCreatedPut                     = "s3:ObjectCreated:Put"
	EventObjectCreatedPost                    = "s3:ObjectCreated:Post"
	EventObjectCreatedCopy                    = "s3:ObjectCreated:Copy"
	EventObjectCreatedCompleteMultipartUpload = "s3:ObjectCreated:CompleteMultipartUpload"

	EventObjectRemovedAll                 = "s3:ObjectRemoved:*"
	EventObjectRemovedDelete              = "s3:ObjectRemoved:Delete"
	EventObjectRemovedDeleteMarkerCreated = "s3:ObjectRemoved:DeleteMarkerCreated"

	EventObjectTaggingAll    = "s3:ObjectTagging:*"
	EventObjectTaggingPut    = "s3:ObjectTagging:Put"
	EventObjectTaggingDelete = "s3:ObjectTagging:Delete"

	EventLifecycleExpirationAll                 = "s3:LifecycleExpiration:*"
	EventLifecycleExpirationDelete              = "s3:LifecycleExpiration:Delete"
	EventLifecycleExpirationDeleteMarkerCreated = "s3:LifecycleExpiration:DeleteMarkerCreated"
)

// Canonical emitted AWS S3 eventName values (without the "s3:" prefix).
const (
	EmittedObjectCreatedPut                     = "ObjectCreated:Put"
	EmittedObjectCreatedPost                    = "ObjectCreated:Post"
	EmittedObjectCreatedCopy                    = "ObjectCreated:Copy"
	EmittedObjectCreatedCompleteMultipartUpload = "ObjectCreated:CompleteMultipartUpload"

	EmittedObjectRemovedDelete              = "ObjectRemoved:Delete"
	EmittedObjectRemovedDeleteMarkerCreated = "ObjectRemoved:DeleteMarkerCreated"

	EmittedObjectTaggingPut    = "ObjectTagging:Put"
	EmittedObjectTaggingDelete = "ObjectTagging:Delete"

	EmittedLifecycleExpirationDelete              = "LifecycleExpiration:Delete"
	EmittedLifecycleExpirationDeleteMarkerCreated = "LifecycleExpiration:DeleteMarkerCreated"
)

var supportedNotificationEventPatterns = map[string]struct{}{
	EventObjectCreatedAll:                       {},
	EventObjectCreatedPut:                       {},
	EventObjectCreatedPost:                      {},
	EventObjectCreatedCopy:                      {},
	EventObjectCreatedCompleteMultipartUpload:   {},
	EventObjectRemovedAll:                       {},
	EventObjectRemovedDelete:                    {},
	EventObjectRemovedDeleteMarkerCreated:       {},
	EventObjectTaggingAll:                       {},
	EventObjectTaggingPut:                       {},
	EventObjectTaggingDelete:                    {},
	EventLifecycleExpirationAll:                 {},
	EventLifecycleExpirationDelete:              {},
	EventLifecycleExpirationDeleteMarkerCreated: {},
}

// NotificationRule defines a single bucket event notification subscription bound
// to an admin-managed webhook target.
type NotificationRule struct {
	ID         string   `json:"id" yaml:"id"`
	TargetName string   `json:"target_name" yaml:"target_name"`
	Events     []string `json:"events" yaml:"events"`
	Prefix     string   `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	Suffix     string   `json:"suffix,omitempty" yaml:"suffix,omitempty"`
}

// NotificationConfig holds the bucket's persisted notification rules.
type NotificationConfig struct {
	Rules []NotificationRule `json:"rules" yaml:"rules"`
}

// Clone returns a deep copy of c.
func (c NotificationConfig) Clone() NotificationConfig {
	if len(c.Rules) == 0 {
		return NotificationConfig{Rules: []NotificationRule{}}
	}
	out := NotificationConfig{Rules: make([]NotificationRule, len(c.Rules))}
	for i, r := range c.Rules {
		r.Events = slices.Clone(r.Events)
		out.Rules[i] = r
	}
	return out
}

// IsSupportedNotificationEvent reports whether pattern is a supported S3 event pattern.
func IsSupportedNotificationEvent(pattern string) bool {
	_, ok := supportedNotificationEventPatterns[pattern]
	return ok
}

// MatchNotificationEvent reports whether rule pattern (e.g. "s3:ObjectCreated:*" or
// "s3:ObjectCreated:Put") matches a concrete event name (with or without the "s3:" prefix).
func MatchNotificationEvent(pattern, eventName string) bool {
	if pattern == "" || eventName == "" {
		return false
	}
	full := eventName
	if !strings.HasPrefix(full, "s3:") {
		full = "s3:" + full
	}
	if pattern == full {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, ":*"); ok {
		return strings.HasPrefix(full, prefix+":")
	}
	return false
}

// Matches reports whether rule matches a concrete eventName and objectKey.
func (r NotificationRule) Matches(eventName, objectKey string) bool {
	if r.Prefix != "" && !strings.HasPrefix(objectKey, r.Prefix) {
		return false
	}
	if r.Suffix != "" && !strings.HasSuffix(objectKey, r.Suffix) {
		return false
	}
	for _, pattern := range r.Events {
		if MatchNotificationEvent(pattern, eventName) {
			return true
		}
	}
	return false
}

// NormalizeAndValidateNotificationConfig validates cfg and returns a normalized copy
// (trimming IDs, auto-assigning missing rule IDs without collisions, deduplicating
// per-rule events while preserving order). Empty Rules is valid and represents clearing.
func NormalizeAndValidateNotificationConfig(cfg NotificationConfig) (NotificationConfig, error) {
	if len(cfg.Rules) == 0 {
		return NotificationConfig{Rules: []NotificationRule{}}, nil
	}
	if len(cfg.Rules) > MaxNotificationRules {
		return NotificationConfig{}, NewS3Error(ErrInvalidArgument, fmt.Sprintf("Notification configuration exceeds the maximum of %d rules.", MaxNotificationRules))
	}

	seenIDs, err := collectExplicitNotificationRuleIDs(cfg.Rules)
	if err != nil {
		return NotificationConfig{}, err
	}

	nextAuto := 1
	out := NotificationConfig{Rules: make([]NotificationRule, 0, len(cfg.Rules))}
	for i, raw := range cfg.Rules {
		rule, err := normalizeNotificationRule(i, raw, seenIDs, &nextAuto)
		if err != nil {
			return NotificationConfig{}, err
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, nil
}

func collectExplicitNotificationRuleIDs(rules []NotificationRule) (map[string]struct{}, error) {
	seenIDs := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			continue
		}
		if len(id) > MaxNotificationRuleIDBytes || !utf8.ValidString(id) || containsControlChar(id) {
			return nil, NewS3Error(ErrInvalidArgument, fmt.Sprintf("Invalid notification rule ID %q.", id))
		}
		if _, dup := seenIDs[id]; dup {
			return nil, NewS3Error(ErrInvalidArgument, fmt.Sprintf("Duplicate notification rule ID %q.", id))
		}
		seenIDs[id] = struct{}{}
	}
	return seenIDs, nil
}

func assignNotificationRuleID(rawID string, seenIDs map[string]struct{}, nextAuto *int) string {
	if id := strings.TrimSpace(rawID); id != "" {
		return id
	}
	for {
		cand := fmt.Sprintf("rule-%d", *nextAuto)
		*nextAuto++
		if _, exists := seenIDs[cand]; !exists {
			seenIDs[cand] = struct{}{}
			return cand
		}
	}
}

func normalizeNotificationRule(idx int, raw NotificationRule, seenIDs map[string]struct{}, nextAuto *int) (NotificationRule, error) {
	id := assignNotificationRuleID(raw.ID, seenIDs, nextAuto)

	target := strings.TrimSpace(raw.TargetName)
	if !webhook.ValidTargetName(target) {
		return NotificationRule{}, NewS3Error(ErrInvalidArgument, fmt.Sprintf("Rule %d has invalid webhook target name %q.", idx+1, raw.TargetName))
	}

	dedupEvents, err := normalizeNotificationEvents(id, raw.Events)
	if err != nil {
		return NotificationRule{}, err
	}

	if err := validateNotificationFilterValue("prefix", raw.Prefix); err != nil {
		return NotificationRule{}, err
	}
	if err := validateNotificationFilterValue("suffix", raw.Suffix); err != nil {
		return NotificationRule{}, err
	}

	return NotificationRule{
		ID:         id,
		TargetName: target,
		Events:     dedupEvents,
		Prefix:     raw.Prefix,
		Suffix:     raw.Suffix,
	}, nil
}

func normalizeNotificationEvents(ruleID string, rawEvents []string) ([]string, error) {
	if len(rawEvents) == 0 {
		return nil, NewS3Error(ErrInvalidArgument, fmt.Sprintf("Rule %q must specify at least one S3 event.", ruleID))
	}
	dedupEvents := make([]string, 0, len(rawEvents))
	seenEv := make(map[string]struct{}, len(rawEvents))
	for _, ev := range rawEvents {
		ev = strings.TrimSpace(ev)
		if !IsSupportedNotificationEvent(ev) {
			return nil, NewS3Error(ErrInvalidArgument, fmt.Sprintf("Unsupported notification event %q.", ev))
		}
		if _, ok := seenEv[ev]; ok {
			continue
		}
		seenEv[ev] = struct{}{}
		dedupEvents = append(dedupEvents, ev)
	}
	return dedupEvents, nil
}

func validateNotificationFilterValue(name, val string) error {
	if val == "" {
		return nil
	}
	if len(val) > MaxNotificationFilterBytes {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("Notification filter %s exceeds %d bytes.", name, MaxNotificationFilterBytes))
	}
	if !utf8.ValidString(val) || strings.ContainsRune(val, 0) {
		return NewS3Error(ErrInvalidArgument, fmt.Sprintf("Notification filter %s contains invalid characters.", name))
	}
	return nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// EncodeNotificationConfigJSON encodes cfg for persistence in buckets.notification_config,
// returning "" when cfg has no rules.
func EncodeNotificationConfigJSON(cfg NotificationConfig) (string, error) {
	norm, err := NormalizeAndValidateNotificationConfig(cfg)
	if err != nil {
		return "", err
	}
	if len(norm.Rules) == 0 {
		return "", nil
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return "", fmt.Errorf("encode notification config: %w", err)
	}
	return string(b), nil
}

// DecodeNotificationConfigJSON decodes a buckets.notification_config column value.
// Empty/whitespace strings return an empty NotificationConfig with zero rules.
func DecodeNotificationConfigJSON(raw string) (NotificationConfig, error) {
	if strings.TrimSpace(raw) == "" {
		return NotificationConfig{Rules: []NotificationRule{}}, nil
	}
	var cfg NotificationConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return NotificationConfig{}, fmt.Errorf("decode notification config: %w", err)
	}
	if cfg.Rules == nil {
		cfg.Rules = []NotificationRule{}
	}
	return cfg, nil
}

// ReferencesWebhookTarget reports whether rawNotificationConfig references targetName.
func ReferencesWebhookTarget(rawNotificationConfig, targetName string) bool {
	if strings.TrimSpace(rawNotificationConfig) == "" || targetName == "" {
		return false
	}
	cfg, err := DecodeNotificationConfigJSON(rawNotificationConfig)
	if err != nil {
		return false
	}
	for _, r := range cfg.Rules {
		if r.TargetName == targetName {
			return true
		}
	}
	return false
}

// ValidateEnabledWebhookTargets verifies inside the caller's database context
// (typically a WriterGate write transaction) that every distinct webhook target
// referenced by cfg exists in the webhooks table and is currently enabled.
func ValidateEnabledWebhookTargets(ctx context.Context, cfg NotificationConfig) error {
	if len(cfg.Rules) == 0 {
		return nil
	}
	type webhookStatus struct {
		Name    string `db:"name"`
		Enabled bool   `db:"enabled"`
	}
	checked := make(map[string]struct{}, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		if _, ok := checked[rule.TargetName]; ok {
			continue
		}
		checked[rule.TargetName] = struct{}{}
		row, err := db.SelectOne[webhookStatus](ctx, `SELECT name, enabled FROM webhooks WHERE name = ?`, rule.TargetName)
		if err != nil {
			if db.IsNotFound(err) {
				return NewS3Error(ErrInvalidArgument, fmt.Sprintf("Webhook target %q does not exist.", rule.TargetName))
			}
			return fmt.Errorf("validate webhook target %q: %w", rule.TargetName, err)
		}
		if !row.Enabled {
			return NewS3Error(ErrInvalidArgument, fmt.Sprintf("Webhook target %q is disabled.", rule.TargetName))
		}
	}
	return nil
}
