package models

import (
	"bytes"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/naming"
	"github.com/bgalush/snowys3/internal/storage"
)

type CredentialGrant struct {
	Bucket    string            `json:"bucket"`
	KeyPrefix string            `json:"key_prefix"`
	Actions   []GrantPermission `json:"actions"`
}

// CredentialGrants represents S3 credential capability scoping: either Inherit
// (inheriting the owning user's full S3 access) or an explicit list of Rules.
type CredentialGrants struct {
	Inherit bool
	Rules   []CredentialGrant
}

// Value encodes CredentialGrants as JSON text for database storage.
func (g CredentialGrants) Value() (driver.Value, error) {
	b, err := g.MarshalJSON()
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

// Scan decodes a JSON column value into CredentialGrants.
func (g *CredentialGrants) Scan(src any) error {
	var data []byte
	switch v := src.(type) {
	case string:
		data = []byte(v)
	case []byte:
		data = v
	case nil:
		return errors.New("models: s3_credentials.grants cannot be NULL")
	default:
		return fmt.Errorf("models: unsupported grants column type %T", src)
	}
	return g.UnmarshalJSON(data)
}

// MarshalJSON serializes CredentialGrants as either "inherit" or a JSON array of rules.
func (g CredentialGrants) MarshalJSON() ([]byte, error) {
	if g.Inherit {
		return json.Marshal("inherit")
	}
	rules := g.Rules
	if rules == nil {
		rules = []CredentialGrant{}
	}
	return json.Marshal(rules)
}

// UnmarshalJSON decodes "inherit" or an array of CredentialGrant rules.
func (g *CredentialGrants) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("models: grants cannot be empty")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("models: invalid grants string: %w", err)
		}
		if s != "inherit" {
			return fmt.Errorf("models: grants string must be \"inherit\", got %q", s)
		}
		*g = CredentialGrants{Inherit: true}
		return nil
	}

	var rules []CredentialGrant
	if err := json.Unmarshal(trimmed, &rules); err != nil {
		return fmt.Errorf("models: invalid grants array: %w", err)
	}
	if rules == nil {
		rules = []CredentialGrant{}
	}
	*g = CredentialGrants{Rules: rules}
	return nil
}

// ParseCredentialGrants validates and converts untyped request input (typically
// decoded as string or []any by go.laravel.com/web) into CredentialGrants.
func ParseCredentialGrants(raw any) (CredentialGrants, error) {
	switch v := raw.(type) {
	case CredentialGrants:
		return validateCredentialGrants(v)
	case *CredentialGrants:
		if v == nil {
			return CredentialGrants{}, errors.New("grants is required")
		}
		return validateCredentialGrants(*v)
	case string:
		if v != "inherit" {
			return CredentialGrants{}, fmt.Errorf("grants string must be \"inherit\", got %q", v)
		}
		return CredentialGrants{Inherit: true}, nil
	case []CredentialGrant:
		return validateCredentialGrants(CredentialGrants{Rules: v})
	case []any:
		rules := make([]CredentialGrant, 0, len(v))
		for i, item := range v {
			rule, err := parseCredentialGrantItem(i, item)
			if err != nil {
				return CredentialGrants{}, err
			}
			rules = append(rules, rule)
		}
		return validateCredentialGrants(CredentialGrants{Rules: rules})
	case []map[string]any:
		rules := make([]CredentialGrant, 0, len(v))
		for i, item := range v {
			rule, err := parseCredentialGrantItem(i, item)
			if err != nil {
				return CredentialGrants{}, err
			}
			rules = append(rules, rule)
		}
		return validateCredentialGrants(CredentialGrants{Rules: rules})
	case nil:
		return CredentialGrants{}, errors.New("grants is required")
	default:
		return CredentialGrants{}, errors.New("grants must be \"inherit\" or a non-empty array of grant objects")
	}
}

func parseCredentialGrantItem(idx int, item any) (CredentialGrant, error) {
	m, ok := item.(map[string]any)
	if !ok {
		return CredentialGrant{}, fmt.Errorf("grants[%d] must be an object", idx)
	}
	bucketRaw, ok := m["bucket"]
	if !ok {
		return CredentialGrant{}, fmt.Errorf("grants[%d].bucket is required", idx)
	}
	bucket, ok := bucketRaw.(string)
	if !ok {
		return CredentialGrant{}, fmt.Errorf("grants[%d].bucket must be a string", idx)
	}

	var keyPrefix string
	if kpRaw, hasKP := m["key_prefix"]; hasKP && kpRaw != nil {
		kp, ok := kpRaw.(string)
		if !ok {
			return CredentialGrant{}, fmt.Errorf("grants[%d].key_prefix must be a string", idx)
		}
		keyPrefix = kp
	}

	actionsRaw, ok := m["actions"]
	if !ok {
		return CredentialGrant{}, fmt.Errorf("grants[%d].actions is required", idx)
	}
	actions, err := parseGrantActions(idx, actionsRaw)
	if err != nil {
		return CredentialGrant{}, err
	}

	return CredentialGrant{
		Bucket:    bucket,
		KeyPrefix: keyPrefix,
		Actions:   actions,
	}, nil
}

func parseGrantActions(idx int, raw any) ([]GrantPermission, error) {
	switch v := raw.(type) {
	case []GrantPermission:
		return slices.Clone(v), nil
	case []string:
		out := make([]GrantPermission, len(v))
		for i, s := range v {
			out[i] = GrantPermission(s)
		}
		return out, nil
	case []any:
		out := make([]GrantPermission, 0, len(v))
		for j, elem := range v {
			s, ok := elem.(string)
			if !ok {
				return nil, fmt.Errorf("grants[%d].actions[%d] must be a string", idx, j)
			}
			out = append(out, GrantPermission(s))
		}
		return out, nil
	default:
		return nil, fmt.Errorf("grants[%d].actions must be an array of strings", idx)
	}
}

func validateCredentialGrants(g CredentialGrants) (CredentialGrants, error) {
	if g.Inherit {
		return CredentialGrants{Inherit: true}, nil
	}
	if len(g.Rules) == 0 {
		return CredentialGrants{}, errors.New("grants must be \"inherit\" or a non-empty array of grant objects")
	}

	validated := make([]CredentialGrant, 0, len(g.Rules))
	for i, r := range g.Rules {
		if r.Bucket != "*" && !naming.ValidBucketName(r.Bucket) {
			return CredentialGrants{}, fmt.Errorf("grants[%d].bucket %q must be \"*\" or a valid bucket name", i, r.Bucket)
		}
		if strings.ContainsRune(r.KeyPrefix, '\x00') {
			return CredentialGrants{}, fmt.Errorf("grants[%d].key_prefix must not contain NUL bytes", i)
		}
		if len(r.Actions) == 0 {
			return CredentialGrants{}, fmt.Errorf("grants[%d].actions must not be empty", i)
		}
		actions := make([]GrantPermission, 0, len(r.Actions))
		for _, act := range r.Actions {
			if !act.Valid() {
				return CredentialGrants{}, fmt.Errorf("grants[%d].actions contains invalid permission %q", i, act)
			}
			if !slices.Contains(actions, act) {
				actions = append(actions, act)
			}
		}
		validated = append(validated, CredentialGrant{
			Bucket:    r.Bucket,
			KeyPrefix: r.KeyPrefix,
			Actions:   actions,
		})
	}
	return CredentialGrants{Rules: validated}, nil
}

type S3Credential struct {
	ID                int64                `json:"-"`
	UserID            int64                `json:"user_id"`
	Username          string               `json:"username" db:"-"`
	Name              string               `json:"name"`
	AccessKeyID       string               `json:"access_key_id"`
	SecretAccessKey   string               `json:"-"`
	SessionToken      *string              `json:"-"`
	Grants            CredentialGrants     `json:"grants"`
	DefaultBucketType *storage.StorageType `json:"default_bucket_type"`
	ExpiresAt         *time.Time           `json:"expires_at"`
	LastUsedAt        *time.Time           `json:"last_used_at"`
	CreatedAt         time.Time            `json:"created_at"`
	UpdatedAt         time.Time            `json:"updated_at"`

	User *User `json:"user,omitzero" model:"belongs_to"`
}

func (S3Credential) RouteKeyName() string {
	return "access_key_id"
}
