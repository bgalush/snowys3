package storage

import (
	"encoding/json"
	"fmt"
	"strings"
)

// PublicAccessBlock holds the four S3 bucket-level Public Access Block flags.
// A nil *PublicAccessBlock on Bucket (empty string in SQLite) represents an
// unset configuration (404 NoSuchPublicAccessBlockConfiguration).
type PublicAccessBlock struct {
	BlockPublicAcls       bool `json:"block_public_acls"`
	IgnorePublicAcls      bool `json:"ignore_public_acls"`
	BlockPublicPolicy     bool `json:"block_public_policy"`
	RestrictPublicBuckets bool `json:"restrict_public_buckets"`
}

// BlockAllPublicAccess returns a PublicAccessBlock configuration with all four flags enabled.
func BlockAllPublicAccess() *PublicAccessBlock {
	return &PublicAccessBlock{
		BlockPublicAcls:       true,
		IgnorePublicAcls:      true,
		BlockPublicPolicy:     true,
		RestrictPublicBuckets: true,
	}
}

// Clone returns a shallow copy of p, or nil when p is nil.
func (p *PublicAccessBlock) Clone() *PublicAccessBlock {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

// BlocksPublicPolicy reports whether p is configured with BlockPublicPolicy=true.
func (p *PublicAccessBlock) BlocksPublicPolicy() bool {
	return p != nil && p.BlockPublicPolicy
}

// RestrictsPublicBuckets reports whether p is configured with RestrictPublicBuckets=true.
func (p *PublicAccessBlock) RestrictsPublicBuckets() bool {
	return p != nil && p.RestrictPublicBuckets
}

// EncodePublicAccessBlockJSON serializes p into compact JSON for persistence in
// buckets.public_access_block_config, returning "" when p is nil (unset).
func EncodePublicAccessBlockJSON(p *PublicAccessBlock) (string, error) {
	if p == nil {
		return "", nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("encode public access block json: %w", err)
	}
	return string(b), nil
}

// DecodePublicAccessBlockJSON decodes a buckets.public_access_block_config column
// value. An empty or whitespace-only string decodes to (nil, nil) (unset).
func DecodePublicAccessBlockJSON(raw string) (*PublicAccessBlock, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var cfg PublicAccessBlock
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return nil, fmt.Errorf("decode public access block json: %w", err)
	}
	return &cfg, nil
}
