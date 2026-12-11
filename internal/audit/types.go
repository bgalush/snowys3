package audit

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

const (
	// SchemaVersion is the canonical JSONL audit event schema version.
	SchemaVersion = 1
	// StreamAudit identifies the audit JSONL stream (distinct from stderr diagnostic logs).
	StreamAudit = "audit"
	// MaxUserAgentBytes bounds the serialized user_agent length in bytes.
	MaxUserAgentBytes = 256
	// HKDFInfoPIIHMAC is the HKDF-SHA256 domain separation label for PII HMAC key derivation.
	HKDFInfoPIIHMAC = "snowys3-audit-pii-hmac-v1" //nolint:gosec // G101: public HKDF domain separation label, not a credential
	// HMACPrefix prefixes deterministic HMAC-SHA256 pseudonymized PII values.
	HMACPrefix = "hmac-sha256:"
	// RedactedValue replaces secret values when scrubbing headers, query params, or log attributes.
	RedactedValue = "[REDACTED]"
)

var (
	// ErrInvalidLevel indicates an unrecognized audit scope level.
	ErrInvalidLevel = errors.New("audit: invalid audit level")
	// ErrInvalidMode indicates an unrecognized audit delivery mode.
	ErrInvalidMode = errors.New("audit: invalid audit mode")
	// ErrInvalidRedactPII indicates an unrecognized PII redaction mode.
	ErrInvalidRedactPII = errors.New("audit: invalid PII redaction mode")
	// ErrMissingMasterKey indicates HMAC PII redaction was requested without a persistent master key.
	ErrMissingMasterKey = errors.New("audit: persistent master key is required for hmac PII redaction")
	// ErrNoSinks indicates auditing is enabled without any configured sinks.
	ErrNoSinks = errors.New("audit: at least one sink is required when audit level is not off")
	// ErrNilSink indicates a nil Sink was provided in Config.Sinks.
	ErrNilSink = errors.New("audit: sink must not be nil")
	// ErrSinkClosed indicates a write or reopen was attempted on a closed sink or dispatcher.
	ErrSinkClosed = errors.New("audit: sink is closed")
	// ErrAllSinksFailed indicates every configured audit sink failed to write an event.
	ErrAllSinksFailed = errors.New("audit: all configured sinks failed")
	// ErrInvalidFilePath indicates a file sink was configured with an empty path.
	ErrInvalidFilePath = errors.New("audit: file sink path must not be empty")
)

// Level defines the tiered audit scope level.
type Level string

const (
	// LevelOff disables audit emission completely.
	LevelOff Level = "off"
	// LevelControl audits authentication, RBAC, user/key/token, and bucket/security configuration operations.
	LevelControl Level = "control"
	// LevelMutations audits control-plane operations plus all S3 data mutations and background system mutations.
	LevelMutations Level = "mutations"
	// LevelAll audits mutations plus all S3 data-plane reads (GetObject, HeadObject, List*, etc.).
	LevelAll Level = "all"
)

// Valid reports whether l is a recognized audit level.
func (l Level) Valid() bool {
	switch l {
	case LevelOff, LevelControl, LevelMutations, LevelAll:
		return true
	default:
		return false
	}
}

// ParseLevel parses a case-insensitive audit level string.
func ParseLevel(raw string) (Level, error) {
	v := Level(strings.ToLower(strings.TrimSpace(raw)))
	if !v.Valid() {
		return "", fmt.Errorf("%w: %q (must be off, control, mutations, or all)", ErrInvalidLevel, raw)
	}
	return v, nil
}

// Mode defines audit delivery and failure semantics.
type Mode string

const (
	// ModeBestEffort emits outcome records fail-open; sink errors are counted and logged without failing requests.
	ModeBestEffort Mode = "best-effort"
	// ModeStrict emits synchronous intent (before mutating) and outcome (after) with fsync; fails closed if all sinks fail.
	ModeStrict Mode = "strict"
)

// Valid reports whether m is a recognized audit delivery mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeBestEffort, ModeStrict:
		return true
	default:
		return false
	}
}

// ParseMode parses a case-insensitive audit delivery mode string.
func ParseMode(raw string) (Mode, error) {
	v := Mode(strings.ToLower(strings.TrimSpace(raw)))
	if !v.Valid() {
		return "", fmt.Errorf("%w: %q (must be best-effort or strict)", ErrInvalidMode, raw)
	}
	return v, nil
}

// RedactPII defines how PII fields (object key and source IP) are handled in audit records.
type RedactPII string

const (
	// RedactNone logs object key and source_ip verbatim (after control-character sanitization).
	RedactNone RedactPII = "none"
	// RedactHMAC replaces object key and source_ip with deterministic hmac-sha256:<hex> digests.
	RedactHMAC RedactPII = "hmac"
	// RedactOmit removes object key and source_ip from emitted audit records.
	RedactOmit RedactPII = "omit"
)

// Valid reports whether r is a recognized PII redaction mode.
func (r RedactPII) Valid() bool {
	switch r {
	case RedactNone, RedactHMAC, RedactOmit:
		return true
	default:
		return false
	}
}

// ParseRedactPII parses a case-insensitive PII redaction mode string.
func ParseRedactPII(raw string) (RedactPII, error) {
	v := RedactPII(strings.ToLower(strings.TrimSpace(raw)))
	if !v.Valid() {
		return "", fmt.Errorf("%w: %q (must be none, hmac, or omit)", ErrInvalidRedactPII, raw)
	}
	return v, nil
}

// Category classifies an audit event for scope filtering and bounded Prometheus labels.
type Category string

const (
	// CategoryControl covers auth, RBAC, users, tokens, keys, grants, bucket config, encryption, and backup APIs.
	CategoryControl Category = "control"
	// CategoryDataMutation covers S3 object, version, multipart, tagging, retention, and legal-hold writes/deletes.
	CategoryDataMutation Category = "data_mutation"
	// CategoryDataRead covers S3 reads and listings (including anonymous and presigned URL reads).
	CategoryDataRead Category = "data_read"
	// CategorySystemMutation covers server-initiated mutations (sweeper, scrubber, lifecycle, watcher, restore).
	CategorySystemMutation Category = "system_mutation"
)

// Valid reports whether c is a recognized audit event category.
func (c Category) Valid() bool {
	switch c {
	case CategoryControl, CategoryDataMutation, CategoryDataRead, CategorySystemMutation:
		return true
	default:
		return false
	}
}

// Stage identifies whether an audit record represents pre-execution intent or post-execution outcome.
type Stage string

const (
	// StageIntent is emitted synchronously before executing an audited operation under strict mode.
	StageIntent Stage = "intent"
	// StageOutcome is emitted after an audited operation completes.
	StageOutcome Stage = "outcome"
)

// AuthType identifies how the actor authenticated for an audited operation.
type AuthType string

const (
	// AuthTypeBearer indicates Control-Plane Bearer token authentication.
	AuthTypeBearer AuthType = "bearer"
	// AuthTypeSession indicates Control-Plane browser session cookie authentication.
	AuthTypeSession AuthType = "session"
	// AuthTypeSigV4 indicates S3 header-based AWS Signature Version 4 authentication.
	AuthTypeSigV4 AuthType = "sigv4"
	// AuthTypePresigned indicates S3 SigV4 query-string presigned URL authentication.
	AuthTypePresigned AuthType = "presigned"
	// AuthTypeAnonymous indicates an unauthenticated request (e.g., public bucket access or failed auth).
	AuthTypeAnonymous AuthType = "anonymous"
	// AuthTypeSystem indicates an internal server-initiated background actor.
	AuthTypeSystem AuthType = "system"
)

// Bounded outcome labels for Prometheus audit event counters.
const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeError   = "error"
)

// Actor identifies the principal responsible for an audited operation.
type Actor struct {
	UserID      string   `json:"user_id,omitempty"`
	AccessKeyID string   `json:"access_key_id,omitempty"`
	AuthType    AuthType `json:"auth_type,omitempty"`
}

// Event is the canonical single-line JSONL audit record (schema_version: 1).
type Event struct {
	SchemaVersion    int      `json:"schema_version"`
	Stream           string   `json:"stream"`
	Timestamp        string   `json:"timestamp"`
	Stage            Stage    `json:"stage"`
	RequestID        string   `json:"request_id,omitempty"`
	RunID            string   `json:"run_id,omitempty"`
	TraceID          string   `json:"trace_id,omitempty"`
	SpanID           string   `json:"span_id,omitempty"`
	Category         Category `json:"category"`
	Action           string   `json:"action"`
	Actor            Actor    `json:"actor"`
	SourceIP         string   `json:"source_ip,omitempty"`
	UserAgent        string   `json:"user_agent,omitempty"`
	ResourceType     string   `json:"resource_type,omitempty"`
	ResourceID       string   `json:"resource_id,omitempty"`
	Bucket           string   `json:"bucket,omitempty"`
	Key              string   `json:"key,omitempty"`
	VersionID        string   `json:"version_id,omitempty"`
	BlobHash         string   `json:"blob_hash,omitempty"`
	BytesIn          int64    `json:"bytes_in,omitempty"`
	BytesOut         int64    `json:"bytes_out,omitempty"`
	StatusCode       int      `json:"status_code,omitempty"`
	ErrorCode        string   `json:"error_code,omitempty"`
	DurationMS       int64    `json:"duration_ms,omitempty"`
	BypassGovernance bool     `json:"bypass_governance,omitempty"`
	SSEMode          string   `json:"sse_mode,omitempty"`
	ForceDelete      bool     `json:"force_delete,omitempty"`
}

// ClassifyOutcome maps an audit event to a strictly bounded Prometheus outcome label
// ("success", "denied", or "error").
func ClassifyOutcome(ev Event) string {
	if ev.StatusCode == 401 || ev.StatusCode == 403 {
		return OutcomeDenied
	}
	switch ev.ErrorCode {
	case "AccessDenied", "SignatureDoesNotMatch", "InvalidAccessKeyId", "Unauthorized", "Forbidden":
		return OutcomeDenied
	}
	if ev.StatusCode >= 400 || ev.ErrorCode != "" {
		return OutcomeError
	}
	return OutcomeSuccess
}

// MetricsHook provides optional callbacks for recording strictly bounded Prometheus counters
// without creating import cycles between internal/audit and internal/metrics.
type MetricsHook struct {
	// OnEvent is called when an event is successfully written to at least one sink.
	OnEvent func(category Category, stage Stage, outcome string)
	// OnDropped is called when an event fails across all configured sinks.
	OnDropped func()
	// OnSinkError is called for each individual sink write failure with the safe sink name.
	OnSinkError func(sinkName string)
}

// StatusSnapshot is a safe, secret- and path-free summary of audit configuration and health
// suitable for GET /snowy/api/v1/status.
type StatusSnapshot struct {
	Enabled         bool      `json:"enabled"`
	Level           Level     `json:"level"`
	Mode            Mode      `json:"mode"`
	RedactPII       RedactPII `json:"redact_pii"`
	Sinks           []string  `json:"sinks"`
	Healthy         bool      `json:"healthy"`
	DroppedTotal    uint64    `json:"dropped_total"`
	SinkErrorsTotal uint64    `json:"sink_errors_total"`
}

// Config configures an audit Dispatcher.
type Config struct {
	// Level selects which categories are audited (defaults to LevelOff when empty).
	Level Level
	// Mode selects best-effort (default when empty) or strict 2-stage fail-closed delivery.
	Mode Mode
	// RedactPII selects none (default when empty), hmac, or omit handling for key and source_ip.
	RedactPII RedactPII
	// MasterKey is the persistent master key bytes used to derive the HKDF-SHA256 PII HMAC subkey.
	// Required when RedactPII == RedactHMAC.
	MasterKey []byte
	// Sinks is the ordered list of audit destinations. Required when Level != LevelOff.
	Sinks []Sink
	// Logger receives rate-limited diagnostic errors when sinks fail (defaults to slog.Default()).
	Logger *slog.Logger
	// Metrics receives bounded audit telemetry callbacks (optional).
	Metrics MetricsHook
	// Now overrides the clock for timestamps and error-log rate limiting (defaults to time.Now).
	Now func() time.Time
	// ErrorLogInterval sets the minimum interval between repeated sink-error diagnostic logs (default 30s).
	ErrorLogInterval time.Duration
}

// normalized returns a shallow copy of c with empty enum fields filled with their defaults.
func (c Config) normalized() Config {
	if c.Level == "" {
		c.Level = LevelOff
	}
	if c.Mode == "" {
		c.Mode = ModeBestEffort
	}
	if c.RedactPII == "" {
		c.RedactPII = RedactNone
	}
	return c
}

// Validate checks that the audit configuration is internally consistent and safe to start.
// It fails if any enum is unrecognized, if RedactPII == RedactHMAC without a persistent MasterKey,
// if Level != LevelOff with zero configured sinks, or if any sink is nil.
func (c Config) Validate() error {
	cfg := c.normalized()

	if !cfg.Level.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidLevel, cfg.Level)
	}
	if !cfg.Mode.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidMode, cfg.Mode)
	}
	if !cfg.RedactPII.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidRedactPII, cfg.RedactPII)
	}
	if cfg.RedactPII == RedactHMAC && len(cfg.MasterKey) == 0 {
		return ErrMissingMasterKey
	}
	if cfg.Level != LevelOff && len(cfg.Sinks) == 0 {
		return ErrNoSinks
	}
	for i, s := range cfg.Sinks {
		if s == nil {
			return fmt.Errorf("%w: index %d", ErrNilSink, i)
		}
	}
	return nil
}
