package deviceauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/bgalush/snowys3/models"
)

const (
	// DefaultTTL is the default lifetime of a pending device authorization challenge.
	DefaultTTL = 5 * time.Minute
	// DefaultInterval is the default minimum polling cadence for device token exchange.
	DefaultInterval = 2 * time.Second
	// DefaultMaxEntries caps concurrent in-memory device authorization challenges.
	DefaultMaxEntries = 1024
	// DefaultMaxBackoff caps the slow-down backoff polling interval.
	DefaultMaxBackoff = 10 * time.Second

	// UserCodeAlphabet is the 30-character unambiguous alphabet used to generate user codes
	// (excludes 0, O, 1, I, L, and U to prevent visual confusion).
	UserCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ"

	userCodeLen      = 8
	deviceCodeBytes  = 32
	maxCodeGenTries  = 16
	maxBackoffFactor = 5
)

var (
	// ErrExpired indicates an unknown, expired, or already-consumed device challenge.
	ErrExpired = errors.New("deviceauth: challenge expired or unknown")
	// ErrDenied indicates the user explicitly denied the device authorization challenge.
	ErrDenied = errors.New("deviceauth: challenge denied")
	// ErrTooManyChallenges indicates the bounded in-memory challenge store is at capacity.
	ErrTooManyChallenges = errors.New("deviceauth: too many pending device challenges")
	// ErrAlreadyResolved indicates the challenge is no longer pending approval or denial.
	ErrAlreadyResolved = errors.New("deviceauth: challenge already resolved")
)

// SlowDownError reports that the client polled faster than the allowed cadence.
type SlowDownError struct {
	Interval   int
	RetryAfter time.Duration
}

func (e *SlowDownError) Error() string {
	return fmt.Sprintf("deviceauth: polling too frequently; wait %d seconds", e.Interval)
}

// Config configures an in-memory device authorization Store.
type Config struct {
	TTL        time.Duration
	Interval   time.Duration
	MaxEntries int
	Now        func() time.Time
}

// StartInput carries optional client metadata attached to a new device challenge.
type StartInput struct {
	TokenName   string
	ExpiresAt   *time.Time
	ClientLabel string
}

// StartResult is returned once when creating a new device challenge.
type StartResult struct {
	DeviceCode string
	UserCode   string
	ExpiresIn  int
	Interval   int
	ExpiresAt  time.Time
}

// ChallengeView is a safe, secret-free snapshot of a pending challenge for browser confirmation.
type ChallengeView struct {
	UserCode       string
	ClientLabel    string
	TokenName      string
	TokenExpiresAt *time.Time
	ExpiresAt      time.Time
}

// ApprovedResult holds the minted Control-Plane session delivered once to the polling CLI.
type ApprovedResult struct {
	User      models.User     `json:"user"`
	Token     string          `json:"token"`
	TokenInfo models.APIToken `json:"token_info"`
}

// PollStatus describes a non-error outcome from Store.Poll.
type PollStatus string

const (
	StatusPending  PollStatus = "pending"
	StatusApproved PollStatus = "approved"
)

// PollResult carries the state returned by Store.Poll.
type PollResult struct {
	Status   PollStatus
	Interval int
	Approved *ApprovedResult
}

type challengeState int

const (
	statePending challengeState = iota
	stateApproving
	stateApproved
	stateDenied
)

type challengeEntry struct {
	deviceHash     string
	normUserCode   string
	clientLabel    string
	tokenName      string
	tokenExpiresAt *time.Time
	createdAt      time.Time
	expiresAt      time.Time
	interval       time.Duration
	lastPolledAt   time.Time
	state          challengeState
	approved       *ApprovedResult
}

func (e *challengeEntry) view() ChallengeView {
	var tokExp *time.Time
	if e.tokenExpiresAt != nil {
		cp := *e.tokenExpiresAt
		tokExp = &cp
	}
	return ChallengeView{
		UserCode:       FormatUserCode(e.normUserCode),
		ClientLabel:    e.clientLabel,
		TokenName:      e.tokenName,
		TokenExpiresAt: tokExp,
		ExpiresAt:      e.expiresAt,
	}
}

// Store holds bounded, TTL-expiring device authorization challenges in RAM.
type Store struct {
	mu          sync.Mutex
	ttl         time.Duration
	interval    time.Duration
	maxInterval time.Duration
	maxEntries  int
	now         func() time.Time

	byDeviceHash map[string]*challengeEntry
	byUserCode   map[string]string
}

// NewStore creates a bounded, TTL-swept in-memory device authorization Store.
func NewStore(cfg Config) *Store {
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	maxInterval := max(DefaultMaxBackoff, interval*maxBackoffFactor)
	if interval < DefaultInterval {
		maxInterval = interval * maxBackoffFactor
	}

	return &Store{
		ttl:          ttl,
		interval:     interval,
		maxInterval:  maxInterval,
		maxEntries:   maxEntries,
		now:          nowFn,
		byDeviceHash: make(map[string]*challengeEntry),
		byUserCode:   make(map[string]string),
	}
}

// Start creates a new pending device challenge, returning the raw device_code once
// and storing only its SHA-256 digest in memory.
func (s *Store) Start(in StartInput) (StartResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.sweepLocked(now)

	if len(s.byDeviceHash) >= s.maxEntries {
		return StartResult{}, ErrTooManyChallenges
	}

	rawDeviceCode, deviceHash, err := s.generateUniqueDeviceCodeLocked()
	if err != nil {
		return StartResult{}, err
	}
	normUserCode, err := s.generateUniqueUserCodeLocked()
	if err != nil {
		return StartResult{}, err
	}

	var tokExp *time.Time
	if in.ExpiresAt != nil {
		cp := *in.ExpiresAt
		tokExp = &cp
	}

	expiresAt := now.Add(s.ttl)
	entry := &challengeEntry{
		deviceHash:     deviceHash,
		normUserCode:   normUserCode,
		clientLabel:    in.ClientLabel,
		tokenName:      in.TokenName,
		tokenExpiresAt: tokExp,
		createdAt:      now,
		expiresAt:      expiresAt,
		interval:       s.interval,
		state:          statePending,
	}
	s.byDeviceHash[deviceHash] = entry
	s.byUserCode[normUserCode] = deviceHash

	return StartResult{
		DeviceCode: rawDeviceCode,
		UserCode:   FormatUserCode(normUserCode),
		ExpiresIn:  ceilSeconds(s.ttl),
		Interval:   ceilSeconds(s.interval),
		ExpiresAt:  expiresAt,
	}, nil
}

// LookupByUserCode returns a safe snapshot of an active, pending challenge matching userCode.
func (s *Store) LookupByUserCode(userCode string) (ChallengeView, error) {
	norm, ok := NormalizeUserCode(userCode)
	if !ok {
		return ChallengeView{}, ErrExpired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.pendingByUserCodeLocked(norm)
	if !ok {
		return ChallengeView{}, ErrExpired
	}
	return entry.view(), nil
}

// BeginApprove atomically claims a pending challenge for token minting outside the store lock.
// Callers must follow with either CompleteApprove or CancelApprove using the returned claim handle.
func (s *Store) BeginApprove(userCode string) (ChallengeView, string, error) {
	norm, ok := NormalizeUserCode(userCode)
	if !ok {
		return ChallengeView{}, "", ErrExpired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.pendingByUserCodeLocked(norm)
	if !ok {
		return ChallengeView{}, "", ErrExpired
	}
	entry.state = stateApproving
	return entry.view(), entry.deviceHash, nil
}

// CompleteApprove finalizes a claimed challenge with the minted token result and retires its user_code.
func (s *Store) CompleteApprove(claim string, result ApprovedResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.byDeviceHash[claim]
	if !ok {
		return ErrExpired
	}
	if entry.state != stateApproving {
		return ErrAlreadyResolved
	}

	cp := result
	entry.approved = &cp
	entry.state = stateApproved
	delete(s.byUserCode, entry.normUserCode)
	return nil
}

// CancelApprove releases a claimed challenge back to pending state when token minting fails
// (for example, on a 409 duplicate token_name conflict).
func (s *Store) CancelApprove(claim string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.byDeviceHash[claim]
	if !ok || entry.state != stateApproving {
		return
	}
	entry.state = statePending
}

// ExpireApprove removes an in-progress approval claim permanently (for example,
// when token parameters such as expires_at are deterministically invalid) so the
// polling CLI immediately receives ErrExpired instead of waiting until TTL.
func (s *Store) ExpireApprove(claim string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.byDeviceHash[claim]
	if !ok || entry.state != stateApproving {
		return
	}
	s.deleteEntryLocked(entry)
}

// Approve atomically marks a pending challenge approved with result and retires its user_code.
func (s *Store) Approve(userCode string, result ApprovedResult) error {
	norm, ok := NormalizeUserCode(userCode)
	if !ok {
		return ErrExpired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.pendingByUserCodeLocked(norm)
	if !ok {
		return ErrExpired
	}

	cp := result
	entry.approved = &cp
	entry.state = stateApproved
	delete(s.byUserCode, entry.normUserCode)
	return nil
}

// Deny marks a pending challenge denied, retiring its user_code while retaining the
// denied state until the polling CLI picks it up once or the TTL expires.
func (s *Store) Deny(userCode string) (ChallengeView, error) {
	norm, ok := NormalizeUserCode(userCode)
	if !ok {
		return ChallengeView{}, ErrExpired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, ok := s.pendingByUserCodeLocked(norm)
	if !ok {
		return ChallengeView{}, ErrExpired
	}

	view := entry.view()
	entry.state = stateDenied
	entry.approved = nil
	delete(s.byUserCode, entry.normUserCode)
	return view, nil
}

// PeekApproved reports whether rawDeviceCode currently refers to a non-expired approved
// challenge without consuming it, returning safe metadata for strict-mode pre-pickup audit intent.
func (s *Store) PeekApproved(rawDeviceCode string) (userID int64, tokenID string, ok bool) {
	if strings.TrimSpace(rawDeviceCode) == "" {
		return 0, "", false
	}
	deviceHash := HashDeviceCode(rawDeviceCode)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())

	entry, exists := s.byDeviceHash[deviceHash]
	if !exists || entry.state != stateApproved || entry.approved == nil {
		return 0, "", false
	}
	return entry.approved.User.ID, entry.approved.TokenInfo.TokenID, true
}

// Poll checks the status of rawDeviceCode. Approved and denied challenges are single-use
// and deleted immediately upon pickup; unknown or expired codes uniformly return ErrExpired.
func (s *Store) Poll(rawDeviceCode string) (PollResult, error) {
	if strings.TrimSpace(rawDeviceCode) == "" {
		return PollResult{}, ErrExpired
	}
	deviceHash := HashDeviceCode(rawDeviceCode)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.sweepLocked(now)

	entry, ok := s.byDeviceHash[deviceHash]
	if !ok {
		return PollResult{}, ErrExpired
	}

	switch entry.state {
	case stateApproved:
		approved := *entry.approved
		s.deleteEntryLocked(entry)
		return PollResult{
			Status:   StatusApproved,
			Approved: &approved,
		}, nil
	case stateDenied:
		s.deleteEntryLocked(entry)
		return PollResult{}, ErrDenied
	case statePending, stateApproving:
		if !entry.lastPolledAt.IsZero() && now.Sub(entry.lastPolledAt) < entry.interval {
			entry.interval = min(entry.interval+s.interval, s.maxInterval)
			entry.lastPolledAt = now
			return PollResult{}, &SlowDownError{
				Interval:   ceilSeconds(entry.interval),
				RetryAfter: entry.interval,
			}
		}
		entry.lastPolledAt = now
		return PollResult{
			Status:   StatusPending,
			Interval: ceilSeconds(entry.interval),
		}, nil
	default:
		s.deleteEntryLocked(entry)
		return PollResult{}, ErrExpired
	}
}

// Len returns the number of active (non-expired) challenges currently held in memory.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(s.now())
	return len(s.byDeviceHash)
}

// NormalizeUserCode uppercases raw, strips whitespace and hyphens, and validates that
// the result is an 8-character code drawn strictly from UserCodeAlphabet.
func NormalizeUserCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(userCodeLen)
	for _, r := range raw {
		if unicode.IsSpace(r) || r == '-' {
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		if r > unicode.MaxASCII || !strings.ContainsRune(UserCodeAlphabet, r) {
			return "", false
		}
		if b.Len() >= userCodeLen {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != userCodeLen {
		return "", false
	}
	return b.String(), true
}

// FormatUserCode formats a normalized 8-character user code as XXXX-XXXX.
func FormatUserCode(normalized string) string {
	if len(normalized) != userCodeLen {
		return normalized
	}
	return normalized[:4] + "-" + normalized[4:]
}

// HashDeviceCode returns the lowercase hex SHA-256 digest of a raw device code.
func HashDeviceCode(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Store) pendingByUserCodeLocked(norm string) (*challengeEntry, bool) {
	deviceHash, ok := s.byUserCode[norm]
	if !ok {
		return nil, false
	}
	entry, ok := s.byDeviceHash[deviceHash]
	if !ok || entry.state != statePending {
		return nil, false
	}
	return entry, true
}

func (s *Store) sweepLocked(now time.Time) {
	for _, entry := range s.byDeviceHash {
		if !now.Before(entry.expiresAt) {
			s.deleteEntryLocked(entry)
		}
	}
}

func (s *Store) deleteEntryLocked(entry *challengeEntry) {
	if entry == nil {
		return
	}
	delete(s.byDeviceHash, entry.deviceHash)
	if mapped, ok := s.byUserCode[entry.normUserCode]; ok && mapped == entry.deviceHash {
		delete(s.byUserCode, entry.normUserCode)
	}
	entry.approved = nil
}

func (s *Store) generateUniqueDeviceCodeLocked() (string, string, error) {
	buf := make([]byte, deviceCodeBytes)
	for range maxCodeGenTries {
		if _, err := rand.Read(buf); err != nil {
			return "", "", fmt.Errorf("deviceauth: generate device_code: %w", err)
		}
		raw := base64.RawURLEncoding.EncodeToString(buf)
		digest := HashDeviceCode(raw)
		if _, exists := s.byDeviceHash[digest]; !exists {
			return raw, digest, nil
		}
	}
	return "", "", errors.New("deviceauth: failed to generate unique device_code")
}

func (s *Store) generateUniqueUserCodeLocked() (string, error) {
	for range maxCodeGenTries {
		code, err := randomAlphabetCode(userCodeLen, UserCodeAlphabet)
		if err != nil {
			return "", fmt.Errorf("deviceauth: generate user_code: %w", err)
		}
		if _, exists := s.byUserCode[code]; !exists {
			return code, nil
		}
	}
	return "", errors.New("deviceauth: failed to generate unique user_code")
}

func randomAlphabetCode(length int, alphabet string) (string, error) {
	n := len(alphabet)
	maxByte := 256 - (256 % n)
	out := make([]byte, length)
	buf := make([]byte, length*2)

	i := 0
	for i < length {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= maxByte {
				continue
			}
			out[i] = alphabet[int(b)%n]
			i++
			if i == length {
				break
			}
		}
	}
	return string(out), nil
}

func ceilSeconds(d time.Duration) int {
	sec := int(math.Ceil(d.Seconds()))
	if sec < 1 {
		return 1
	}
	return sec
}
