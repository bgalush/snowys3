package deviceauth

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgalush/snowys3/models"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestNormalizeUserCode(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		in   string
		want string
	}{
		{"WDJB-MJHT", "WDJBMJHT"},
		{"wdjb-mjht", "WDJBMJHT"},
		{"  wdjb  mjht \t\n", "WDJBMJHT"},
		{"2345-6789", "23456789"},
		{"ab-cd-ef-gh", "ABCDEFGH"},
	}
	for _, tc := range validCases {
		got, ok := NormalizeUserCode(tc.in)
		if !ok || got != tc.want {
			t.Errorf("NormalizeUserCode(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	invalidCases := []string{
		"",
		"WDJB-MJH",   // too short
		"WDJB-MJHT2", // too long
		"0DJB-MJHT",  // ambiguous '0'
		"ODJB-MJHT",  // ambiguous 'O'
		"1DJB-MJHT",  // ambiguous '1'
		"IDJB-MJHT",  // ambiguous 'I'
		"LDJB-MJHT",  // ambiguous 'L'
		"UDJB-MJHT",  // ambiguous 'U'
		"WDJB_MJHT",  // underscore disallowed
		"WDJB-MJH!",  // punctuation
		"WDJB-MJÉ2",  // non-ASCII
	}
	for _, raw := range invalidCases {
		if got, ok := NormalizeUserCode(raw); ok {
			t.Errorf("NormalizeUserCode(%q) = (%q, true), want invalid", raw, got)
		}
	}
}

func TestStartHashesDeviceCodeAndFormatsUserCode(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{Now: clk.Now})
	tokExp := clk.Now().Add(24 * time.Hour)

	res, err := store.Start(StartInput{
		TokenName:   "dev-laptop",
		ExpiresAt:   &tokExp,
		ClientLabel: "mbp.local",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if len(res.DeviceCode) < 32 {
		t.Fatalf("device_code too short: %q", res.DeviceCode)
	}
	if len(res.UserCode) != 9 || res.UserCode[4] != '-' {
		t.Fatalf("user_code = %q, want XXXX-XXXX", res.UserCode)
	}
	if _, ok := NormalizeUserCode(res.UserCode); !ok {
		t.Fatalf("generated user_code %q failed NormalizeUserCode", res.UserCode)
	}
	if res.ExpiresIn != 300 || res.Interval != 2 {
		t.Fatalf("ExpiresIn=%d Interval=%d, want 300/2", res.ExpiresIn, res.Interval)
	}

	// Raw device_code MUST never be stored as a map key; only its SHA-256 digest.
	store.mu.Lock()
	if _, rawExists := store.byDeviceHash[res.DeviceCode]; rawExists {
		store.mu.Unlock()
		t.Fatal("raw device_code was stored in memory map")
	}
	digest := HashDeviceCode(res.DeviceCode)
	if _, digestExists := store.byDeviceHash[digest]; !digestExists {
		store.mu.Unlock()
		t.Fatal("sha256(device_code) missing from memory map")
	}
	store.mu.Unlock()

	// Lookup accepts lowercase and space/hyphen variations.
	variant := " " + strings.ToLower(strings.ReplaceAll(res.UserCode, "-", " ")) + " "
	view, err := store.LookupByUserCode(variant)
	if err != nil {
		t.Fatalf("LookupByUserCode(%q): %v", variant, err)
	}
	if view.UserCode != res.UserCode || view.ClientLabel != "mbp.local" || view.TokenName != "dev-laptop" {
		t.Fatalf("unexpected view: %+v", view)
	}
	if view.TokenExpiresAt == nil || !view.TokenExpiresAt.Equal(tokExp) {
		t.Fatalf("TokenExpiresAt = %v, want %v", view.TokenExpiresAt, tokExp)
	}
}

func TestStoreCapacityCeilingAndExpirySweep(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{
		TTL:        5 * time.Minute,
		Interval:   2 * time.Second,
		MaxEntries: 3,
		Now:        clk.Now,
	})

	codes := make([]StartResult, 0, 3)
	for range 3 {
		res, err := store.Start(StartInput{})
		if err != nil {
			t.Fatalf("Start: %v", err)
		}
		codes = append(codes, res)
	}
	if store.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", store.Len())
	}

	if _, err := store.Start(StartInput{}); !errors.Is(err, ErrTooManyChallenges) {
		t.Fatalf("Start at capacity err = %v, want ErrTooManyChallenges", err)
	}

	// Advancing past TTL sweeps expired entries and reopens capacity.
	clk.Advance(5 * time.Minute)
	if store.Len() != 0 {
		t.Fatalf("Len() after expiry = %d, want 0", store.Len())
	}
	if _, err := store.Poll(codes[0].DeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("Poll expired err = %v, want ErrExpired", err)
	}
	if _, err := store.LookupByUserCode(codes[0].UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("LookupByUserCode expired err = %v, want ErrExpired", err)
	}

	if _, err := store.Start(StartInput{}); err != nil {
		t.Fatalf("Start after expiry sweep: %v", err)
	}
}

func TestPollSlowDownBackoffAndRecovery(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{
		TTL:      5 * time.Minute,
		Interval: 2 * time.Second,
		Now:      clk.Now,
	})

	started, err := store.Start(StartInput{})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// First poll is immediately allowed and returns pending.
	pr, err := store.Poll(started.DeviceCode)
	if err != nil || pr.Status != StatusPending || pr.Interval != 2 {
		t.Fatalf("first Poll = (%+v, %v), want pending interval=2", pr, err)
	}

	// Polling again after 1s (< 2s) triggers SlowDownError and backs off interval to 4s.
	clk.Advance(time.Second)
	_, err = store.Poll(started.DeviceCode)
	var slowErr *SlowDownError
	if !errors.As(err, &slowErr) {
		t.Fatalf("fast Poll err = %v, want *SlowDownError", err)
	}
	if slowErr.Interval != 4 || slowErr.RetryAfter != 4*time.Second {
		t.Fatalf("SlowDownError = %+v, want Interval=4 RetryAfter=4s", slowErr)
	}

	// Polling after 3s (< 4s) backs off further to 6s.
	clk.Advance(3 * time.Second)
	_, err = store.Poll(started.DeviceCode)
	if !errors.As(err, &slowErr) || slowErr.Interval != 6 {
		t.Fatalf("second fast Poll err = %v, want SlowDownError Interval=6", err)
	}

	// Waiting the full backed-off 6s succeeds with pending interval=6.
	clk.Advance(6 * time.Second)
	pr, err = store.Poll(started.DeviceCode)
	if err != nil || pr.Status != StatusPending || pr.Interval != 6 {
		t.Fatalf("recovered Poll = (%+v, %v), want pending interval=6", pr, err)
	}
}

func TestApproveSingleUsePickupAndTwoPhaseClaim(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{Now: clk.Now})

	started, err := store.Start(StartInput{TokenName: "cli-tok"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Simulate BeginApprove -> CancelApprove (e.g. duplicate token_name 409) -> retry BeginApprove -> CompleteApprove.
	view, claim, err := store.BeginApprove(started.UserCode)
	if err != nil || view.TokenName != "cli-tok" {
		t.Fatalf("BeginApprove = (%+v, %q, %v)", view, claim, err)
	}

	// While approving, a second concurrent BeginApprove sees ErrExpired (not pending) and Poll sees pending.
	if _, _, err := store.BeginApprove(started.UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("concurrent BeginApprove err = %v, want ErrExpired", err)
	}
	pr, err := store.Poll(started.DeviceCode)
	if err != nil || pr.Status != StatusPending {
		t.Fatalf("Poll during approving = (%+v, %v), want pending", pr, err)
	}

	// CancelApprove restores pending state so lookup and re-approval work.
	store.CancelApprove(claim)
	view, claim, err = store.BeginApprove(started.UserCode)
	if err != nil || view.UserCode != started.UserCode {
		t.Fatalf("retry BeginApprove = (%+v, %q, %v)", view, claim, err)
	}

	want := ApprovedResult{
		User:  models.User{ID: 7, Username: "alice", Kind: models.KindHuman, Role: models.RoleAdmin},
		Token: "snowy_tok_abc123_secretvalue",
		TokenInfo: models.APIToken{
			UserID:  7,
			TokenID: "abc123",
			Name:    "cli-tok",
		},
	}
	if err := store.CompleteApprove(claim, want); err != nil {
		t.Fatalf("CompleteApprove: %v", err)
	}

	// User code is retired immediately after approval.
	if _, err := store.LookupByUserCode(started.UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("LookupByUserCode after approval err = %v, want ErrExpired", err)
	}

	// PeekApproved sees safe metadata without consuming the approved entry.
	peekUID, peekTokID, peekOK := store.PeekApproved(started.DeviceCode)
	if !peekOK || peekUID != 7 || peekTokID != "abc123" {
		t.Fatalf("PeekApproved = (%d, %q, %v), want (7, abc123, true)", peekUID, peekTokID, peekOK)
	}
	if store.Len() != 1 {
		t.Fatalf("Len() after PeekApproved = %d, want 1", store.Len())
	}

	// First Poll returns approved result once and deletes the entry.
	pr, err = store.Poll(started.DeviceCode)
	if err != nil || pr.Status != StatusApproved || pr.Approved == nil {
		t.Fatalf("first Poll after approval = (%+v, %v)", pr, err)
	}
	if pr.Approved.Token != want.Token || pr.Approved.User.Username != "alice" || pr.Approved.TokenInfo.TokenID != "abc123" {
		t.Fatalf("unexpected ApprovedResult: %+v", pr.Approved)
	}
	if store.Len() != 0 {
		t.Fatalf("Len() after pickup = %d, want 0", store.Len())
	}

	// Second Poll returns uniform ErrExpired (single-use wiped).
	if _, err := store.Poll(started.DeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("second Poll after pickup err = %v, want ErrExpired", err)
	}
}

func TestDenySingleUseAndUnknownUniformity(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{Now: clk.Now})

	// Unknown or blank device_code returns ErrExpired uniformly.
	for _, unknown := range []string{"", "   ", "nonexistent-device-code"} {
		if _, err := store.Poll(unknown); !errors.Is(err, ErrExpired) {
			t.Fatalf("Poll(%q) err = %v, want ErrExpired", unknown, err)
		}
	}

	started, err := store.Start(StartInput{ClientLabel: "ssh-box"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	view, err := store.Deny(started.UserCode)
	if err != nil || view.ClientLabel != "ssh-box" {
		t.Fatalf("Deny = (%+v, %v)", view, err)
	}

	// Second Deny or Approve fails cleanly because user_code was retired.
	if _, err := store.Deny(started.UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("second Deny err = %v, want ErrExpired", err)
	}
	if err := store.Approve(started.UserCode, ApprovedResult{}); !errors.Is(err, ErrExpired) {
		t.Fatalf("Approve after Deny err = %v, want ErrExpired", err)
	}

	// First Poll returns ErrDenied and removes the entry; second Poll returns ErrExpired.
	if _, err := store.Poll(started.DeviceCode); !errors.Is(err, ErrDenied) {
		t.Fatalf("first Poll after Deny err = %v, want ErrDenied", err)
	}
	if store.Len() != 0 {
		t.Fatalf("Len() after denied pickup = %d, want 0", store.Len())
	}
	if _, err := store.Poll(started.DeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("second Poll after Deny err = %v, want ErrExpired", err)
	}
}

func TestStoreConcurrentAccessSingleUseRaceClean(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{Now: clk.Now, MaxEntries: 128})

	started, err := store.Start(StartInput{})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Race 16 concurrent Approve/Deny calls on the same user_code: exactly one must succeed.
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				if err := store.Approve(started.UserCode, ApprovedResult{Token: "snowy_tok_race_secret"}); err == nil {
					winners.Add(1)
				}
			} else {
				if _, err := store.Deny(started.UserCode); err == nil {
					winners.Add(1)
				}
			}
		}(i)
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("concurrent approve/deny winners = %d, want exactly 1", got)
	}

	// Race 16 concurrent Poll calls on the same device_code: at most one gets Approved or Denied, all others get ErrExpired.
	var pickups atomic.Int32
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := store.Poll(started.DeviceCode)
			if err == nil && res.Status == StatusApproved {
				pickups.Add(1)
				return
			}
			if errors.Is(err, ErrDenied) {
				pickups.Add(1)
				return
			}
			if !errors.Is(err, ErrExpired) {
				t.Errorf("unexpected Poll error: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := pickups.Load(); got != 1 {
		t.Fatalf("concurrent Poll terminal pickups = %d, want exactly 1", got)
	}
	if store.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", store.Len())
	}
}

func TestStoreExpireApproveRemovesChallengeImmediately(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	store := NewStore(Config{Now: clk.Now})

	started, err := store.Start(StartInput{})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	_, claim, err := store.BeginApprove(started.UserCode)
	if err != nil {
		t.Fatalf("BeginApprove: %v", err)
	}

	store.ExpireApprove(claim)

	if _, err := store.Poll(started.DeviceCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("Poll after ExpireApprove = %v, want ErrExpired", err)
	}
	if _, err := store.LookupByUserCode(started.UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("LookupByUserCode after ExpireApprove = %v, want ErrExpired", err)
	}
	if store.Len() != 0 {
		t.Fatalf("Len() = %d, want 0", store.Len())
	}
}
