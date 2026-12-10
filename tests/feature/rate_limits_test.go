package feature_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/database/factories"
	"github.com/bgalush/snowys3/models"
	"github.com/bgalush/snowys3/tests"
)

func TestBootstrapRateLimitByClientIP(t *testing.T) {
	t.Parallel()

	client := tests.New(t)
	client.FreezeSecond()
	var stderr bytes.Buffer
	if err := actions.EnsureStartupBootstrap(client.Context(), actions.StartupBootstrapConfig{
		Dev:    false,
		Stderr: &stderr,
	}); err != nil {
		t.Fatalf("EnsureStartupBootstrap: %v", err)
	}

	const ipA = "203.0.113.10"
	const ipB = "203.0.113.11"

	// 10 invalid attempts from ipA receive 401 Unauthorized.
	for i := range 10 {
		client.WithIP(ipA).PostJSON("/snowy/api/v1/bootstrap", map[string]any{
			"setup_token": "snowy_setup_wrongtoken1234567890",
			"username":    "admin",
			"password":    "valid-password-123",
		}).AssertUnauthorized()
		_ = i
	}

	// 11th attempt from ipA is rate-limited with 429 + Retry-After + X-RateLimit-*.
	client.WithIP(ipA).PostJSON("/snowy/api/v1/bootstrap", map[string]any{
		"setup_token": "snowy_setup_wrongtoken1234567890",
		"username":    "admin",
		"password":    "valid-password-123",
	}).AssertTooManyRequests().
		AssertHeaderPresent("Retry-After").
		AssertHeader("X-RateLimit-Limit", "10").
		AssertHeader("X-RateLimit-Remaining", "0").
		AssertHeaderPresent("X-RateLimit-Reset")

	// A different IP is unaffected by ipA's bucket.
	client.WithIP(ipB).PostJSON("/snowy/api/v1/bootstrap", map[string]any{
		"setup_token": "snowy_setup_wrongtoken1234567890",
		"username":    "admin",
		"password":    "valid-password-123",
	}).AssertUnauthorized()

	// After the 1-minute window elapses, ipA recovers cleanly.
	client.Travel(2 * time.Minute)
	client.WithIP(ipA).PostJSON("/snowy/api/v1/bootstrap", map[string]any{
		"setup_token": "snowy_setup_wrongtoken1234567890",
		"username":    "admin",
		"password":    "valid-password-123",
	}).AssertUnauthorized()
}

func TestExpensiveAdminEndpointsRateLimits(t *testing.T) {
	t.Parallel()

	t.Run("encryption rotate rate limit", func(t *testing.T) {
		t.Parallel()

		client := tests.New(t)
		client.FreezeSecond()
		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rl-rot-admin" })
		member := client.Create(factories.User, func(u *models.User) { u.Username = "rl-rot-member" })

		// Unauthorized caller receives 403 and does not consume admin quota.
		for range 12 {
			client.ActingAs(&member).PostJSON("/snowy/api/v1/encryption/rotate", nil).AssertForbidden()
		}

		// 10 authorized calls succeed or reach validation (not 429); 11th returns 429 + Retry-After.
		for range 10 {
			res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/encryption/rotate", nil)
			if res.Status == http.StatusTooManyRequests {
				t.Fatalf("unexpected early 429 on encryption/rotate")
			}
		}
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/encryption/rotate", nil).
			AssertTooManyRequests().
			AssertHeaderPresent("Retry-After").
			AssertHeader("X-RateLimit-Limit", "10").
			AssertHeader("X-RateLimit-Remaining", "0").
			AssertHeaderPresent("X-RateLimit-Reset")

		client.Travel(2 * time.Minute)
		res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/encryption/rotate", nil)
		if res.Status == http.StatusTooManyRequests {
			t.Fatalf("encryption/rotate stayed rate-limited after window elapsed")
		}
	})

	t.Run("backups create rate limit", func(t *testing.T) {
		t.Parallel()

		client := tests.New(t)
		client.FreezeSecond()
		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rl-bkp-admin" })
		member := client.Create(factories.User, func(u *models.User) { u.Username = "rl-bkp-member" })

		for range 12 {
			client.ActingAs(&member).PostJSON("/snowy/api/v1/backups", nil).AssertForbidden()
		}

		for range 10 {
			res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil)
			if res.Status == http.StatusTooManyRequests {
				t.Fatalf("unexpected early 429 on POST /backups")
			}
		}
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil).
			AssertTooManyRequests().
			AssertHeaderPresent("Retry-After").
			AssertHeader("X-RateLimit-Limit", "10").
			AssertHeader("X-RateLimit-Remaining", "0").
			AssertHeaderPresent("X-RateLimit-Reset")

		client.Travel(2 * time.Minute)
		res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/backups", nil)
		if res.Status == http.StatusTooManyRequests {
			t.Fatalf("POST /backups stayed rate-limited after window elapsed")
		}
	})

	t.Run("webhook test rate limit", func(t *testing.T) {
		t.Parallel()

		receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer receiver.Close()

		client := tests.New(t)
		client.FreezeSecond()
		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rl-wh-admin" })
		member := client.Create(factories.User, func(u *models.User) { u.Username = "rl-wh-member" })

		client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
			"name": "rl-hook",
			"url":  receiver.URL + "/hook",
		}).AssertCreated()

		for range 22 {
			client.ActingAs(&member).PostJSON("/snowy/api/v1/webhooks/rl-hook/test", nil).AssertForbidden()
		}

		for range 20 {
			client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks/rl-hook/test", nil).AssertOK()
		}
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks/rl-hook/test", nil).
			AssertTooManyRequests().
			AssertHeaderPresent("Retry-After").
			AssertHeader("X-RateLimit-Limit", "20").
			AssertHeader("X-RateLimit-Remaining", "0").
			AssertHeaderPresent("X-RateLimit-Reset")

		client.Travel(2 * time.Minute)
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/webhooks/rl-hook/test", nil).AssertOK()
	})

	t.Run("bucket scan rate limit", func(t *testing.T) {
		t.Parallel()

		client := tests.New(t)
		client.FreezeSecond()
		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rl-scan-admin" })
		member := client.Create(factories.User, func(u *models.User) { u.Username = "rl-scan-member" })

		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         "rl-scan-ft",
			"storage_type": "filetree",
		}).AssertCreated()

		for range 18 {
			client.ActingAs(&member).PostJSON("/snowy/api/v1/buckets/rl-scan-ft/scan", map[string]any{
				"dry_run": true,
			}).AssertForbidden()
		}

		for range 15 {
			client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rl-scan-ft/scan", map[string]any{
				"dry_run": true,
			}).AssertOK()
		}
		res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rl-scan-ft/scan", map[string]any{
			"dry_run": true,
		}).AssertTooManyRequests().
			AssertHeaderPresent("Retry-After").
			AssertHeader("X-RateLimit-Limit", "15").
			AssertHeader("X-RateLimit-Remaining", "0").
			AssertHeaderPresent("X-RateLimit-Reset")
		if !strings.Contains(res.Body, "Too Many Attempts") {
			t.Fatalf("unexpected 429 body: %s", res.Body)
		}

		client.Travel(2 * time.Minute)
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rl-scan-ft/scan", map[string]any{
			"dry_run": true,
		}).AssertOK()
	})

	t.Run("bucket lifecycle run rate limit", func(t *testing.T) {
		t.Parallel()

		client := tests.New(t)
		client.FreezeSecond()
		admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rl-lc-admin" })
		member := client.Create(factories.User, func(u *models.User) { u.Username = "rl-lc-member" })

		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
			"name":         "rl-lc-bkt",
			"storage_type": "cas",
		}).AssertCreated()

		for range 18 {
			client.ActingAs(&member).PostJSON("/snowy/api/v1/buckets/rl-lc-bkt/lifecycle/run", map[string]any{
				"dry_run": true,
			}).AssertForbidden()
		}

		for range 15 {
			client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rl-lc-bkt/lifecycle/run", map[string]any{
				"dry_run": true,
			}).AssertOK()
		}
		res := client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rl-lc-bkt/lifecycle/run", map[string]any{
			"dry_run": true,
		}).AssertTooManyRequests().
			AssertHeaderPresent("Retry-After").
			AssertHeader("X-RateLimit-Limit", "15").
			AssertHeader("X-RateLimit-Remaining", "0").
			AssertHeaderPresent("X-RateLimit-Reset")
		if !strings.Contains(res.Body, "Too Many Attempts") {
			t.Fatalf("unexpected 429 body: %s", res.Body)
		}

		client.Travel(2 * time.Minute)
		client.ActingAs(&admin).PostJSON("/snowy/api/v1/buckets/rl-lc-bkt/lifecycle/run", map[string]any{
			"dry_run": true,
		}).AssertOK()
	})
}
