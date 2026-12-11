package feature_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"go.laravel.com/laraveltest"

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
	badPayload := map[string]any{
		"setup_token": "snowy_setup_wrongtoken1234567890",
		"username":    "admin",
		"password":    "valid-password-123",
	}

	for range 10 {
		client.WithIP(ipA).PostJSON("/snowy/api/v1/bootstrap", badPayload).AssertUnauthorized()
	}

	client.WithIP(ipA).PostJSON("/snowy/api/v1/bootstrap", badPayload).
		AssertTooManyRequests().
		AssertHeaderPresent("Retry-After").
		AssertHeader("X-RateLimit-Limit", "10").
		AssertHeader("X-RateLimit-Remaining", "0").
		AssertHeaderPresent("X-RateLimit-Reset")

	// A different IP is unaffected by ipA's bucket.
	client.WithIP(ipB).PostJSON("/snowy/api/v1/bootstrap", badPayload).AssertUnauthorized()

	// After the 1-minute window elapses, ipA recovers cleanly.
	client.Travel(2 * time.Minute)
	client.WithIP(ipA).PostJSON("/snowy/api/v1/bootstrap", badPayload).AssertUnauthorized()
}

func TestExpensiveAdminEndpointsRateLimits(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		path         string
		body         any
		limit        int
		requireOK    bool
		checkBody429 bool
		setup        func(t *testing.T, client *laraveltest.Client, admin *models.User)
	}{
		{
			name:  "encryption rotate rate limit",
			path:  "/snowy/api/v1/encryption/rotate",
			limit: 10,
		},
		{
			name:  "backups create rate limit",
			path:  "/snowy/api/v1/backups",
			limit: 10,
		},
		{
			name:      "webhook test rate limit",
			path:      "/snowy/api/v1/webhooks/rl-hook/test",
			limit:     20,
			requireOK: true,
			setup: func(t *testing.T, client *laraveltest.Client, admin *models.User) {
				receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(receiver.Close)
				client.ActingAs(admin).PostJSON("/snowy/api/v1/webhooks", map[string]any{
					"name": "rl-hook", "url": receiver.URL + "/hook",
				}).AssertCreated()
			},
		},
		{
			name:         "bucket scan rate limit",
			path:         "/snowy/api/v1/buckets/rl-scan-ft/scan",
			body:         map[string]any{"dry_run": true},
			limit:        15,
			requireOK:    true,
			checkBody429: true,
			setup: func(_ *testing.T, client *laraveltest.Client, admin *models.User) {
				client.ActingAs(admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
					"name": "rl-scan-ft", "storage_type": "filetree",
				}).AssertCreated()
			},
		},
		{
			name:         "bucket lifecycle run rate limit",
			path:         "/snowy/api/v1/buckets/rl-lc-bkt/lifecycle/run",
			body:         map[string]any{"dry_run": true},
			limit:        15,
			requireOK:    true,
			checkBody429: true,
			setup: func(_ *testing.T, client *laraveltest.Client, admin *models.User) {
				client.ActingAs(admin).PostJSON("/snowy/api/v1/buckets", map[string]any{
					"name": "rl-lc-bkt", "storage_type": "cas",
				}).AssertCreated()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := tests.New(t)
			client.FreezeSecond()
			admin := client.Create(factories.Admin, func(u *models.User) { u.Username = "rl-admin" })
			member := client.Create(factories.User, func(u *models.User) { u.Username = "rl-member" })
			if tc.setup != nil {
				tc.setup(t, client, &admin)
			}

			// Unauthorized callers receive 403 and do not consume admin quota.
			for range tc.limit + 2 {
				client.ActingAs(&member).PostJSON(tc.path, tc.body).AssertForbidden()
			}

			for range tc.limit {
				res := client.ActingAs(&admin).PostJSON(tc.path, tc.body)
				if tc.requireOK {
					res.AssertOK()
				} else if res.Status == http.StatusTooManyRequests {
					t.Fatalf("unexpected early 429 on %s", tc.path)
				}
			}

			res := client.ActingAs(&admin).PostJSON(tc.path, tc.body).
				AssertTooManyRequests().
				AssertHeaderPresent("Retry-After").
				AssertHeader("X-RateLimit-Limit", strconv.Itoa(tc.limit)).
				AssertHeader("X-RateLimit-Remaining", "0").
				AssertHeaderPresent("X-RateLimit-Reset")
			if tc.checkBody429 {
				assertBodyContains(t, res.Body, "Too Many Attempts")
			}

			client.Travel(2 * time.Minute)
			after := client.ActingAs(&admin).PostJSON(tc.path, tc.body)
			if tc.requireOK {
				after.AssertOK()
			} else if after.Status == http.StatusTooManyRequests {
				t.Fatalf("%s stayed rate-limited after window elapsed", tc.path)
			}
		})
	}
}
