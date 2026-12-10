package actions

import (
	"context"
	"fmt"
	"strings"

	"go.laravel.com/rate"

	"github.com/bgalush/snowys3/models"
)

var (
	bootstrapIPLimit = rate.PerMinute(10)

	adminRotateActorLimit     = rate.PerMinute(10)
	adminRotateGlobalLimit    = rate.PerMinute(20)
	adminBackupActorLimit     = rate.PerMinute(10)
	adminBackupGlobalLimit    = rate.PerMinute(20)
	adminWebhookActorLimit    = rate.PerMinute(20)
	adminWebhookGlobalLimit   = rate.PerMinute(40)
	adminScanActorLimit       = rate.PerMinute(15)
	adminScanGlobalLimit      = rate.PerMinute(30)
	adminLifecycleActorLimit  = rate.PerMinute(15)
	adminLifecycleGlobalLimit = rate.PerMinute(30)
)

// EnforceBootstrapRateLimit caps POST /snowy/api/v1/bootstrap attempts per client IP
// before setup-token verification or password hashing to prevent brute-force and DoS.
func EnforceBootstrapRateLimit(ctx context.Context, clientIP string) error {
	ip := strings.TrimSpace(clientIP)
	if ip == "" {
		ip = "unknown"
	}
	if _, err := rate.Attempt(ctx, "bootstrap:ip:"+ip, bootstrapIPLimit); err != nil {
		actionLogger(ctx).WarnContext(ctx, "bootstrap rate limit exceeded", "client_ip", ip)
		return err
	}
	return nil
}

// EnforceBucketScanRateLimit enforces per-actor and global rate limits on
// POST /snowy/api/v1/buckets/{bucket}/scan (both dry_run and durable workflow runs).
func EnforceBucketScanRateLimit(ctx context.Context) error {
	return enforceExpensiveActionRateLimit(ctx, "bucket_scan", adminScanActorLimit, adminScanGlobalLimit)
}

// EnforceBucketLifecycleRunRateLimit enforces per-actor and global rate limits on
// POST /snowy/api/v1/buckets/{bucket}/lifecycle/run (both dry_run and live runs).
func EnforceBucketLifecycleRunRateLimit(ctx context.Context) error {
	return enforceExpensiveActionRateLimit(ctx, "bucket_lifecycle_run", adminLifecycleActorLimit, adminLifecycleGlobalLimit)
}

func enforceExpensiveActionRateLimit(ctx context.Context, actionName string, actorLimit, globalLimit rate.Limit) error {
	actorKey := fmt.Sprintf("admin:%s:actor:anonymous", actionName)
	if user := models.CurrentUser(ctx); user != nil {
		actorKey = fmt.Sprintf("admin:%s:actor:%d", actionName, user.ID)
	}
	globalKey := fmt.Sprintf("admin:%s:global", actionName)

	if _, err := rate.Check(ctx, actorKey, actorLimit); err != nil {
		actionLogger(ctx).WarnContext(ctx, "rate limit exceeded", "action", actionName, "scope", "actor")
		return err
	}
	if _, err := rate.Check(ctx, globalKey, globalLimit); err != nil {
		actionLogger(ctx).WarnContext(ctx, "rate limit exceeded", "action", actionName, "scope", "global")
		return err
	}
	if _, err := rate.Attempt(ctx, actorKey, actorLimit); err != nil {
		actionLogger(ctx).WarnContext(ctx, "rate limit exceeded", "action", actionName, "scope", "actor")
		return err
	}
	if _, err := rate.Attempt(ctx, globalKey, globalLimit); err != nil {
		actionLogger(ctx).WarnContext(ctx, "rate limit exceeded", "action", actionName, "scope", "global")
		return err
	}
	return nil
}
