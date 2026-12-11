---
title: Logging & Audit
weight: 2
---

SnowyS3 separates operational diagnostics from the security and data-plane audit trail, keeping audit logs completely off SQLite so S3 reads remain lock-free and logs survive database failures.

## Three-stream logging model

| Stream | Destination | Format | Purpose |
| :--- | :--- | :--- | :--- |
| **Diagnostics** | `stderr` (always) | `json` in prod, `text` in `--dev` | Startup/shutdown summaries, errors, background workers, and rate-limited audit sink errors |
| **Audit (stdout)** | `stdout` (default when no file or webhook sink is set) | Append-only JSONL (`"stream": "audit"`) | 12-factor container and `journald` log collection |
| **Audit (file)** | `--audit-log-path` (`0600` files) | Append-only JSONL | Dedicated local log with built-in rotation and `SIGHUP` reopen |
| **Audit (webhook)** | `--audit-webhook-url` | NDJSON (`application/x-ndjson`) | Direct shipping to a SIEM or HTTP log collector |

Every log line propagates shared correlation fields: `request_id` (matching `x-amz-request-id` and `X-Request-Id`), `run_id` (for background workers and `snowy restore`), `job_id`, `workflow_run`, and optional W3C `traceparent` (`trace_id` / `span_id`).

---

## Audit levels

Control which events are recorded with `--audit-level`:

| Level | Events captured | Notes |
| :--- | :--- | :--- |
| `off` | None | Default in `--dev` mode |
| `control` | Control-Plane activity | Login/auth failures, browser device login actions (excluding normal `202` pending polls), users, tokens, S3 keys, grants, bucket config, key rotation, backups |
| `mutations` | Control + data & system mutations | **Production default.** Captures every Control-Plane change, S3 write/delete/tag/lock change, and background mutation (sweeper, scrubber, lifecycle, watcher, restore) without read noise |
| `all` | Everything above + S3 reads | Adds `GetObject`, `HeadObject`, listings, `GetObjectAttributes`, and `GetObjectTagging` (including anonymous and presigned traffic) with zero SQLite writes |

---

## Delivery modes: best-effort vs. strict

- **`--audit-mode=best-effort`** *(default)*: Writes one `"stage": "outcome"` record after each audited operation without `fsync`. If a sink fails, SnowyS3 marks `audit.healthy: false` on `/snowy/api/v1/status`, logs a rate-limited error, and increments Prometheus error counters—never blocking traffic.
- **`--audit-mode=strict`**: Vault-style two-stage fail-closed auditing:
  1. Writes `"stage": "intent"` synchronously (with `fsync` on file sinks) *before* mutating state.
  2. Writes `"stage": "outcome"` synchronously after the operation finishes.
  3. **Multi-sink quorum:** Dispatch succeeds if at least one configured sink succeeds (for example, pairing `--audit-log-path` with `--audit-stdout=true` so a full audit disk fails over to stdout).
  4. **Fail-closed rejection:** If *all* configured sinks fail during `intent`, SnowyS3 rejects the request with `503 Service Unavailable` before mutating anything. `/snowy/healthz` and `/snowy/readyz` remain exempt so orchestrators stay healthy.
  5. **Background safety:** Under `strict`, destructive workers (orphan sweeper and lifecycle expiration) pause deletions for that cycle if all audit sinks fail and retry on the next tick.

---

## Secret redaction and PII hashing

An always-on denylist strips sensitive material from both diagnostic and audit logs: `Authorization` headers, SigV4 signatures, session tokens, `device_code` values, SSE-C keys, Bearer tokens, cookies, passwords, master keys, and request/response bodies are never logged.

If object keys or client IPs are considered PII in your environment, configure `--audit-redact-pii`:

- **`none`** *(default)*: Emits `key` and `source_ip` verbatim (control characters sanitized).
- **`hmac`**: Replaces non-empty `key` and `source_ip` with deterministic `hmac-sha256:<hex>` digests derived from `--master-key` via HKDF-SHA256. Requires a persistent `--master-key` (even in `--dev`).
- **`omit`**: Removes `key` and `source_ip` from audit records completely.

When investigating `hmac`-redacted logs, use the offline `snowy audit hash` utility to compute matching lookup tokens without touching SQLite or the network:

```sh
# Hash a single object key or IP
snowy audit hash hr/alice-passport.pdf --master-key-file /etc/snowy/master-key

# Batch-hash from stdin
printf "hr/alice-passport.pdf\n203.0.113.42\n" | \
  SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key snowy audit hash --stdin

# Search rotated logs for the resulting digest
zgrep "hmac-sha256:<digest>" /var/log/snowy/audit.jsonl*
```

---

## Audit webhook sink

Set `--audit-webhook-url` to stream canonical `schema_version: 1` NDJSON records directly to a SIEM or HTTP collector:

```sh
SNOWY_SERVER_AUDIT_WEBHOOK_URL=https://siem.example.com/snowy/audit \
SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE=/etc/snowy/audit-webhook.secret \
SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl \
snowy serve --data-dir /var/lib/snowy --audit-level mutations
```

- **Sink routing:** Setting `--audit-webhook-url` disables default `stdout` unless `--audit-stdout=true` is also set. It combines cleanly with `--audit-log-path` and `--audit-stdout=true` for multi-sink quorum.
- **Batching vs. synchronous quorum:** In `best-effort` mode, events buffer in memory (`4096` capacity) and flush on `--audit-webhook-batch-size` (default `100`), `--audit-webhook-flush-interval` (default `2s`), or graceful shutdown. In `strict` mode, each audited event performs an immediate 1-event synchronous POST participating in quorum.
- **Authentication and SSRF policy:** Supports Standard Webhooks HMAC-SHA256 signing (`--audit-webhook-secret-file`) and Bearer auth (`--audit-webhook-token-file`), and enforces the same fail-closed HTTPS, disabled-redirect, and dial-time IP filtering rules as [Webhooks & Notifications](../../guides/webhooks-and-notifications/). Raw URLs and secrets are never exposed on `/snowy/api/v1/status` or `/snowy/metrics`.

---

## Audit file rotation and `logrotate`

When `--audit-log-path` is set, SnowyS3 creates parent directories (`0750`) and log files (`0600`) and rotates automatically using pure-Go rotation controlled by `--audit-log-max-size` (`100MiB`), `--audit-log-max-backups` (`10`), `--audit-log-max-age` (`30d`), and `--audit-log-compress` (`true`).

To use system `logrotate` instead, set `--audit-log-max-size=0` and send `SIGHUP` after rotating—SnowyS3 reopens the file without dropping active connections:

```text
# /etc/logrotate.d/snowy-audit
/var/log/snowy/audit.jsonl {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    create 0600 snowy snowy
    postrotate
        systemctl kill -s HUP snowy.service
    endscript
}
```
