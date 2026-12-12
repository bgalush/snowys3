---
title: Logging & Audit
weight: 4
---

SnowyS3 separates operational diagnostics from the security and data-plane audit trail, keeping audit logs completely off SQLite so S3 reads remain lock-free and logs survive database failures.

## Three-stream logging model

| Stream | Destination | Format | Purpose |
| :--- | :--- | :--- | :--- |
| **Diagnostics** | `stderr`, always | JSON in prod, text in dev | Startup summaries, errors, background workers, and rate-limited audit sink errors |
| **Audit stdout** | `stdout`, default when no other sink is set | Append-only JSONL | 12-factor container and journald log collection |
| **Audit file** | `--audit-log-path`, mode 0600 | Append-only JSONL | Dedicated local log with built-in rotation and `SIGHUP` reopen |
| **Audit webhook** | `--audit-webhook-url` | NDJSON | Direct shipping to a SIEM or HTTP log collector |

Every log line propagates shared correlation fields: `request_id` matching `x-amz-request-id` and `X-Request-Id`, `run_id` for background workers and restore runs, `job_id`, `workflow_run`, and optional W3C `traceparent` trace and span IDs.

---

## Audit levels

Control which events are recorded with `--audit-level`:

| Level | Events captured | Notes |
| :--- | :--- | :--- |
| `off` | None | Default in dev mode |
| `control` | Control-Plane activity | Login and auth failures, browser device approvals, users, tokens, S3 keys, grants, bucket config, key rotation, backups |
| `mutations` | Control + data and system mutations | **Production default.** Captures every Control-Plane change, S3 write/delete/tag/lock change, and background mutation without read noise |
| `all` | Everything above + S3 reads | Adds object reads, head requests, listings, attributes, and tag reads—including anonymous and presigned traffic—with zero SQLite writes |

---

## Delivery modes: best-effort vs. strict

- **Best-effort** *(default, `--audit-mode=best-effort`)*: Writes one outcome record after each audited operation without `fsync`. If a sink fails, SnowyS3 marks audit health degraded on `/snowy/api/v1/status`, logs a rate-limited error, and increments Prometheus error counters without blocking traffic.
- **Strict** *(`--audit-mode=strict`)*: Vault-style two-stage fail-closed auditing:
  1. Writes an intent record synchronously—with `fsync` on file sinks—*before* mutating state.
  2. Writes an outcome record synchronously after the operation finishes.
  3. **Multi-sink quorum:** Dispatch succeeds if at least one configured sink succeeds. Pairing `--audit-log-path` with `--audit-stdout=true` lets a full audit disk fail over to stdout.
  4. **Fail-closed rejection:** If *all* configured sinks fail during intent logging, SnowyS3 rejects the request with 503 Service Unavailable before mutating anything. `/snowy/healthz` remains 200 OK so liveness probes stay up, while `/snowy/readyz` intentionally returns 503 Service Unavailable so load balancers stop routing traffic to an unauditable node.
  5. **Background safety:** Under strict mode, destructive workers such as the orphan sweeper and lifecycle expiration pause deletions for that cycle if all audit sinks fail and retry on the next tick.

---

## Secret redaction and PII hashing

An always-on denylist strips sensitive material from both diagnostic and audit logs: `Authorization` headers, SigV4 signatures, session tokens, device codes, SSE-C keys, Bearer tokens, cookies, passwords, master keys, and request or response bodies are never logged.

If object keys or client IPs are considered PII in your environment, configure `--audit-redact-pii`:

- **None** *(default)*: Emits `key` and `source_ip` verbatim with control characters sanitized.
- **HMAC** *(`hmac`)*: Replaces non-empty `key` and `source_ip` fields with deterministic `hmac-sha256:<hex>` digests derived from `--master-key` via HKDF-SHA256. Requires a persistent `--master-key`, even in dev mode.
- **Omit** *(`omit`)*: Removes `key` and `source_ip` from audit records completely.

When investigating HMAC-redacted logs, use the offline `snowy audit hash` utility to compute matching lookup tokens without touching SQLite or the network:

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

Set `--audit-webhook-url` to stream canonical schema-version-1 NDJSON records directly to a SIEM or HTTP collector:

```sh
SNOWY_SERVER_AUDIT_WEBHOOK_URL=https://siem.example.com/snowy/audit \
SNOWY_SERVER_AUDIT_WEBHOOK_SECRET_FILE=/etc/snowy/audit-webhook.secret \
SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl \
snowy serve --data-dir /var/lib/snowy --audit-level mutations
```

- **Sink routing:** Setting `--audit-webhook-url` disables default stdout unless `--audit-stdout=true` is also set. It combines cleanly with `--audit-log-path` and `--audit-stdout=true` for multi-sink quorum.
- **Batching vs. synchronous quorum:** In best-effort mode, events buffer in a 4,096-item memory queue and flush every 100 events or 2 seconds, as well as on graceful shutdown. In strict mode, each audited event performs an immediate single-event synchronous POST participating in quorum.
- **Authentication and SSRF policy:** Supports Standard Webhooks HMAC-SHA256 signing via `--audit-webhook-secret-file` and Bearer auth via `--audit-webhook-token-file`, enforcing the same fail-closed HTTPS, disabled-redirect, and dial-time IP filtering rules as [Webhooks & Notifications](../../guides/webhooks-and-notifications/). Raw URLs and secrets are never exposed on `/snowy/api/v1/status` or `/snowy/metrics`.

---

## Audit file rotation and logrotate

When `--audit-log-path` is set, SnowyS3 creates mode-0750 parent directories and mode-0600 log files, rotating automatically in pure Go at 100 MiB, keeping 10 backups for up to 30 days with gzip compression. Adjust these defaults with the `--audit-log-max-*` and `--audit-log-compress` flags in the [Configuration reference](../../reference/configuration/).

To use system `logrotate` instead, disable built-in size rotation with `--audit-log-max-size=0` and send `SIGHUP` after rotating so SnowyS3 reopens the file without dropping active connections:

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
