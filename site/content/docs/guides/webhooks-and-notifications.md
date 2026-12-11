---
title: Webhooks & Notifications
weight: 5
---

SnowyS3 delivers S3 bucket event notifications to HTTP webhooks entirely in memory—adding zero SQLite writes to the S3 request path while keeping outbound URLs and signing secrets under administrator control.

## How it works

Setting up bucket notifications is a two-step separation of duties:

1. **Admins register named webhook targets** (`arn:snowy:webhook::<name>`) with their destination URL, optional HMAC signing secret, and optional Bearer token.
2. **Admins or bucket owners bind bucket notification rules** to any enabled target using either `snowy bucket notification set` or standard S3 `PutBucketNotificationConfiguration` (`?notification`).

Non-admin bucket owners can discover enabled target names and ARNs via `snowy webhook list`, but can never register arbitrary outbound URLs or view target URLs and credentials.

---

## Step 1: Register and test a webhook target

Create a target as an `admin` (prefer `--secret-file` and `--auth-token-file` over inline flags):

```sh
snowy webhook create ops-alerts \
  --url https://hooks.example.com/snowy \
  --secret-file /etc/snowy/ops-webhook.secret \
  --auth-token-file /etc/snowy/ops-webhook.token
```

Send a live `s3:TestEvent` ping to confirm connectivity and signing before attaching buckets:

```sh
snowy webhook test ops-alerts -o json
```

Optional signing secrets (raw strings or `whsec_<base64>`) and Bearer tokens are encrypted at rest in SQLite using a subkey derived from `--master-key`. Storing secrets in production requires `--master-key` to be set.

---

## Step 2: Subscribe a bucket to events

Bind events—optionally filtered by key prefix or suffix—to an enabled target:

```sh
snowy bucket notification set media \
  --id img-uploads \
  --target ops-alerts \
  --event 's3:ObjectCreated:*' \
  --prefix images/ \
  --suffix .png
```

Inspect recent deliveries (up to 100 per target, stored in memory):

```sh
snowy webhook deliveries ops-alerts
```

A webhook target cannot be deleted (`409 Conflict`) while any bucket notification rule still references it.

### Supported event patterns

| Event pattern | Triggered by |
| :--- | :--- |
| `s3:ObjectCreated:*` | `Put`, `Post`, `Copy`, `CompleteMultipartUpload`, destination of `RenameObject` |
| `s3:ObjectRemoved:*` | `Delete`, `DeleteMarkerCreated`, source of `RenameObject` |
| `s3:ObjectTagging:*` | `Put`, `Delete` |
| `s3:LifecycleExpiration:*` | `Delete`, `DeleteMarkerCreated` |

Standard S3 `?notification` XML `<TopicConfiguration>` targeting `arn:snowy:webhook::<name>` is supported. AWS-specific SQS, Lambda, and EventBridge configurations are rejected with `400 InvalidArgument`.

---

## Payload format and headers

Each delivery posts canonical AWS S3 Event Notification JSON (`{"Records":[...]}` with `eventVersion: "2.1"` and `eventSource: "aws:s3"`), accompanied by:

- **CloudEvents v1.0 Binary headers:** `ce-specversion: 1.0`, `ce-id`, `ce-source` (`arn:aws:s3:::<bucket>` or `arn:snowy:webhook::<name>` for test pings), `ce-type` (`s3.<eventName>`), `ce-time`, and RFC 3986-safe `ce-subject`.
- **Standard Webhooks signature (when a secret is set):** `webhook-id`, `webhook-timestamp`, and `webhook-signature: v1,<base64(HMAC-SHA256)>` over `<id>.<timestamp>.<body>`.
- **Bearer auth (when a token is set):** `Authorization: Bearer <token>`.

---

## Delivery behavior and SSRF protection

- **Bounded in-memory queue:** Events dispatch asynchronously through a bounded queue (`--webhook-queue-size`, default `4096`) and worker pool (`--webhook-concurrency`, default `8`) that drains on graceful shutdown. Buckets without rules skip dispatch with zero overhead.
- **Retries:** Transient failures (network errors, timeouts, `408`, `429`, `5xx`) retry up to 5 times in memory (`0s`, `2s`, `10s`, `30s`, `2m`, honoring capped `Retry-After` headers). Non-retryable `4xx` responses and `3xx` redirects fail immediately.
- **Fail-closed SSRF hardening:** In production, outbound webhooks require `https://`, disable redirects, enforce `--webhook-timeout` (default `10s`), and resolve DNS immediately before dialing to block loopback, RFC1918/ULA private networks, link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT, and reserved ranges.

To allow webhooks to reach a LAN receiver or Docker Compose sidecar, explicitly allow its subnet (and plain HTTP if needed):

```sh
snowy serve \
  --data-dir /var/lib/snowy \
  --webhook-allow-http \
  --webhook-allowed-cidrs 172.16.0.0/12,10.0.0.0/8
```

In `--dev` mode, `http://` and loopback (`127.0.0.0/8,::1/128`) are enabled automatically.
