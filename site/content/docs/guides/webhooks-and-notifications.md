---
title: Webhooks & Notifications
weight: 7
---

SnowyS3 delivers S3 bucket event notifications to HTTP webhooks entirely in memory—adding zero SQLite writes to the S3 request path while keeping outbound URLs and signing secrets under administrator control.

## How it works

Setting up bucket notifications uses a two-step separation of duties:

1. **Admins register named webhook targets** under `arn:snowy:webhook::<name>` with a destination URL, optional HMAC signing secret, and optional Bearer token.
2. **Admins or bucket owners bind bucket notification rules** to any enabled target using `snowy bucket notification set` or standard S3 `PutBucketNotificationConfiguration`.

Non-admin bucket owners can discover enabled target names and ARNs via `snowy webhook list`, but can never register arbitrary outbound URLs or view target URLs and credentials.

---

## Step 1: Register and test a webhook target

Create a target as an admin, preferring `--secret-file` and `--auth-token-file` over inline flags:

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

Optional signing secrets—raw strings or `whsec_<base64>`—and Bearer tokens are encrypted at rest in SQLite using a subkey derived from `--master-key`. Storing secrets in production requires `--master-key` to be set.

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

Inspect up to 100 recent in-memory deliveries per target:

```sh
snowy webhook deliveries ops-alerts
```

A webhook target cannot be deleted while any bucket notification rule still references it, failing with 409 Conflict.

### Supported event patterns

| Event pattern | Triggered by |
| :--- | :--- |
| `s3:ObjectCreated:*` | `Put`, `Post`, `Copy`, `CompleteMultipartUpload`, destination of `RenameObject` |
| `s3:ObjectRemoved:*` | `Delete`, `DeleteMarkerCreated`, source of `RenameObject` |
| `s3:ObjectTagging:*` | `Put`, `Delete` |
| `s3:LifecycleExpiration:*` | `Delete`, `DeleteMarkerCreated` |

Standard S3 `?notification` XML `<TopicConfiguration>` targeting `arn:snowy:webhook::<name>` is supported. AWS-specific SQS, Lambda, and EventBridge configurations fail with 400 InvalidArgument.

---

## Payload format and headers

Each delivery sends an HTTP `POST` request with CloudEvents, Standard Webhooks, and optional auth headers:

```http
POST /snowy HTTP/1.1
Host: hooks.example.com
Content-Type: application/json
ce-specversion: 1.0
ce-id: msg_7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c
ce-source: arn:aws:s3:::media
ce-type: s3.ObjectCreated:Put
ce-time: 2026-12-12T14:30:00Z
ce-subject: images/logo.png
webhook-id: msg_7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c
webhook-timestamp: 1797085800
webhook-signature: v1,aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/==
Authorization: Bearer your-webhook-token
```

The request body is a canonical AWS S3 Event Notification JSON document with event version 2.1 and source `aws:s3`:

```json
{
  "Records": [
    {
      "eventVersion": "2.1",
      "eventSource": "aws:s3",
      "awsRegion": "us-east-1",
      "eventTime": "2026-12-12T14:30:00.000Z",
      "eventName": "ObjectCreated:Put",
      "userIdentity": {
        "principalId": "1"
      },
      "requestParameters": {
        "sourceIPAddress": "192.0.2.10"
      },
      "responseElements": {
        "x-amz-request-id": "req-0195f8a2c3d4",
        "x-amz-id-2": "snowys3"
      },
      "s3": {
        "s3SchemaVersion": "1.0",
        "configurationId": "img-uploads",
        "bucket": {
          "name": "media",
          "ownerIdentity": {
            "principalId": "1"
          },
          "arn": "arn:aws:s3:::media"
        },
        "object": {
          "key": "images/logo.png",
          "size": 48210,
          "eTag": "9f86d081884c7d659a2feaa0c55ad015",
          "sequencer": "18F1A2B3C4D5E6F700000001"
        }
      }
    }
  ]
}
```

Test pings use `arn:snowy:webhook::<name>` as `ce-source`. When a signing secret is configured, `webhook-signature` is computed as `v1,<base64-hmac-sha256>` over `<webhook-id>.<webhook-timestamp>.<body>`. `Authorization` is included only when a Bearer token is configured, and `versionId` appears in `s3.object` only for versioned objects.

---

## Delivery behavior and SSRF protection

- **Bounded in-memory queue:** Events dispatch asynchronously through a bounded queue (4,096 items by default via `--webhook-queue-size`) and worker pool (8 workers by default via `--webhook-concurrency`) that drains on graceful shutdown. Buckets without rules skip dispatch with zero overhead.
- **Retries:** Transient failures—network errors, timeouts, 408, 429, and 5xx responses—run up to 5 total attempts in memory (an initial attempt at 0s followed by 4 retries at 2s, 10s, 30s, and 2m) while honoring capped `Retry-After` headers. Non-retryable 4xx responses and 3xx redirects fail immediately.
- **Fail-closed SSRF hardening:** In production, outbound webhooks require HTTPS, disable redirects, enforce a 10-second `--webhook-timeout`, and resolve DNS immediately before dialing to block loopback, RFC1918 and ULA private networks, link-local and cloud metadata ranges, CGNAT, and reserved addresses.

To allow webhooks to reach a LAN receiver or Docker Compose sidecar, explicitly allow its subnet and plain HTTP if needed:

```sh
snowy serve \
  --data-dir /var/lib/snowy \
  --webhook-allow-http \
  --webhook-allowed-cidrs 172.16.0.0/12,10.0.0.0/8
```

In dev mode, plain HTTP and loopback addresses are enabled automatically.
