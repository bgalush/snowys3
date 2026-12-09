# Outbound Webhooks: Shared SSRF-Hardened Engine, Standard Webhooks + CloudEvents Binary Mode, and Pure In-Memory Delivery

Status: Accepted

Related: [Audit and Diagnostic Logging Boundaries](./2026-12-07-audit-and-diagnostic-logging-boundaries.md), [SQLite Concurrency and Storage Locking](./2026-12-06-sqlite-concurrency-and-storage-locking.md), [At-Rest Envelope Encryption and SSE Boundaries](./2026-12-07-at-rest-envelope-encryption-and-sse-boundaries.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md)

## Problem Statement

Phase 10 (`v0.8.0`) introduces outbound HTTP delivery to SnowyS3 for two complementary workloads: an **Audit HTTP Webhook Sink** shipping canonical `schema_version: 1` NDJSON records to SIEMs/log collectors, and **S3 Bucket Event Notifications** delivering AWS S3 Event JSON to downstream automation pipelines. Adding server-initiated outbound HTTP requests to a single-node, SQLite-backed static binary surfaces five coupled architectural tensions:

1. **SSRF & DNS Rebinding Exposure:** Allowing operators (or future bucket-notification workflows) to target arbitrary URLs turns SnowyS3 into an internal network pivot against cloud metadata endpoints (`169.254.169.254`), loopback services (`127.0.0.1`, `::1`), RFC1918 LANs, IPv4-mapped IPv6 addresses (`::ffff:169.254.169.254`), and `302` redirect chains—while still needing an explicit opt-in path for LAN/Docker-Compose collectors and zero-friction `--dev` testing.
2. **Webhook Authenticity & Ecosystem Interoperability:** Downstream receivers expect standard cryptographic payload verification without custom proprietary signing schemes, while modern event brokers increasingly consume CloudEvents metadata alongside standard AWS S3 Event Notification JSON bodies.
3. **SQLite Hot-Path Isolation vs. Outbound Delivery Tracking:** Persisting every audit batch or S3 event delivery attempt into a SQLite outbox table would violate SnowyS3's single-writer concurrency boundary ([SQLite Concurrency and Storage Locking](./2026-12-06-sqlite-concurrency-and-storage-locking.md)), contend with `WriterGate` on every S3 write, and risk growing the metadata DB unboundedly during downstream collector outages.
4. **Audit Fail-Open Throughput vs. Strict Quorum Fail-Closed Guarantees:** Under `--audit-mode=best-effort`, a slow or unreachable HTTP receiver must never stall S3 data-plane latency; under `--audit-mode=strict`, the same webhook sink must participate honestly in Vault-style multi-sink quorum (`>= 1` sink succeeds; all failing returns `503` pre-mutation).
5. **Two-Level Admin/Owner Security Boundary for Bucket Notifications:** Allowing non-admin bucket owners to type arbitrary destination URLs directly into S3 `?notification` XML would grant unprivileged principals SSRF control over the server's network posture.

## Context

- SnowyS3 already enforces strict off-SQLite append-only audit dispatch via `internal/audit.Sink` ([Audit and Diagnostic Logging Boundaries](./2026-12-07-audit-and-diagnostic-logging-boundaries.md)) and zero-dependency `CGO_ENABLED=0` static-binary portability.
- SnowyS3 already uses domain-separated `HKDF-SHA256` subkeys derived from `--secret-key` for encrypting stored S3 credentials (`"snowy-s3-credential-v1"`) and `SSE-S3` DEKs (`"snowy-sse-s3-kek-v1"`) with `--previous-secret-keys` rotation ([At-Rest Envelope Encryption and SSE Boundaries](./2026-12-07-at-rest-envelope-encryption-and-sse-boundaries.md)).
- Both the Audit HTTP Webhook Sink (`10A`) and S3 Bucket Event Notifications (`10B`/`10C`) share identical outbound transport security requirements (HTTPS-by-default, dial-time IP pinning, disabled redirects, bounded response drains, per-delivery timeouts, HMAC-SHA256 signing, optional Bearer auth).

## Options Considered

1. **Separate HTTP clients for audit webhooks and bucket notifications, or URL-only validation without dial-time IP pinning:** Rejected. Validating a hostname only at config/creation time is trivially bypassed by DNS rebinding (`TTL=0` public IP followed by `169.254.169.254`) or HTTP `302` redirects. Duplicating transport security across packages risks drift.
2. **SQLite-backed durable outbox table for audit batches or S3 event deliveries:** Rejected. Writing an outbox row on every `PutObject`/`DeleteObject` (and updating retry timestamps/attempts) doubles SQLite write amplification under `WriterGate`, degrades S3 throughput, violates the off-SQLite audit invariant, and risks filling `--db-dir` when a webhook receiver goes offline.
3. **Custom proprietary HMAC header scheme or CloudEvents Structured Mode (wrapping S3 JSON inside a CloudEvents JSON envelope):** Rejected. Standard Webhooks (`standardwebhooks.com`) provides an audited, widely supported HMAC-SHA256 convention (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>`, `whsec_` secrets), while CloudEvents v1.0 Binary Mode carries `ce-*` HTTP headers without breaking existing AWS S3 `{"Records":[...]}` JSON consumers.
4. **Let non-admin bucket owners register raw webhook URLs directly in S3 `?notification` XML:** Rejected. Separating admin-managed webhook targets (`arn:snowy:webhook::<name>`) from per-bucket notification rule bindings lets admins control egress URLs, secrets, and enablement while letting bucket owners bind standard S3 `<TopicConfiguration>` rules safely.
5. **Always block `http://` and loopback even in `--dev`:** Rejected. Requiring TLS certs and manual CIDR overrides during `snowy serve --dev` slows local development and tests unnecessarily; auto-allowing `http://` and loopback (`127.0.0.0/8,::1/128`) strictly in `--dev` keeps production fail-closed while preserving ergonomic local testing.

## Decision

SnowyS3 adopts five architectural boundaries across Phase 10 (`v0.8.0`):

1. **Single Shared SSRF-Hardened Outbound Engine (`internal/webhook/`):**
   - All server-initiated outbound webhook requests flow through one shared `*webhook.Client` enforcing:
     - **HTTPS-by-default:** Plain `http://` is rejected in production unless `--webhook-allow-http` (`SNOWY_SERVER_WEBHOOK_ALLOW_HTTP`) is explicitly enabled (or `--dev` is active). Non-`http`/`https` schemes, embedded userinfo (`user:pass@host`), empty hosts, and control characters are always rejected.
     - **Dial-Time IP Pinning & Fail-Closed Resolution:** `DialContext` resolves DNS immediately before dialing, unmaps IPv4-mapped IPv6 addresses (`netip.Addr.Unmap()`), and checks **every** resolved IP against blocked ranges (loopback, RFC1918/ULA private, link-local / cloud metadata `169.254.0.0/16` & `fe80::/10`, CGNAT `100.64.0.0/10`, NAT64/6to4, multicast, unspecified, broadcast, documentation/reserved) unless matched by operator-configured `--webhook-allowed-cidrs` (`SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS`; `--dev` automatically includes `127.0.0.0/8,::1/128`). The dialer connects directly to the validated literal IP while preserving TLS `ServerName` SNI (`u.Hostname()`) and `TLS 1.2+`, eliminating TOCTOU DNS rebinding.
     - **No Redirects & No Implicit Env Proxies:** `CheckRedirect` returns `http.ErrUseLastResponse` (treating `3xx` as delivery failure) and `Transport.Proxy` is explicitly `nil`.
     - **Bounded Resources:** Configurable per-delivery timeout (`--webhook-timeout`, default `10s`) and bounded `64 KiB` response body drain (`io.LimitReader`) prevent slowloris or oversized-body memory exhaustion.

2. **Standard Webhooks HMAC-SHA256 Signing, Optional Bearer Auth & CloudEvents v1.0 Binary Headers:**
   - Outbound requests with a signing secret set `webhook-id`, `webhook-timestamp` (Unix seconds), and `webhook-signature: v1,<base64(HMAC-SHA256(key, "<id>.<timestamp>.<body>"))>` (supporting both `whsec_<base64>` and raw byte secrets).
   - Optional Bearer tokens (`Authorization: Bearer <token>`) support SIEM/collector endpoints (Loki, Splunk HEC, Vector, custom gateways).
   - Bucket event notifications add CloudEvents v1.0 Binary Mode headers (`ce-specversion: 1.0`, `ce-id`, `ce-source`, `ce-type`, `ce-time`, RFC 3986 percent-encoded `ce-subject`) while keeping the HTTP body standard AWS S3 Event Notification JSON.

3. **Dual-Mode Off-SQLite Audit HTTP Webhook Sink (`internal/audit/webhook_sink.go`):**
   - Implements `audit.Sink` (`Name() == "webhook"`), participating in the same routing and multi-sink quorum rules as `file` and `stdout`: setting `--audit-webhook-url` switches off default `stdout` unless `--audit-stdout=true` is also set, and combines cleanly with `--audit-log-path` and/or `--audit-stdout=true`.
   - Under `--audit-mode=best-effort`, events enqueue non-blockingly into a bounded in-memory channel (`4096`) flushed as `application/x-ndjson` batches on `--audit-webhook-batch-size` (default `100`), `--audit-webhook-flush-interval` (default `2s`), or bounded graceful shutdown drain. Overflow or remote HTTP failures never block S3/Control-Plane requests; instead they report back to `Dispatcher` to update `snowy_audit_sink_errors_total{sink="webhook"}`, `snowy_audit_dropped_total`, `audit.healthy: false`, and rate-limited `slog.Error`.
   - Under `--audit-mode=strict`, `Write(line, true)` executes a synchronous immediate 1-event NDJSON POST and returns any delivery error directly so `Dispatcher` enforces multi-sink quorum (`>= 1` healthy sink succeeds; all failing rejects with `503` pre-mutation).
   - Raw destination URLs, signing secrets, and Bearer tokens are never exposed on `GET /snowy/api/v1/status`, `/snowy/metrics`, or startup logs, and secret/token byte slices are zeroed on `Close()`.

4. **Pure In-Memory S3 Event Notification Dispatch & Config-Only SQLite Storage:**
   - SQLite stores only low-churn configuration (admin-managed webhook targets with HKDF-SHA256 encrypted secrets using domain info `"snowy-webhook-secret-v1"`, plus per-bucket notification filter rules).
   - Hot-path S3 mutations perform zero notification SQLite writes: matched events enqueue into a bounded in-memory channel processed by a worker pool with in-memory exponential-backoff retries, graceful shutdown drain, bounded Prometheus telemetry, and an in-memory per-target recent-deliveries ring buffer.

5. **Two-Level Admin Target / Bucket Owner Binding Model:**
   - Only `admin` principals create, edit, delete, inspect URLs for, or live-test webhook targets (`arn:snowy:webhook::<name>`). Authenticated non-admin principals see only a non-secret target catalog (`{name, arn, enabled}`), and bucket owners bind their buckets exclusively to enabled admin-registered target ARNs via S3 `?notification` or Control Plane.

## Consequences

- **Defense-in-Depth SSRF Protection by Default:** Production nodes reject plaintext HTTP, metadata/loopback/private/reserved IPs, IPv4-mapped IPv6 bypasses, DNS rebinding, and `3xx` redirects out of the box, while LAN/Docker-Compose operators can explicitly allowlist internal collector CIDRs (`--webhook-allowed-cidrs`) and HTTP (`--webhook-allow-http`) without disabling protections globally.
- **Zero SQLite Contention & Bounded Memory:** Both audit webhook delivery and S3 event notification delivery keep hot-path S3 operations completely free of extra SQLite writes and bound memory strictly via fixed-capacity queues and `64 KiB` response drains.
- **Honest Operational Trade-Off:** Because in-memory queues do not persist across unclean `SIGKILL` crashes (graceful `SIGTERM`/`SIGINT` drains buffered events within shutdown timeout), environments requiring zero-loss audit guarantees should pair `--audit-webhook-url` with `--audit-log-path` (and optionally `--audit-mode=strict`) so local disk provides durable quorum alongside live SIEM streaming.
