# Design: Shared Hardened Outbound Webhook Engine & Audit HTTP Webhook Sink

## Architecture

1. **Shared Outbound Engine (`internal/webhook/`):**
   - `ssrf.go`: `ValidateURL` rejects empty/opaque URLs, non-`http`/`https` schemes, `http://` when `!AllowHTTP`, embedded userinfo, empty hosts, control characters, invalid ports, and literal blocked IPs. `CheckIP` unmaps IPv4-mapped IPv6 addresses (`netip.Addr.Unmap()`), permits explicitly allowlisted `AllowedCIDRs`, and blocks loopback, RFC1918/ULA private, link-local / cloud metadata, CGNAT, NAT64/6to4, multicast, unspecified, broadcast, documentation, and reserved ranges.
   - `client.go`: `Client` configures a dedicated `http.Transport` with `Proxy: nil`, `TLS 1.2+`, `CheckRedirect` returning `http.ErrUseLastResponse`, and a custom `DialContext` that resolves DNS via a pluggable `Resolver`, validates **every** resolved IP, and dials the validated literal IP directly while preserving TLS `ServerName` SNI (`u.Hostname()`). Responses are drained via `io.LimitReader` capped at `64 KiB`, and any non-2xx status (including `3xx`) returns `*DeliveryError`.
   - `sign.go`: Implements Standard Webhooks HMAC-SHA256 (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>`) supporting both `whsec_<base64>` and raw byte secrets, constant-time `VerifySignature` with rotation support, and `SetBearerAuth`.
   - `cloudevents.go`: Implements CloudEvents v1.0 Binary Mode header formatting (`ce-specversion`, `ce-id`, `ce-source`, `ce-type`, `ce-time`, RFC 3986 percent-encoded `ce-subject`).

2. **Audit HTTP Webhook Sink (`internal/audit/webhook_sink.go`):**
   - Implements `audit.Sink` (`Name() == "webhook"`) and optional `audit.AsyncSinkObserver` so `Dispatcher` tracks per-sink health, `snowy_audit_sink_errors_total{sink="webhook"}`, `snowy_audit_dropped_total`, and rate-limited `slog.Error` for both synchronous (`strict`) and background batched (`best-effort`) failures without flapping `healthy` on subsequent async enqueues during outages.
   - `best-effort` (`sync == false`) buffers lines in a bounded `4096`-event channel flushed as `application/x-ndjson` on batch size (`100`), flush interval (`2s`), or bounded graceful shutdown drain on `Close()`.
   - `strict` (`sync == true`) executes an immediate synchronous 1-event NDJSON POST returning errors directly to `Dispatcher` for Vault-style multi-sink quorum (`>= 1` sink succeeds; all failing rejects with `503` pre-mutation).
   - `Close()` waits for active writes and shutdown drain to finish before clearing `secret` and `authToken` byte slices with `clear()`.

3. **Server, Bootstrap, Metrics, OpenAPI & CLI Wiring:**
   - `bootstrap.New` builds one shared `*webhook.Client` (also exposed via `services.Services.WebhookClient`) with `--dev` automatically enabling `AllowHTTP` and merging `127.0.0.0/8,::1/128`.
   - Setting `--audit-webhook-url` switches off default `stdout` unless `--audit-stdout=true` is also set and composes cleanly with `--audit-log-path` and/or `--audit-stdout=true`.
   - `internal/metrics` registers `AuditSinkWebhook = "webhook"` in `normalizeAuditSink`; `internal/openapi/openapi.json` adds `"webhook"` to `AuditSummary.properties.sinks.items.enum`.
