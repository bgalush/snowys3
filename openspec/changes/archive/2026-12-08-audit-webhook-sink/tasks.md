# Tasks: Shared Hardened Outbound Webhook Engine & Audit HTTP Webhook Sink

- [x] Implement `internal/webhook/` (`ssrf.go`, `client.go`, `sign.go`, `cloudevents.go`) with dial-time SSRF guard, disabled redirects, `64 KiB` response drain, Standard Webhooks HMAC-SHA256 signing/verification, Bearer auth, and CloudEvents v1.0 Binary Mode headers.
- [x] Add comprehensive `internal/webhook/webhook_test.go` unit tests covering blocked CIDRs, IPv4-mapped IPv6, DNS rebinding, TLS SNI preservation, `AllowedCIDRs`, `AllowHTTP`, `302` redirect blocking, oversized response drain, timeout cancellation, HMAC round-trip + `whsec_`, and CloudEvents escaping.
- [x] Implement `internal/audit/webhook_sink.go`, per-sink async observer health/metrics hooks in `internal/audit/dispatcher.go`, webhook secret redaction in `internal/audit/redact.go`, and unit tests in `internal/audit/webhook_sink_test.go`.
- [x] Wire `--webhook-*` and `--audit-webhook-*` CLI flags, `SNOWY_SERVER_*` / `*_FILE` resolution, `bootstrap`, `services`, `internal/server`, `internal/metrics`, and `internal/openapi/openapi.json`.
- [x] Add integration (`tests/integration/audit_webhook_test.go`), feature (`tests/feature/audit_logging_test.go`), and CLI (`internal/cli/audit_logging_test.go`, `tests/cli/testdata/script/audit_and_logging.txtar`) tests.
- [x] Update documentation (`site/content/docs/configuration.md`, `site/content/docs/operations.md`), sync canonical OpenSpec specs, and validate all checks (`fmt`, `vet`, `lint`, `spec:validate`, `-race` tests, builds, `docs:build`).
