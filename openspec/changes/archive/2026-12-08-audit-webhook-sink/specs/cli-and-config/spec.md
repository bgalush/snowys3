# Delta Specification: CLI and Config

## ADDED Requirements

### Requirement: Outbound Webhook Policy and Audit Webhook Server Flags
`snowy serve` SHALL wire 1:1 flags and `SNOWY_SERVER_*` environment variables for `--webhook-allowed-cidrs` (auto-allowing `127.0.0.0/8,::1/128` in `--dev`), `--webhook-allow-http` (`false`, `true` in `--dev`), `--webhook-timeout` (`10s`), `--audit-webhook-url`, `--audit-webhook-secret` / `--audit-webhook-secret-file` (`*_FILE`), `--audit-webhook-token` / `--audit-webhook-token-file` (`*_FILE`), `--audit-webhook-batch-size` (`100`), and `--audit-webhook-flush-interval` (`2s`), failing startup cleanly on invalid CIDRs, unsafe URLs, or unreadable secret/token files.

#### Scenario: Audit webhook flags load mounted secrets and validate URLs fail-closed at startup
- **WHEN** `snowy serve` runs with `--audit-webhook-url` and `--audit-webhook-secret-file` / `--audit-webhook-token-file` (or `SNOWY_SERVER_AUDIT_WEBHOOK_*_FILE`), versus an `http://` URL in production without `--webhook-allow-http` or invalid `--webhook-allowed-cidrs`
- **THEN** valid configurations load trimmed secrets cleanly and unsafe or malformed configurations fail startup non-zero before binding the listener
