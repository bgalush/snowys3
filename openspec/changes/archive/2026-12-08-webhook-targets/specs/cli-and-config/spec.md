# Delta Specification: CLI and Config

## ADDED Requirements

### Requirement: Webhook Target CLI Management and Rotation Output Parity
The CLI MUST provide `snowy webhook list|get|create|update|delete|test` with `--url`, `--secret`/`--secret-file`, `--auth-token`/`--auth-token-file`, `--clear-secret`, `--clear-auth-token`, `--enabled`/`--disabled`, `-y/--yes`, and `-o/--output` (`table|json|yaml`). Both `snowy encryption rotate` and `snowy rotate-key` MUST report `rewrapped_webhooks` (and partial `failed_webhooks`/`failed_webhook_names` when applicable).

#### Scenario: Operator manages webhook targets via CLI with file-backed secrets and rotates keys
- **WHEN** an `admin` runs `snowy webhook create` with `--secret-file` and `--auth-token-file`, tests delivery via `snowy webhook test`, updates/clears credentials via `snowy webhook update`, deletes with `-y`, and runs `snowy encryption rotate` and `snowy rotate-key`
- **THEN** credentials are loaded from files without leaking raw secrets to stdout, non-admin callers see only the redacted catalog columns, and both rotation commands report `rewrapped_webhooks` accurately in table and JSON/YAML output
