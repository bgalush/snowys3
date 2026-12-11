## ADDED Requirements

### Requirement: Online Key Rotation Dry-Run Mode
`POST /snowy/api/v1/encryption/rotate` SHALL accept an optional JSON body `{"dry_run": true|false}` (default `false`; empty body runs live rotation). When `dry_run` is `true`, the server MUST evaluate envelopes without mutating SQLite rows, return `dry_run: true` with candidate counts (or `422` partial details if undecryptable rows exist), and document the schema in `/snowy/api/v1/openapi.json`.

#### Scenario: Admin previews online key rotation without mutating encrypted rows
- **WHEN** an `admin` calls `POST /snowy/api/v1/encryption/rotate` with `{"dry_run": true}` while legacy or previous-key encrypted credentials, blobs, or webhooks exist
- **THEN** the Control Plane responds with `200 OK` reporting `dry_run: true` and exact candidate counts (`rewrapped_blobs`, `rewrapped_credentials`, `rewrapped_webhooks`, `skipped_current`) while leaving all database rows unchanged
