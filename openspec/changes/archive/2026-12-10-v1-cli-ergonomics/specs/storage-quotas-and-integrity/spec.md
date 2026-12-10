# Delta Specification: storage-quotas-and-integrity

## MODIFIED Requirements

### Requirement: Versioned On-Disk Layout and SQLite v1 Schema Contract
SnowyS3 SHALL initialize a squashed v1 SQLite baseline (`PRAGMA user_version = 1`) enforcing `UNIQUE(bucket_id, key) WHERE is_latest = 1` on `objects`, `CHECK (enabled IN (0, 1))` on `webhooks`, operational indexes on `objects` and `blobs`, and omitting unused `cache` tables and `users.remember_token`. Active storage directories MUST carry atomic `0600` `.snowy-layout-version` markers (`{"version":1}`), and commands MUST fail fast on unsupported versions (`> 1`).

#### Scenario: Fresh initialization stamps v1 layout markers and SQLite schema version
- **WHEN** SnowyS3 initializes a new data directory (unified or split-volume) and runs baseline migrations
- **THEN** each active storage directory contains `.snowy-layout-version` with `{"version":1}` and mode `0600`, `PRAGMA user_version` equals `1`, the `objects` table enforces at most one `is_latest = 1` row per `(bucket_id, key)`, operational indexes exist on `objects(noncurrent_since)`, `objects(corrupted_at)`, `objects(retain_until_date)`, and `blobs(corrupted_at)`, and unused `cache` tables and `users.remember_token` do not exist

#### Scenario: Unsupported future on-disk layout version fails fast
- **WHEN** a storage directory contains `.snowy-layout-version` with `{"version":2}` and `snowy serve`, `snowy restore`, or `snowy encryption rotate --offline` starts against it
- **THEN** the command fails immediately with a clear unsupported-layout-version error before modifying SQLite or storage files
