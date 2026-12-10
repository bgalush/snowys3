## MODIFIED Requirements

### Requirement: Concrete Split-Volume Data Directory Layout
Under `SNOWY_SERVER_DATA_DIR` (or `DB_DIR`/`CAS_DIR`/`BUCKETS_DIR`/`BACKUP_DIR` via `filepath.Abs`), paths MUST follow:
- `db/snowy.sqlite` (`-wal`, `-shm`, `db/snowy.lock`)
- `cas/blobs/{aa}/{sha256}` (`00`..`ff`, `0400`; plaintext SHA-256 for `'raw'`, ciphertext SHA-256 for `'aes256gcm-v1'`) and `cas/staging/put-{uuid}.tmp`
- `buckets/{bucket}/{key...}` and `buckets/{bucket}/.snowy-staging/`
- `backups/snowy-{YYYYMMDDTHHMMSSZ}.sqlite`

#### Scenario: Split NVMe and NAS mount layout preserves atomic renames
- **WHEN** `SNOWY_SERVER_DB_DIR` is on NVMe and `SNOWY_SERVER_CAS_DIR` and `SNOWY_SERVER_BUCKETS_DIR` are on separate HDD mounts
- **THEN** CAS staging stays inside `SNOWY_SERVER_CAS_DIR` and `filetree` staging stays inside each bucket directory so every `rename` stays on one filesystem

#### Scenario: Relative data-dir resolves cleanly without path double-joining
- **WHEN** `snowy serve` runs with a relative `--data-dir ./data`
- **THEN** the database opens at `<abs_data_dir>/db/snowy.sqlite` rather than joining relative paths twice
