---
title: Operations, Backups & Integrity
weight: 6
---

SnowyS3 is designed for safe, low-maintenance single-node operation with built-in SQLite backups, offline disaster recovery, scheduled bucket lifecycle sweeps, background integrity verification, and Prometheus observability.

## Bucket Lifecycle Execution

Buckets with an S3 Lifecycle configuration (`PUT /{bucket}?lifecycle` or `snowy bucket lifecycle set`) are evaluated automatically across `cas`, `filetree`, and `memory` buckets using a shared bounded-batch engine:

- **Scheduled Sweep:** Runs in the background every `--lifecycle-interval` (`SNOWY_SERVER_LIFECYCLE_INTERVAL`, default `1h`; set to `0` to disable scheduled sweeps). Candidate scans paginate in bounded batches with short SQLite write transactions so lifecycle expirations never stall concurrent S3 traffic.
- **Supported Actions:**
  - `Expiration` (`Days`, `Date`): inserts a delete marker on versioned (`Enabled` / `Suspended`) and Object Lock buckets (preserving locked historical versions) and permanently deletes matching objects on unversioned (`cas`, `filetree`, `memory`) buckets.
  - `ExpiredObjectDeleteMarker`: permanently removes an orphaned latest delete marker when zero noncurrent versions remain for that key.
  - `NoncurrentVersionExpiration`: permanently deletes noncurrent versions older than `NoncurrentDays` (measured precisely from each version's `noncurrent_since` timestamp), optionally retaining the newest `NewerNoncurrentVersions`. On Object Lock buckets, any noncurrent version under active retention (`retain_until_date > now` UTC) or `LegalHold: ON` is skipped without failing the bucket sweep and counted in `SkippedLockedVersions` (`skipped_locked_versions`).
  - `AbortIncompleteMultipartUpload`: aborts incomplete multipart uploads older than `DaysAfterInitiation` and frees staged bytes/blobs.
- **On-Demand Trigger & Dry-Run (`admin` or bucket owner):** Evaluate a single bucket immediately via the Control-Plane REST API or CLI (`POST /snowy/api/v1/buckets/{bucket}/lifecycle/run`, supporting `?dry_run=true` / `?dry_run=false`, documented in OpenAPI 3.1):

```sh
# Preview candidate expirations without mutating storage, metadata, or metrics
snowy bucket lifecycle run artifacts --dry-run

# Execute lifecycle rules immediately on a bucket
snowy bucket lifecycle run artifacts
```

Dry-run and live runs return the exact breakdown (`expired_objects`, `expired_delete_markers`, `expired_noncurrent_versions`, `skipped_locked_versions`, `aborted_multiparts`, `bytes_reclaimed`), with dry-run mutating no data and incrementing no Prometheus lifecycle counters.

---

## Object Lock Force-Delete Guardrails (Control Plane)

Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}?force=true` enforces WORM protection atomically before modifying bucket state:

- **`?force=true` (default `bypass_governance=false`):** Refuses deletion with `409 Conflict` if any object version in the bucket is protected by active `GOVERNANCE` retention, active `COMPLIANCE` retention, or `LegalHold: ON`.
- **`?force=true&bypass_governance=true` (`admin` or bucket owner only):** Authorizes deleting active `GOVERNANCE` versions that do not have `LegalHold: ON`, while **still strictly refusing (`409 Conflict`)** if any version has active `COMPLIANCE` retention or `LegalHold: ON`.
- **Strict Query Validation:** `?bypass_governance` accepts only strict boolean values (`true` | `false`) and MUST be paired with `force=true`; invalid values or `?bypass_governance=true` without `force=true` fail with `422 Unprocessable Entity`.

```sh
# Force-delete a bucket containing only unlocked or expired versions
snowy bucket delete backups --force -y

# Force-delete a bucket bypassing active GOVERNANCE locks (COMPLIANCE & LegalHold: ON still refused)
snowy bucket delete backups --force --bypass-governance -y
```

---

## Online SQLite Backups

SnowyS3 produces standalone, consistent SQLite snapshots using `VACUUM INTO` without blocking S3 or Control-Plane readers:

1. Checks `--disk-min-free-bytes` on `BackupDir`.
2. Writes `snowy-{YYYYMMDDTHHMMSSZ}.sqlite.tmp` via `VACUUM INTO`.
3. `fsync`s the snapshot file and `BackupDir`, then atomically renames it to `.sqlite`.
4. Prunes oldest snapshots beyond `--backup-retention` (default `7`; `0` keeps all snapshots).

### When Backups Run

- **Scheduled:** Every `--backup-interval` (default `24h`; set `0` to disable).
- **Graceful Shutdown:** Production `snowy serve` runs a bounded-timeout `VACUUM INTO` snapshot on `SIGINT`/`SIGTERM` (skipped in `--dev` mode).
- **On-Demand (`admin`):** Via CLI or REST API (`/snowy/api/v1/backups`):

```sh
# Trigger an immediate online snapshot
snowy backup create

# List available snapshots
snowy backup list

# Stream a snapshot off-box over HTTPS
snowy backup download snowy-20261206T120000Z.sqlite ./offbox-backup.sqlite

# Delete an old snapshot
snowy backup delete snowy-20261201T120000Z.sqlite -y
```

---

## Offline Disaster Recovery (`snowy restore`)

If the SQLite database drive fails or you need to roll back metadata to an earlier snapshot, stop `snowy serve` and run `snowy restore`:

```sh
snowy restore /mnt/backup/snowy-20261206T120000Z.sqlite \
  --data-dir /var/lib/snowy
```

For split-volume deployments, pass the same `--db-dir`, `--cas-dir`, `--buckets-dir`, and `--backup-dir` flags (or `SNOWY_SERVER_*_DIR` env vars) used by `snowy serve`.

### What `snowy restore` Does

1. **Exclusive Lock:** Acquires `<DBDir>/snowy.lock` to guarantee `snowy serve` is stopped.
2. **Snapshot Validation:** Runs `PRAGMA integrity_check` on the snapshot file before touching the live database.
3. **Safe Swap:** Saves a `0600` timestamped `.pre-restore.<timestamp>.bak` copy of the prior `snowy.sqlite`, swaps the snapshot into place atomically, and removes stale `-wal` and `-shm` files.
4. **Storage Drift Reconciliation:**
   - **`cas` buckets:** Prunes dangling `objects` (across current and noncurrent versions), `blobs`, `multipart_parts`, and `multipart_uploads` rows whose backing blob files were deleted after the snapshot, promoting remaining versions as needed.
   - **`filetree` buckets:** Reconciles **bidirectionally**—prunes rows for files missing on disk, re-hashes modified files, and indexes files added after the snapshot.
   - **`memory` buckets:** Preserves bucket definitions (including versioning status, Object Lock configuration, bucket tags, and lifecycle configuration) while zeroing `logical_bytes` and `object_count` and pruning stale multipart rows.
5. **Version-Aware Quota Recomputation:** Recomputes all bucket `logical_bytes` and `object_count` counters accurately across current versions, noncurrent versions, and delete markers (`0` bytes / `1` object count) and prints a recovery summary.

---

## Integrity: Orphan Sweeper & Bit-Rot Scrubber

### Crash-Orphan Sweeper

Runs at startup and periodically to clean up artifacts left by unclean crashes (`SIGKILL`, power loss):
- Removes pre-boot staging temp files in `cas/staging/` and `buckets/*/.snowy-staging/` while skipping active in-flight uploads tracked in `StagingRegistry`.
- Derives live CAS blob references across `object_segments` of **both current and noncurrent object versions** plus active staged multipart parts (delete markers hold zero blob references), and removes unreferenced CAS blob files on disk after verifying zero database references under per-digest locking (`digestLock`) and checking the server boot watermark.

### Throttled Bit-Rot Scrubber

Verifies stored data in the background ordered by oldest `last_verified_at`:
- Controlled by `--scrubber-interval` (default `24h`; `0` disables) and `--scrubber-budget` (default `100MiB/min`; `0` = unlimited).
- **`cas` blobs:** Re-hashes each blob file (including blobs referenced only by noncurrent object versions) and flags `corrupted_at` if missing or SHA-256 mismatches; delete markers carry no blob segments and are skipped without error.
- **`filetree` objects:** Flags `corrupted_at` if `size` and `mtime` still match SQLite while SHA-256 mismatches (indicating silent media corruption rather than an intentional out-of-band edit).
- **Fail-Closed Reads:** Corrupted objects return `500 InternalError` instead of silently serving corrupt bytes as `200 OK`.
- **Degraded Status Visibility:** Any detected corruption immediately surfaces on:
  - `GET /snowy` (HTML status page displays a `Status: Degraded` alert banner with counts)
  - `GET /snowy/api/v1/status` (`corrupted_objects`, `corrupted_blobs`, `scrubber`)
  - `GET /snowy/metrics` (`snowy_integrity_corrupted_objects`, `snowy_integrity_corrupted_blobs`)
- **Self-Healing (`cas`):** Re-uploading an uncorrupted copy with the same SHA-256 digest atomically replaces the corrupted CAS blob on disk and clears `corrupted_at`.

---

## Observability: Probes, Status & Prometheus Metrics

### Endpoints

| Endpoint | Auth Required | Purpose |
| :--- | :--- | :--- |
| `GET /snowy` | None | Minimal static HTML status page (shows version, OpenAPI link, and `Status: OK` / `Status: Degraded`). |
| `GET /snowy/healthz` | None | Liveness probe (`200 OK` immediately). |
| `GET /snowy/readyz` | None | Readiness probe (verifies SQLite responsiveness before returning `200 OK`). |
| `GET /snowy/api/v1/status` | None | JSON server status, version, bucket count, corruption counts, and scrubber summary. |
| `GET /snowy/api/v1/openapi.json` | None | Self-documenting OpenAPI 3.1 specification for `/snowy/api/v1/*`. |
| `GET /snowy/metrics` | `admin` or `auditor` Bearer token *(unless `--metrics-public`)* | Prometheus exposition format metrics. |

### Prometheus Metrics (`/snowy/metrics`)

All labels use strictly bounded enums or bucket names—never S3 object keys, user IDs, or client IPs. Deleted bucket series are pruned automatically.

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `snowy_http_requests_total` | Counter | `method`, `plane`, `status_class` | Total HTTP requests handled by SnowyS3. |
| `snowy_http_request_duration_seconds` | Histogram | `method`, `plane` | HTTP request latency in seconds. |
| `snowy_s3_operations_total` | Counter | `operation`, `status` | Total S3 API operations processed (bounded `S3Op*` labels, including Object Lock operations `GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, and `PutObjectLegalHold`). |
| `snowy_bucket_logical_bytes` | Gauge | `bucket`, `storage_type` | Logical bytes stored per bucket (across current/noncurrent versions and active staged multipart parts). |
| `snowy_bucket_objects` | Gauge | `bucket`, `storage_type` | Committed object versions and delete markers per bucket. |
| `snowy_auth_outcomes_total` | Counter | `mechanism`, `outcome` | Authentication and authorization outcomes. |
| `snowy_integrity_corrupted_objects` | Gauge | — | Latest objects flagged as corrupted or referencing corrupted blobs. |
| `snowy_integrity_corrupted_blobs` | Gauge | — | CAS blobs flagged as corrupted. |
| `snowy_scrubber_last_run_timestamp_seconds` | Gauge | — | Unix timestamp of last completed scrubber run (`0` if never run). |
| `snowy_lifecycle_runs_total` | Counter | `outcome` | Total non-dry-run bucket lifecycle evaluation runs (`success` or `error`). |
| `snowy_lifecycle_expired_objects_total` | Counter | `bucket` | Total current objects and orphaned delete markers expired by lifecycle rules per bucket. |
| `snowy_lifecycle_expired_versions_total` | Counter | `bucket` | Total noncurrent object versions permanently expired by lifecycle rules per bucket. |
| `snowy_lifecycle_aborted_multiparts_total` | Counter | `bucket` | Total incomplete multipart uploads aborted by lifecycle rules per bucket. |

Standard Go runtime metrics (`go_info`, `go_goroutines`, `go_threads`, `go_memstats_*`, `go_gc_duration_seconds`) are also exported.

---

## Deployment

### systemd (Linux)

The `.deb`, `.rpm`, `.apk`, and `archlinux` packages install `/etc/systemd/system/snowy.service` and `/etc/snowy/snowy.env` (mode `0640` to protect secrets such as `SNOWY_SERVER_SECRET_KEY`) with strict systemd hardening (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `ReadWritePaths=/var/lib/snowy`).

```sh
# Edit environment configuration
sudoedit /etc/snowy/snowy.env

# Enable and start SnowyS3
sudo systemctl enable --now snowy.service
sudo journalctl -u snowy.service -f
```

When using split volumes (`SNOWY_SERVER_DB_DIR`, `SNOWY_SERVER_CAS_DIR`, `SNOWY_SERVER_BUCKETS_DIR`, `SNOWY_SERVER_BACKUP_DIR`), grant systemd write access via a drop-in override:

```sh
sudo systemctl edit snowy.service
```

```ini
[Service]
ReadWritePaths=/mnt/nvme/snowy-db /mnt/nas/snowy-cas /mnt/nas/snowy-buckets /mnt/backup/snowy-backups
```

### Reverse Proxy & TLS

- **Direct TLS:** Pass `--tls-cert /path/to/cert.pem --tls-key /path/to/key.pem` to serve HTTPS directly with TLS 1.2+.
- **Behind Caddy / Nginx / Traefik:**
  - Set `--public-url https://s3.example.com` (and optionally `--s3-domain s3.example.com` for virtual-hosted-style buckets).
  - Set `--trusted-proxies` to your reverse proxy CIDR/IP (defaults to `127.0.0.1/8,::1/128`) so `X-Forwarded-For` and `X-Forwarded-Proto` are trusted only from your proxy.
  - Set `--allowed-hosts` if accessing the Control Plane via additional hostnames or LAN IPs (e.g., `nas.local,192.168.1.50`).
  - Preserve the raw `Host` header and disable request path normalization in your proxy so S3 SigV4 signatures and keys containing `//` remain valid.
