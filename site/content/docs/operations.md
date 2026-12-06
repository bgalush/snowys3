---
title: Operations, Backups & Integrity
weight: 6
---

SnowyS3 is designed for safe, low-maintenance single-node operation with built-in SQLite backups, offline disaster recovery, background integrity verification, and Prometheus observability.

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
   - **`cas` buckets:** Prunes dangling `objects`, `blobs`, `multipart_parts`, and `multipart_uploads` rows whose backing blob files were deleted after the snapshot.
   - **`filetree` buckets:** Reconciles **bidirectionally**—prunes rows for files missing on disk, re-hashes modified files, and indexes files added after the snapshot.
   - **`memory` buckets:** Preserves bucket definitions while zeroing `logical_bytes` and `object_count` and pruning stale multipart rows.
5. **Quota Recomputation:** Recomputes all bucket `logical_bytes` and `object_count` counters and prints a recovery summary.

---

## Integrity: Orphan Sweeper & Bit-Rot Scrubber

### Crash-Orphan Sweeper

Runs at startup and periodically to clean up artifacts left by unclean crashes (`SIGKILL`, power loss):
- Removes pre-boot staging temp files in `cas/staging/` and `buckets/*/.snowy-staging/` while skipping active in-flight uploads tracked in `StagingRegistry`.
- Removes unreferenced CAS blob files on disk after verifying zero database references under per-digest locking (`digestLock`) and checking the server boot watermark.

### Throttled Bit-Rot Scrubber

Verifies stored data in the background ordered by oldest `last_verified_at`:
- Controlled by `--scrubber-interval` (default `24h`; `0` disables) and `--scrubber-budget` (default `100MiB/min`; `0` = unlimited).
- **`cas` blobs:** Re-hashes each blob file and flags `corrupted_at` if missing or SHA-256 mismatches.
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
| `snowy_s3_operations_total` | Counter | `operation`, `status` | Total S3 API operations processed. |
| `snowy_bucket_logical_bytes` | Gauge | `bucket`, `storage_type` | Logical bytes stored per bucket (including active staged multipart parts). |
| `snowy_bucket_objects` | Gauge | `bucket`, `storage_type` | Committed objects per bucket. |
| `snowy_auth_outcomes_total` | Counter | `mechanism`, `outcome` | Authentication and authorization outcomes. |
| `snowy_integrity_corrupted_objects` | Gauge | — | Latest objects flagged as corrupted or referencing corrupted blobs. |
| `snowy_integrity_corrupted_blobs` | Gauge | — | CAS blobs flagged as corrupted. |
| `snowy_scrubber_last_run_timestamp_seconds` | Gauge | — | Unix timestamp of last completed scrubber run (`0` if never run). |

Standard Go runtime metrics (`go_info`, `go_goroutines`, `go_threads`, `go_memstats_*`, `go_gc_duration_seconds`) are also exported.

---

## Deployment

### systemd (Linux)

The `.deb`/`.rpm` packages install `/usr/lib/systemd/system/snowy.service` and `/etc/snowy/snowy.env` with strict systemd hardening (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `ReadWritePaths=/var/lib/snowy`).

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
