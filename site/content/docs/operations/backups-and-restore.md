---
title: Backups & Restore
weight: 5
---

Protecting a SnowyS3 node involves two distinct layers: consistent **SQLite metadata snapshots** built into SnowyS3, and **full-node backups** that copy those snapshots alongside your object data and encryption keys to off-box storage. For continuous near-real-time SQLite replication (~1-second RPO), see [Litestream Replication](../litestream/).

## Two layers of backup

| Layer | What it protects | How it works |
| :--- | :--- | :--- |
| **SQLite metadata backups** | Principals, encrypted S3 credentials, bucket config, object indexes, CAS blob references, wrapped SSE-S3 keys (`db/snowy.sqlite`) | Online `VACUUM INTO` snapshots via `snowy backup` or scheduled intervals; reconciled offline with `snowy restore` |
| **Full-node backups** | Complete node recovery: metadata snapshots (`backups/`), object data (`cas/`, `buckets/`), optional `vectors/`, and `--master-key` | Snapshot-first off-box backup with tools like Restic, Rclone, `rsync`, or ZFS/Btrfs snapshots, plus separate master-key storage |

---

## Online SQLite metadata backups

Every snapshot uses SQLite `VACUUM INTO` to write a consistent, self-contained database file without blocking S3 reads:

1. Verifies `--disk-min-free-bytes` on the backup volume.
2. Writes `snowy-YYYYMMDDTHHMMSSZ.sqlite.tmp` via `VACUUM INTO`.
3. Flushes the file and directory to disk, then renames it atomically to `.sqlite`.
4. Prunes oldest snapshots beyond `--backup-retention`, which defaults to 7; set to 0 to keep all.

### When snapshots run

- **Scheduled:** Runs every `--backup-interval`, defaulting to 24 hours; set to 0 to disable.
- **Graceful shutdown:** Production `snowy serve` takes a final bounded-timeout snapshot on `SIGINT` or `SIGTERM`, skipped in dev mode.
- **On-demand:** Admins can manage and pull snapshots off-box over HTTPS using `snowy backup`:

```sh
# Create an immediate online snapshot
snowy backup create

# List available snapshots
snowy backup list

# Download a snapshot to another machine
snowy backup download snowy-20261206T120000Z.sqlite ./offbox-backup.sqlite

# Delete an old snapshot
snowy backup delete snowy-20261201T120000Z.sqlite -y
```

---

## Full-node backups

SQLite snapshots capture `db/snowy.sqlite` only—they do not duplicate object bytes in `cas/` or `buckets/`, nor `vectors/vectors.sqlite`. Never copy live `db/snowy.sqlite*` or `vectors/vectors.sqlite*` files out from under a running server. Instead, use a **snapshot-first** workflow:

1. Trigger `snowy backup create` so `backups/` holds a fresh, self-contained SQLite snapshot.
2. Back up `backups/`, `cas/`, and `buckets/` while excluding live SQLite database directories and transient staging files.
3. On restore, recover the files and run `snowy restore` against the latest snapshot in `backups/` to reconcile any drift automatically.

{{< callout type="info" >}}
Because `vectors/` is created lazily and holds a live SQLite database (`vectors/vectors.sqlite`), do not copy it directly from a running server. Replicate persistent [Vector Indexes](../../guides/vector-indexes/) continuously with [Litestream Replication](../litestream/), snapshot `vectors/vectors.sqlite` offline, or skip `vectors/` and re-embed from your S3 objects after recovery.
{{< /callout >}}

### Snapshot-first backup with Restic

Run `snowy backup create` before `restic backup` so every Restic snapshot includes a clean SQLite snapshot alongside CAS blobs and filetree buckets without touching live `db/` or `vectors/` SQLite files:

```sh
#!/usr/bin/env bash
set -euo pipefail

# 1. Create a fresh consistent SQLite snapshot under /var/lib/snowy/backups/
snowy backup create

# 2. Back up snapshots, CAS blobs, and filetree buckets (never live db/ or vectors/ SQLite files)
restic backup \
  /var/lib/snowy/backups \
  /var/lib/snowy/cas \
  /var/lib/snowy/buckets \
  --exclude '/var/lib/snowy/backups/*.tmp' \
  --exclude '/var/lib/snowy/cas/staging' \
  --exclude '.snowy-staging'
```

### Snapshot-first backup with Rclone

Use the same snapshot-first pattern when syncing a node to a remote S3, Backblaze B2, or Cloudflare R2 bucket—never pointing back at the same SnowyS3 server:

```sh
#!/usr/bin/env bash
set -euo pipefail

# 1. Create a fresh consistent SQLite snapshot under /var/lib/snowy/backups/
snowy backup create

# 2. Sync data directories to an off-box remote, excluding live SQLite DBs and staging files
rclone sync /var/lib/snowy remote:snowy-node-backup \
  --exclude '/db/snowy.sqlite*' \
  --exclude '/db/snowy.lock' \
  --exclude '/vectors/**' \
  --exclude '/backups/*.tmp' \
  --exclude '/cas/staging/**' \
  --exclude '/buckets/*/.snowy-staging/**'
```

### Backing up the master key

Back up `--master-key` (and any active `--previous-master-keys`) **separately outside the node**, such as in a password manager or dedicated secrets vault. Never rely solely on the same backup storage without independent access to the key: without the matching master key, SSE-S3 encrypted objects and encrypted S3 credentials stored in `snowy.sqlite` cannot be decrypted. See [Encryption at Rest](../../guides/encryption/) for key management details.

---

## Offline disaster recovery

If your metadata drive fails or you need to roll back SQLite to an earlier snapshot, stop `snowy serve` and run `snowy restore`:

```sh
snowy restore /mnt/backup/snowy-20261206T120000Z.sqlite \
  --data-dir /var/lib/snowy
```

For split-volume deployments, pass the same directory flags or `SNOWY_SERVER_*_DIR` environment variables used by `snowy serve` (see [Storage Tiering](../storage-tiering/)):

```sh
snowy restore /mnt/backup/snowy-20261206T120000Z.sqlite \
  --db-dir /mnt/nvme/snowy-db \
  --cas-dir /mnt/hdd/snowy-cas \
  --buckets-dir /mnt/hdd/snowy-buckets \
  --backup-dir /mnt/backup/snowy-backups \
  --vectors-dir /mnt/nvme/snowy-vectors
```

### What happens during restore

1. **Exclusive lock:** Acquires `db/snowy.lock` to verify `snowy serve` is stopped.
2. **Staged integrity check and migration:** Copies the snapshot to a temporary staged database, runs SQLite `PRAGMA integrity_check`, and applies any required schema migrations before touching the live database.
3. **Storage drift reconciliation:** Reconciles the staged database against what is currently on disk:
   - **CAS buckets:** Prunes dangling object versions, blobs, and multipart uploads whose backing blob files were deleted after the snapshot, promoting remaining versions as needed.
   - **Filetree buckets:** Reconciles bidirectionally—pruning rows for missing files, re-hashing modified files, and indexing files added after the snapshot.
   - **Memory buckets:** Keeps bucket definitions such as versioning, Object Lock, default encryption, tags, and lifecycle while resetting byte and object counters to 0.
   - **Vector indexes:** Validates `vectors/.snowy-layout-version`, reconciles `vectors.sqlite` against surviving buckets to drop orphaned indexes, and checkpoints WAL cleanly.
   - **Quota recomputation:** Recomputes accurate version-aware byte and object counters across all buckets.
4. **Safe atomic swap:** Saves a mode-0600 `snowy.sqlite.pre-restore.<timestamp>.bak` copy of the prior database, atomically swaps the reconciled staged database into place, and removes stale WAL and SHM files.
5. **Audit and summary:** Emits `run_id`-correlated diagnostics and a restore audit event, and prints a recovery summary.
