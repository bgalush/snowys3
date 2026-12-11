---
title: Backups & Restore
weight: 3
---

SnowyS3 produces standalone SQLite snapshots online without blocking S3 reads, and ships an offline `snowy restore` command that reconciles metadata back against what is actually on disk.

## Online SQLite backups

Every snapshot uses SQLite's `VACUUM INTO` to write a consistent, self-contained database file:

1. Verifies `--disk-min-free-bytes` on the backup volume.
2. Writes `snowy-YYYYMMDDTHHMMSSZ.sqlite.tmp` via `VACUUM INTO`.
3. Flushes the file and directory to disk, then renames it atomically to `.sqlite`.
4. Prunes oldest snapshots beyond `--backup-retention` (default `7`; set `0` to keep all).

### When backups run

- **Scheduled:** Every `--backup-interval` (default `24h`; set `0` to disable).
- **Graceful shutdown:** Production `snowy serve` takes a final bounded-timeout snapshot on `SIGINT`/`SIGTERM` (skipped in `--dev` mode).
- **On-demand (`admin` only):** Manage and pull snapshots off-box over HTTPS using `snowy backup`:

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

{{< callout type="info" >}}
SQLite backups capture metadata (`db/snowy.sqlite`) only—they do not duplicate object data in `cas/` or `buckets/`, nor `vectors/vectors.sqlite`. Back up your object directories separately (e.g., with `restic`, `rsync`, or ZFS snapshots) and pair them with SnowyS3's SQLite snapshots.
{{< /callout >}}

---

## Offline disaster recovery (`snowy restore`)

If your metadata drive fails or you need to roll back SQLite to an earlier snapshot, stop `snowy serve` and run `snowy restore`:

```sh
snowy restore /mnt/backup/snowy-20261206T120000Z.sqlite \
  --data-dir /var/lib/snowy
```

For split-volume deployments, pass the same `--db-dir`, `--cas-dir`, `--buckets-dir`, `--backup-dir`, and `--vectors-dir` flags (or `SNOWY_SERVER_*_DIR` environment variables) used by `snowy serve`.

### What happens during restore

1. **Exclusive lock:** Acquires `db/snowy.lock` to verify `snowy serve` is stopped.
2. **Integrity check:** Runs SQLite `PRAGMA integrity_check` on the snapshot before modifying the live database.
3. **Safe swap:** Saves a `0600` `.pre-restore.<timestamp>.bak` copy of the prior database, swaps the snapshot into place atomically, and removes stale `-wal` and `-shm` files.
4. **Storage drift reconciliation:**
   - **`cas` buckets:** Prunes dangling object versions, blobs, and multipart uploads whose backing blob files were deleted after the snapshot, promoting remaining versions as needed.
   - **`filetree` buckets:** Reconciles bidirectionally—pruning rows for missing files, re-hashing modified files, and indexing files added after the snapshot.
   - **`memory` buckets:** Keeps bucket definitions (versioning, Object Lock, default encryption, tags, lifecycle) while resetting byte and object counters to `0`.
   - **Vector indexes:** Validates `vectors/.snowy-layout-version`, reconciles `vectors.sqlite` against surviving buckets (dropping orphaned indexes), and checkpoints WAL cleanly.
5. **Quota recomputation and audit:** Recomputes accurate version-aware byte and object counters across all buckets, emits `run_id`-correlated diagnostics and a `Restore.Run` audit event, and prints a recovery summary.

---

## Continuous SQLite replication with Litestream

SnowyS3's built-in snapshots write local `VACUUM INTO` copies on a schedule (default `24h`). If you want near-real-time (~1-second RPO), off-box point-in-time recovery (PITR) for SnowyS3's SQLite metadata—and optionally persistent vector indexes—you can run [Litestream](https://litestream.io/) (`v0.5+`) alongside `snowy serve`, replicating to any S3-compatible bucket (including a separate SnowyS3 instance).

{{< callout type="warning" >}}
**Litestream replicates SQLite metadata only—not S3 object data or `--master-key`.** `db/snowy.sqlite` stores principals, encrypted S3 credentials, bucket configs, object indexes, CAS blob references, and wrapped `SSE-S3` DEKs, while object bytes live under `cas/blobs/` and `buckets/`. Back up `cas/` and `buckets/` separately (e.g., with ZFS/Btrfs snapshots, `restic`, `rclone`, or NAS replication), keep `--master-key` backed up off-box, and **never** point Litestream back at the same SnowyS3 node (which creates both a single point of failure and an infinite replication loop).
{{< /callout >}}

### Prerequisites and configuration (`litestream.yml`)

- **WAL mode & `busy_timeout`:** Both `db/snowy.sqlite` and `vectors/vectors.sqlite` already run in WAL mode with `PRAGMA busy_timeout = 5000`, and built-in snapshots use read-only `VACUUM INTO` (never in-place `VACUUM`). You can optionally disable redundant local daily snapshots with `--backup-interval=0`.
- **Same Unix user/UID:** SnowyS3 enforces `0700` on `db/` and `vectors/` and `0600` on SQLite files and `-wal`/`-shm` sidecars. Run Litestream as the **same Unix user/UID** as `snowy serve` (for example, the `snowy` systemd user or a shared `user:` UID in Docker Compose).
- **Lazy `vectors/vectors.sqlite`:** Litestream `v0.5+` starts cleanly even before `vectors/vectors.sqlite` exists and begins replicating it automatically once SnowyS3 creates your first persistent vector index.
- **Shutdown ordering:** Stop `snowy serve` *before* stopping Litestream (or wrap `snowy serve` via `litestream replicate -exec`) so Litestream flushes final WAL frames before exiting. SnowyS3 bounds its shutdown `PRAGMA wal_checkpoint(TRUNCATE)` wait and logs a non-fatal warning when Litestream holds a WAL read lock, exiting `0` cleanly without truncating unreplicated frames.

If replicating to a **separate SnowyS3 node**, create a dedicated bucket and least-privilege key on the backup target first:

```sh
# On the secondary/backup SnowyS3 node
snowy bucket create litestream-backups --type cas
snowy key create litestream-primary --grants 'litestream-backups:read,write,delete,list'
```

Then configure `/etc/litestream.yml` (works identically with AWS S3, Cloudflare R2, Backblaze B2, MinIO, or a separate SnowyS3 server):

```yaml
access-key-id: ${LITESTREAM_ACCESS_KEY_ID}
secret-access-key: ${LITESTREAM_SECRET_ACCESS_KEY}

dbs:
  - path: /var/lib/snowy/db/snowy.sqlite
    replica:
      type: s3
      bucket: litestream-backups
      path: primary/snowy.sqlite
      endpoint: https://backup-s3.example.com
      region: us-east-1
      force-path-style: true
      sync-interval: 1s

  # Optional: omit if you prefer to re-embed vectors instead of replicating embeddings
  - path: /var/lib/snowy/vectors/vectors.sqlite
    replica:
      type: s3
      bucket: litestream-backups
      path: primary/vectors.sqlite
      endpoint: https://backup-s3.example.com
      region: us-east-1
      force-path-style: true
      sync-interval: 1s
```

#### Docker Compose sidecar example

```yaml
services:
  snowy:
    image: ghcr.io/bgalush/snowys3:latest
    user: "1000:1000"
    ports:
      - "9000:9000"
    environment:
      SNOWY_SERVER_LISTEN: ":9000"
      SNOWY_SERVER_DATA_DIR: "/data"
      SNOWY_SERVER_MASTER_KEY_FILE: "/run/secrets/snowy_master_key"
      # Optional: let Litestream own scheduled SQLite backups
      SNOWY_SERVER_BACKUP_INTERVAL: "0"
    volumes:
      - snowy-data:/data
      - ./secrets/master.key:/run/secrets/snowy_master_key:ro

  litestream:
    image: litestream/litestream:0.5.20
    user: "1000:1000"
    depends_on:
      - snowy
    command: ["replicate", "-config", "/etc/litestream.yml"]
    environment:
      LITESTREAM_ACCESS_KEY_ID: "${LITESTREAM_ACCESS_KEY_ID}"
      LITESTREAM_SECRET_ACCESS_KEY: "${LITESTREAM_SECRET_ACCESS_KEY}"
    volumes:
      - snowy-data:/var/lib/snowy
      - ./litestream.yml:/etc/litestream.yml:ro

volumes:
  snowy-data:
```

### Restoring from Litestream (always via `snowy restore`)

Never overwrite `db/snowy.sqlite` directly with `litestream restore` and boot `snowy serve`—there may be slight drift between the restored SQLite timestamp and `cas/`, `buckets/`, or `vectors/` on disk. Restore to a temporary file and pass it through `snowy restore`:

```sh
# 1. Stop snowy serve first, then stop Litestream
sudo systemctl stop snowy.service
sudo systemctl stop litestream.service

# 2. Restore snowy.sqlite to a temporary file with full SQLite integrity verification
#    (add -timestamp 2026-12-11T14:00:00Z or -txid <hex> for point-in-time recovery)
litestream restore -config /etc/litestream.yml \
  -integrity-check full \
  -o /tmp/snowy-recovered.sqlite \
  /var/lib/snowy/db/snowy.sqlite

# 3. Optional: if you also replicate vectors/vectors.sqlite and lost --vectors-dir, restore it first
litestream restore -config /etc/litestream.yml \
  -integrity-check full \
  -o /var/lib/snowy/vectors/vectors.sqlite \
  /var/lib/snowy/vectors/vectors.sqlite
chmod 0600 /var/lib/snowy/vectors/vectors.sqlite

# 4. Run snowy restore to reconcile CAS/filetree drift, stale jobs/workflows, vectors, and quotas
snowy restore /tmp/snowy-recovered.sqlite --data-dir /var/lib/snowy
rm -f /tmp/snowy-recovered.sqlite

# 5. Start SnowyS3 and resume Litestream (Litestream v0.5+ automatically syncs the restored DB)
sudo systemctl start snowy.service
sudo systemctl start litestream.service
```

### Using SnowyS3 as a Litestream target for other SQLite apps

SnowyS3 is continuously verified in CI as a Litestream `v0.5+` S3 replica target (`mise run conformance:litestream`). To back up any other SQLite-backed application (such as Forgejo, Vaultwarden, PocketBase, or Grafana) to SnowyS3, mint a bucket-scoped S3 key with `read,write,delete,list` permissions and point Litestream at SnowyS3 with `force-path-style: true`:

```sh
snowy bucket create sqlite-backups --type cas
snowy key create litestream-apps --grants 'sqlite-backups:read,write,delete,list'
```
