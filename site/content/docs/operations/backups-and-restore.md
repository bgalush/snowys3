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
