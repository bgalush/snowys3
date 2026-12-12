---
title: Litestream Replication
weight: 6
---

SnowyS3's built-in backups write local `VACUUM INTO` snapshots on a schedule—see [Backups & Restore](../backups-and-restore/) for scheduled snapshots and full-node backups. If you want near-real-time, roughly 1-second RPO off-box point-in-time recovery for SnowyS3's SQLite metadata—and optionally persistent vector indexes—run [Litestream](https://litestream.io/) v0.5 or newer alongside `snowy serve`, replicating to any S3-compatible bucket or a separate SnowyS3 instance.

{{< callout type="warning" >}}
**Litestream replicates SQLite metadata only—not S3 object data or `--master-key`.** `db/snowy.sqlite` stores principals, encrypted S3 credentials, bucket configs, object indexes, CAS blob references, and wrapped SSE-S3 keys, while object bytes live under `cas/blobs/` and `buckets/`. Back up `cas/` and `buckets/` separately with ZFS/Btrfs snapshots, Restic, Rclone, or NAS replication, keep `--master-key` backed up off-box, and **never** point Litestream back at the same SnowyS3 node, which creates both a single point of failure and an infinite replication loop.
{{< /callout >}}

## Prerequisites and configuration

- **WAL mode and busy timeout:** Both `db/snowy.sqlite` and `vectors/vectors.sqlite` already run in WAL mode with a 5-second busy timeout, and built-in snapshots use read-only `VACUUM INTO`. You can optionally disable redundant local daily snapshots with `--backup-interval=0`.
- **Same Unix user or UID:** SnowyS3 enforces mode 0700 on `db/` and `vectors/` and mode 0600 on SQLite files and WAL sidecars. Run Litestream as the **same Unix user or UID** as `snowy serve`, such as the `snowy` systemd user or a shared UID in Docker Compose.
- **Lazy vector database:** Litestream v0.5+ starts cleanly even before `vectors/vectors.sqlite` exists and begins replicating it automatically once SnowyS3 creates your first persistent vector index.
- **Shutdown ordering:** Stop `snowy serve` *before* stopping Litestream, or wrap `snowy serve` via `litestream replicate -exec`, so Litestream flushes final WAL frames before exiting. SnowyS3 bounds its shutdown WAL checkpoint wait and logs a non-fatal warning when Litestream holds a WAL read lock, exiting cleanly without truncating unreplicated frames.

If replicating to a **separate SnowyS3 node**, create a dedicated bucket and least-privilege key on the backup target first:

```sh
# On the secondary/backup SnowyS3 node
snowy bucket create litestream-backups --type cas
snowy key create litestream-primary --grants 'litestream-backups:read,write,delete,list'
```

Then configure `/etc/litestream.yml`, which works identically with AWS S3, Cloudflare R2, Backblaze B2, MinIO, or a separate SnowyS3 server:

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

### Docker Compose sidecar example

The official SnowyS3 image runs as `nonroot` (UID `65532`) by default. When overriding both containers to a shared UID such as `1000:1000`, ensure the shared `snowy-data` volume or host bind mount is owned by and writable by `1000:1000`:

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

---

## Restoring from Litestream

Always pass Litestream-recovered databases through `snowy restore` (see [Backups & Restore](../backups-and-restore/)). Never overwrite `db/snowy.sqlite` directly with `litestream restore` and boot `snowy serve`—there may be slight drift between the restored SQLite timestamp and `cas/`, `buckets/`, or `vectors/` on disk. Restore to a temporary file first:

```sh
# 1. Stop snowy serve first, then stop Litestream
sudo systemctl stop snowy.service
sudo systemctl stop litestream.service

# 2. Restore snowy.sqlite to a temporary file with full SQLite integrity verification
#    Add -timestamp 2026-12-11T14:00:00Z or -txid <hex> for point-in-time recovery
litestream restore -config /etc/litestream.yml \
  -integrity-check full \
  -o /tmp/snowy-recovered.sqlite \
  /var/lib/snowy/db/snowy.sqlite

# 3. Optional: if you also replicate vectors/vectors.sqlite, ensure the directory exists
#    and move or remove any existing vectors.sqlite (and WAL/SHM sidecars) before restoring
mkdir -p /var/lib/snowy/vectors && chmod 0700 /var/lib/snowy/vectors
rm -f /var/lib/snowy/vectors/vectors.sqlite /var/lib/snowy/vectors/vectors.sqlite-wal /var/lib/snowy/vectors/vectors.sqlite-shm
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

---

## Using SnowyS3 as a Litestream target for other SQLite apps

SnowyS3 is continuously verified in CI as a Litestream v0.5+ S3 replica target. To back up any other SQLite-backed application—such as Forgejo, Vaultwarden, PocketBase, or Grafana—to SnowyS3, mint a bucket-scoped S3 key with read, write, delete, and list permissions and point Litestream at SnowyS3 with `force-path-style: true`:

```sh
snowy bucket create sqlite-backups --type cas
snowy key create litestream-apps --grants 'sqlite-backups:read,write,delete,list'
```
