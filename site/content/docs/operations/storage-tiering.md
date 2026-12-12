---
title: Storage Tiering
weight: 3
---

SnowyS3 stores metadata, blobs, filetree buckets, backups, and vector indexes in separate directories so you can place latency-sensitive SQLite databases on NVMe while keeping bulk object data on spinning disks or a NAS. See [Storage Backends](../../guides/storage-backends/) for how each bucket backend works.

## Default directory layout

By default, everything lives under `--data-dir`:

```text
<data-dir>/
├── db/
│   ├── snowy.sqlite       # SQLite metadata (WAL mode)
│   └── snowy.lock         # Exclusive process advisory lock
├── cas/
│   ├── blobs/{aa}/{sha256}
│   └── staging/
├── buckets/
│   └── <bucket>/
│       ├── .snowy-staging/
│       └── <key>
├── backups/
│   └── snowy-YYYYMMDDTHHMMSSZ.sqlite
└── vectors/               # Created lazily on first persistent vector index
    ├── .snowy-layout-version
    └── vectors.sqlite
```

---

## Splitting volumes across storage tiers

Override any directory independently with CLI flags or matching `SNOWY_SERVER_*_DIR` environment variables. A common homelab or production layout puts `db/` and `vectors/` on fast local NVMe, `cas/` and `buckets/` on high-capacity HDDs or a NAS, and `backups/` on an independent disk:

```sh
snowy serve \
  --db-dir /mnt/nvme/snowy-db \
  --vectors-dir /mnt/nvme/snowy-vectors \
  --cas-dir /mnt/hdd/snowy-cas \
  --buckets-dir /mnt/hdd/snowy-buckets \
  --backup-dir /mnt/backup/snowy-backups
```

| Flag | Environment variable | Recommended tier | Contents |
| :--- | :--- | :--- | :--- |
| `--db-dir` | `SNOWY_SERVER_DB_DIR` | Local SSD or NVMe | `snowy.sqlite`, WAL sidecars, and `snowy.lock` |
| `--vectors-dir` | `SNOWY_SERVER_VECTORS_DIR` | Local SSD or NVMe | `vectors.sqlite` and `.snowy-layout-version` |
| `--cas-dir` | `SNOWY_SERVER_CAS_DIR` | HDD, RAID, or NAS | Content-addressed blobs and staging files |
| `--buckets-dir` | `SNOWY_SERVER_BUCKETS_DIR` | HDD, RAID, or NAS | Filetree bucket directories and per-bucket staging |
| `--backup-dir` | `SNOWY_SERVER_BACKUP_DIR` | Separate local disk or mount | Scheduled and on-demand `VACUUM INTO` snapshots |

When running offline recovery with `snowy restore`, pass the exact same split-volume flags or environment variables—see [Backups & Restore](../backups-and-restore/).

### Systemd drop-in for split volumes

The packaged systemd unit restricts writes to `/var/lib/snowy`. When placing any split volume or file-backed audit log outside `/var/lib/snowy`, grant write access with a systemd drop-in:

```sh
sudo systemctl edit snowy.service
```

```ini
[Service]
ReadWritePaths=/mnt/nvme/snowy-db /mnt/nvme/snowy-vectors /mnt/hdd/snowy-cas /mnt/hdd/snowy-buckets /mnt/backup/snowy-backups /var/log/snowy
```

---

## Vector storage and scale

[Vector Indexes](../../guides/vector-indexes/) keep embedding data isolated from S3 metadata and object reads:

- **Lazy persistent database:** Indexes for CAS and filetree buckets live in `vectors/vectors.sqlite`, overridable via `--vectors-dir`. Neither the directory nor the file is created until you create your first persistent index, so servers that do not use vectors pay zero storage or startup overhead.
- **In-RAM memory-bucket store:** Memory buckets run the same `sqlite-vec` engine in an ephemeral in-memory SQLite database that shares `--memory-max-bytes` and resets on restart.
- **Per-index isolation:** Each named index has its own metadata and vector tables, so multiple indexes on the same bucket can use different dimensions and distance metrics independently. Dropping an index or bucket frees its tables immediately.

### Disk free-space floor

SnowyS3 enforces `--disk-min-free-bytes` (1 GiB by default) before writing data, failing writes with 507 InsufficientStorage before a full disk can disrupt SQLite. Object writes check both `--db-dir` and `--cas-dir` or `--buckets-dir`, online snapshots check `--backup-dir`, and persistent vector writes check `--vectors-dir`.

Persistent vectors do not count against S3 bucket byte or object quotas, so `--disk-min-free-bytes` on `--vectors-dir` is the primary guard against exhausting space on the vector volume.

### Homelab scale expectations

`sqlite-vec` runs exact brute-force scans with **100% recall**, no index build time, and low memory overhead. Expect roughly single-digit to low-double-digit millisecond queries at typical per-bucket sizes of 10k to 100k 768-dimension vectors—around 9 ms at 10k and 22 ms at 25k on modern CPUs. Keep searches fast by splitting unrelated collections into separate indexes, placing `--vectors-dir` on SSD or NVMe, and using selective metadata pre-filters.
