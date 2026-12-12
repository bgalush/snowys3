---
title: Operations
weight: 4
sidebar:
  open: true
---

Guides for running SnowyS3 in production—deploying containers or Linux services, configuring TLS and storage tiers, collecting audit logs, backing up data, and monitoring storage integrity.

{{< cards >}}
  {{< card link="deployment/" title="Deployment" subtitle="Docker containers, hardened Linux systemd units, and log stream routing." >}}
  {{< card link="tls-and-reverse-proxies/" title="TLS & Reverse Proxies" subtitle="Native TLS with SIGHUP hot-reload, HSTS, and Caddy, Nginx, or Traefik setup." >}}
  {{< card link="storage-tiering/" title="Storage Tiering" subtitle="Split-volume NVMe/HDD layouts, vector storage isolation, and disk safety floors." >}}
  {{< card link="logging-and-audit/" title="Logging & Audit" subtitle="Diagnostic logs, append-only audit trails, strict quorum mode, and PII redaction." >}}
  {{< card link="backups-and-restore/" title="Backups & Restore" subtitle="Online SQLite snapshots, Restic and Rclone node backups, and offline disaster recovery." >}}
  {{< card link="litestream/" title="Litestream Replication" subtitle="Continuous near-real-time SQLite replication and point-in-time recovery." >}}
  {{< card link="metrics/" title="Prometheus Metrics" subtitle="Health probes, JSON status endpoints, scrape setup, and metric catalog." >}}
  {{< card link="integrity/" title="Data Integrity" subtitle="Crash-orphan sweeping, throttled bit-rot scrubbing, and CAS self-healing." >}}
{{< /cards >}}
