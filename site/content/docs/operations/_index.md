---
title: Operations
weight: 3
sidebar:
  open: true
---

Guides for running SnowyS3 in production—deploying containers or Linux services, collecting audit logs, backing up SQLite, and monitoring storage integrity.

{{< cards >}}
  {{< card link="deployment/" title="Deployment" subtitle="Docker containers, systemd units, TLS hot-reload, and reverse proxies." >}}
  {{< card link="logging-and-audit/" title="Logging & Audit" subtitle="Diagnostic logs, append-only audit trails, strict quorum mode, and PII redaction." >}}
  {{< card link="backups-and-restore/" title="Backups & Restore" subtitle="Online SQLite snapshots, Litestream replication, and offline disaster recovery with storage reconciliation." >}}
  {{< card link="monitoring-and-integrity/" title="Monitoring & Integrity" subtitle="Health probes, Prometheus metrics, crash-orphan sweeping, and bit-rot scrubbing." >}}
{{< /cards >}}
