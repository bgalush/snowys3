---
title: Documentation
weight: 1
---

Welcome to the **SnowyS3** documentation (`v0.3.0`). SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Guides

{{< cards >}}
  {{< card link="getting-started/" title="Getting Started" subtitle="Install via mise, prebuilt binaries (including windows/arm64), Linux packages, or Docker, and upload your first object." >}}
  {{< card link="configuration/" title="Configuration Reference" subtitle="Complete catalog of snowy serve flags, SNOWY_SERVER_* environment variables, *_FILE secrets, and client settings." >}}
  {{< card link="authentication-and-rbac/" title="Authentication, Users & RBAC" subtitle="Human and service principals, roles, Bearer tokens, SigV4 keys, prefix-scoped grants, and anonymous buckets." >}}
  {{< card link="storage-backends/" title="Storage Backends" subtitle="Content-addressed deduplication (cas), plain POSIX directories (filetree) with scan/--watch, memory buckets, unified object_parts, and zero-copy CRC-combine." >}}
  {{< card link="cli-reference/" title="CLI & snowy s3 Reference" subtitle="profiles.yaml, Control-Plane subcommands, versioning/lifecycle/tags, checksummed snowy s3 transfers, and shell completion." >}}
  {{< card link="operations/" title="Operations, Backups & Integrity" subtitle="Bucket lifecycle sweeps, online SQLite snapshots, offline snowy restore, bit-rot scrubber, Prometheus metrics, and systemd." >}}
  {{< card link="s3-compatibility/" title="S3 Compatibility & Conformance" subtitle="Persisted flexible checksums, ?partNumber, GetObjectAttributes, ListBuckets pagination, versioning, tagging, lifecycle, conformance suites, and v0.3.0 non-goals." >}}
{{< /cards >}}
