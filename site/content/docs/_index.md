---
title: Documentation
weight: 1
---

Welcome to the **SnowyS3** documentation (`v0.6.0`). SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Guides

{{< cards >}}
  {{< card link="getting-started/" title="Getting Started" subtitle="Install via mise, prebuilt binaries (including windows/arm64), Linux packages, or Docker, and upload your first object." >}}
  {{< card link="configuration/" title="Configuration Reference" subtitle="Complete catalog of snowy serve flags, diagnostic logging and audit knobs, --master-key / --previous-master-keys (*_FILE), production guards, offline host flags, and client settings." >}}
  {{< card link="authentication-and-rbac/" title="Authentication, Users & RBAC" subtitle="Human and service principals, roles, Bearer tokens, SigV4 keys, prefix-scoped grants, backup-safe Object Lock and encryption RBAC, and anonymous buckets." >}}
  {{< card link="storage-backends/" title="Storage Backends" subtitle="Content-addressed storage (cas) with seekable aes256gcm-v1 encryption, versioning, and Object Lock / WORM; plain POSIX directories (filetree) with scan/--watch; memory buckets; and zero-copy CRC-combine." >}}
  {{< card link="cli-reference/" title="CLI & snowy s3 Reference" subtitle="Command groups, profiles.yaml, Control-Plane and offline host commands (snowy encryption rotate --offline, snowy audit hash, snowy status, snowy restore), SSE/checksummed snowy s3 transfers, structured exit codes, and shell completion." >}}
  {{< card link="operations/" title="Operations, Audit, Backups & Integrity" subtitle="3-stream diagnostic & JSONL audit logging, strict fail-closed quorum mode, SIGHUP rotation, PII HMAC redaction, master key rotation, online SQLite snapshots, snowy restore, bit-rot scrubber, Prometheus metrics, Docker, and systemd." >}}
  {{< card link="s3-compatibility/" title="S3 Compatibility & Conformance" subtitle="At-rest encryption (SSE-S3 & SSE-C), Object Lock / WORM, persisted flexible checksums, ?partNumber, GetObjectAttributes, ListBuckets pagination, versioning, tagging, lifecycle, conformance suites, and non-goals." >}}
  {{< card link="vector-indexes/" title="Vector Indexes" subtitle="Pure-Go per-bucket sqlite-vec indexes across cas, filetree, and memory buckets, AWS-aligned metadata pre-filtering, Control-Plane API & CLI workflow, lifecycle cleanup, and the external embedding sidecar pattern." >}}
{{< /cards >}}
