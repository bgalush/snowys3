---
title: Documentation
weight: 1
---

Welcome to the **SnowyS3** documentation (`v0.1.0`). SnowyS3 is a single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Guides

{{< cards >}}
  {{< card link="getting-started/" title="Getting Started" subtitle="Install the static binary or Docker image, boot in --dev or production mode, and upload your first object." >}}
  {{< card link="configuration/" title="Configuration Reference" subtitle="Complete catalog of snowy serve flags, SNOWY_SERVER_* environment variables, *_FILE secrets, and client settings." >}}
  {{< card link="authentication-and-rbac/" title="Authentication, Users & RBAC" subtitle="Human and service principals, roles, Bearer tokens, SigV4 keys, prefix-scoped grants, and anonymous buckets." >}}
  {{< card link="storage-backends/" title="Storage Backends" subtitle="Content-addressed deduplication (cas), plain POSIX directories (filetree) with scan/--watch, and memory buckets." >}}
  {{< card link="cli-reference/" title="CLI & snowy s3 Reference" subtitle="profiles.yaml, Control-Plane subcommands, snowy s3 streaming transfers, atomic mv, and shell completion." >}}
  {{< card link="operations/" title="Operations, Backups & Integrity" subtitle="Online SQLite snapshots, offline snowy restore, bit-rot scrubber, orphan sweeper, Prometheus metrics, and systemd." >}}
  {{< card link="s3-compatibility/" title="S3 Compatibility & Conformance" subtitle="Supported S3 API surface, RenameObject, SigV4 POST uploads, conformance suites, and v0.1.0 non-goals." >}}
{{< /cards >}}
