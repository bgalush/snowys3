---
title: Documentation
weight: 1
breadcrumbs: false
---

SnowyS3 is a single-node, S3-compatible object storage server and CLI backed by SQLite—packaged as a single static binary with no external dependencies.

## Start here

{{< cards >}}
  {{< card link="installation/" title="Installation" subtitle="Install the single static binary via mise, Linux packages, Docker, or source, and set up shell completions." >}}
  {{< card link="getting-started/" title="Getting Started" subtitle="Launch a local dev server, upload your first object, and bootstrap production." >}}
  {{< card link="guides/storage-backends/" title="Storage Backends" subtitle="Pick per bucket between plain filetree folders, deduplicated CAS blobs, or RAM." >}}
  {{< card link="operations/deployment/" title="Deployment" subtitle="Run SnowyS3 with Docker or systemd, and configure TLS, storage tiering, and backups." >}}
{{< /cards >}}

## Browse by section

{{< cards >}}
  {{< card link="guides/" title="Guides" subtitle="Storage backends, access control, profiles, encryption, versioning and Object Lock, static websites, webhooks, and vector search." >}}
  {{< card link="operations/" title="Operations" subtitle="Deployment, TLS and reverse proxies, storage tiering, logging, backups, Litestream, metrics, and data integrity." >}}
  {{< card link="reference/" title="Reference" subtitle="Complete CLI command catalog, server flags and env vars, and S3 API compatibility." >}}
{{< /cards >}}
