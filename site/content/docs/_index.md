---
title: Documentation
weight: 1
---

SnowyS3 is a single-node, S3-compatible object storage server and CLI backed by SQLite—packaged as a single static binary with no external dependencies.

## Start here

{{< cards >}}
  {{< card link="getting-started/" title="Getting Started" subtitle="Install SnowyS3, launch a local dev server, and upload your first object." >}}
  {{< card link="guides/storage-backends/" title="Storage Backends" subtitle="Pick per bucket between plain filetree folders, deduplicated CAS blobs, or RAM." >}}
  {{< card link="guides/access-control/" title="Access Control" subtitle="Configure users, roles, prefix-scoped S3 keys, and Public Access Block." >}}
  {{< card link="operations/deployment/" title="Deployment" subtitle="Run SnowyS3 with Docker, systemd, native TLS, or a reverse proxy." >}}
{{< /cards >}}

## Browse by section

{{< cards >}}
  {{< card link="guides/" title="Guides" subtitle="Storage backends, access control, encryption, Object Lock, static websites, webhooks, and vector search." >}}
  {{< card link="operations/" title="Operations" subtitle="Deployment, diagnostic and audit logging, online SQLite backups, offline restore, and monitoring." >}}
  {{< card link="reference/" title="Reference" subtitle="Complete CLI command catalog, server flags and env vars, and S3 API compatibility." >}}
{{< /cards >}}
