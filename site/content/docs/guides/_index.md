---
title: Guides
weight: 3
sidebar:
  open: true
---

Task-oriented guides covering storage backends, access control, CLI profiles, encryption, versioning, static websites, event notifications, and vector search.

{{< cards >}}
  {{< card link="storage-backends/" title="Storage Backends" subtitle="Choose between filetree folders, content-addressed blobs, and in-memory buckets." >}}
  {{< card link="access-control/" title="Access Control" subtitle="Principals, roles, bucket grants, scoped S3 keys, and Public Access Block." >}}
  {{< card link="profiles/" title="Profiles" subtitle="Store server connections and credentials in profiles.yaml and export them for external tools." >}}
  {{< card link="encryption/" title="Encryption at Rest" subtitle="SSE-S3 server-managed keys, SSE-C customer-provided keys, and master-key rotation." >}}
  {{< card link="versioning-and-object-lock/" title="Versioning & Object Lock" subtitle="Object versioning, WORM retention modes, legal holds, and lock-aware lifecycle rules." >}}
  {{< card link="static-websites/" title="Static Websites" subtitle="Serve static sites and custom domains directly from buckets on the same port." >}}
  {{< card link="webhooks-and-notifications/" title="Webhooks & Notifications" subtitle="Admin-managed webhook targets and S3 bucket event notifications." >}}
  {{< card link="vector-indexes/" title="Vector Indexes" subtitle="Pure-Go per-bucket similarity search powered by sqlite-vec." >}}
  {{< card link="ollama-embeddings/" title="Ollama Embeddings" subtitle="Generate local float32 embeddings with Ollama and query them in SnowyS3." >}}
{{< /cards >}}
