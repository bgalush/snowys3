---
title: Guides
weight: 2
sidebar:
  open: true
---

Task-oriented guides covering storage backends, access control, encryption, static websites, event notifications, and vector search.

{{< cards >}}
  {{< card link="storage-backends/" title="Storage Backends" subtitle="Choose between filetree folders, content-addressed blobs, and in-memory buckets." >}}
  {{< card link="access-control/" title="Access Control" subtitle="Principals, roles, bucket grants, scoped S3 keys, and Public Access Block." >}}
  {{< card link="encryption-and-object-lock/" title="Encryption & Object Lock" subtitle="Server-side encryption, key rotation, versioning, WORM locks, and lifecycle rules." >}}
  {{< card link="static-websites/" title="Static Websites" subtitle="Serve static sites and custom domains directly from buckets on the same port." >}}
  {{< card link="webhooks-and-notifications/" title="Webhooks & Notifications" subtitle="Admin-managed webhook targets and S3 bucket event notifications." >}}
  {{< card link="vector-indexes/" title="Vector Indexes" subtitle="Pure-Go per-bucket similarity search powered by sqlite-vec." >}}
{{< /cards >}}
