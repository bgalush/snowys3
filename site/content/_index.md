---
title: SnowyS3
layout: hextra-home
---

{{< hextra/hero-badge >}}
  Single-Binary S3 Object Storage
{{< /hextra/hero-badge >}}

<div class="hx:mt-6 hx:mb-6">
{{< hextra/hero-headline >}}
  S3 Object Storage Backed by SQLite
{{< /hextra/hero-headline >}}
</div>

<div class="hx:mb-12">
{{< hextra/hero-subtitle >}}
  CAS-first deduplication, pure POSIX filetree buckets, strict quotas, integrity scrubbing, and a Vault-style CLI in one static Go binary.
{{< /hextra/hero-subtitle >}}
</div>

<div class="hx:mb-12">
{{< hextra/hero-button text="Get Started" link="docs/getting-started/" >}}
</div>

{{< hextra/feature-grid >}}
  {{< hextra/feature-card
    title="Zero External Dependencies"
    subtitle="Single static binary (CGO_ENABLED=0) backed by pure-Go SQLite with embedded workers, online backups, and Prometheus metrics."
    link="docs/getting-started/"
  >}}
  {{< hextra/feature-card
    title="CAS, Filetree & Memory Backends"
    subtitle="Mix content-addressed deduplicated buckets, plain POSIX directory buckets with live --watch and online scan, and RAM buckets on one node."
    link="docs/storage-backends/"
  >}}
  {{< hextra/feature-card
    title="Vault-Style CLI & snowy s3"
    subtitle="Manage principals, buckets, keys, backups, and stream S3 objects with atomic RenameObject moves and dynamic tab completion."
    link="docs/cli-reference/"
  >}}
  {{< hextra/feature-card
    title="Integrity & Operational Safety"
    subtitle="End-to-end S3 checksums, background bit-rot scrubber, online VACUUM INTO snapshots, and offline snowy restore reconciliation."
    link="docs/operations/"
  >}}
{{< /hextra/feature-grid >}}
