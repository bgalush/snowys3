---
title: Versioning & Object Lock
weight: 5
---

SnowyS3 supports Object Versioning, S3 Object Lock WORM retention, and lock-aware lifecycle expiration on CAS and memory buckets.

{{< callout type="info" >}}
Filetree buckets intentionally reject versioning and Object Lock with 400 InvalidBucketState so objects stay plain, readable files on disk. Lifecycle rules work across all three backends—see [Storage Backends](../storage-backends/).
{{< /callout >}}

## Object Versioning

Buckets start unversioned unless created with Object Lock. On CAS and memory buckets, you can enable and suspend versioning at any time:

```sh
snowy bucket versioning enable artifacts
snowy s3 ls --versions s3://artifacts/
snowy s3 cp s3://artifacts/model.bin ./model-old.bin --version-id <version-id>
```

- While **enabled**, every upload gets a unique version ID, and unversioned deletes insert a delete marker rather than removing historical versions.
- While **suspended**, uploads write version ID `null`, overwriting any existing `null` version while preserving older versions.
- Once Object Lock is enabled on a bucket, versioning can never be suspended.
- Atomic `RenameObject` is disabled on versioned or suspended buckets; `snowy s3 mv` automatically falls back to copy-then-delete.

---

## Object Lock

Object Lock enforces WORM retention, preventing object versions from being deleted or overwritten until a retention date passes or a legal hold is lifted.

Enable Object Lock either when creating a bucket—which automatically enables versioning—or on an existing versioned bucket:

```sh
# Enable at bucket creation and set a 30-day default Governance retention
snowy bucket create backups --type cas --object-lock
snowy bucket lock set-default backups --mode GOVERNANCE --days 30

# Or enable on an existing versioned bucket
snowy bucket lock enable existing-bucket
```

You can also attach explicit locks per object:

```sh
snowy s3 cp ./snapshot.tar.zst s3://backups/snapshot.tar.zst \
  --lock-mode GOVERNANCE \
  --lock-retain-until 2027-01-01T00:00:00Z \
  --lock-legal-hold ON

snowy s3 lock get s3://backups/snapshot.tar.zst
```

### Retention modes and legal holds

- **Compliance mode:** Blocks permanent deletion, shortening the retention date, and downgrading to Governance for every user—including admins—until the UTC retention timestamp passes. Extending the retention date forward is allowed.
- **Governance mode:** Blocks permanent deletion, shortening, clearing, or upgrading to Compliance unless the caller is an admin or bucket owner **and** supplies a SigV4-signed `x-amz-bypass-governance-retention: true` header, or `--bypass-governance` in the CLI.
- **Legal Hold:** Independently blocks permanent deletion regardless of retention dates or governance bypass until lifted by an admin or bucket owner.

{{< callout type="info" >}}
**Backup-safe permissions:** SnowyS3 separates locking from unlocking. A backup key with write access, such as restic or kopia, can upload locked objects and extend retention dates, but even a compromised backup key with read, write, and delete grants can never shorten Governance locks, delete locked versions, or clear a Legal Hold.
{{< /callout >}}

### Integrity headers on locked writes

Following AWS S3 rules, uploads that set explicit Object Lock headers or target a bucket with default retention require an integrity checksum—`Content-MD5`, an `x-amz-checksum-*` digest, or a verified streaming checksum trailer. The same applies to XML bodies sent to Object Lock, retention, and legal-hold endpoints.

### Managing governance bypass and force-delete

Admins and bucket owners can clear holds, adjust Governance locks, or force-delete a bucket when needed:

```sh
snowy s3 lock set-legal-hold s3://backups/snapshot.tar.zst --status OFF
snowy s3 rm s3://backups/snapshot.tar.zst --version-id <version-id> --bypass-governance

# Force-delete a non-empty bucket, overriding active Governance locks
# Compliance locks and active Legal Holds are still refused with 409 Conflict
snowy bucket delete backups --force --bypass-governance -y
```

---

## Bucket lifecycle rules

Lifecycle rules automatically expire objects, prune old noncurrent versions, clean up orphaned delete markers, and abort stale multipart uploads across all three bucket backends.

```sh
# Upload a lifecycle configuration (JSON or S3 XML)
snowy bucket lifecycle set artifacts --file ./lifecycle.xml

# Preview what would expire without changing anything
snowy bucket lifecycle run artifacts --dry-run

# Run lifecycle evaluation immediately
snowy bucket lifecycle run artifacts
```

- **Scheduled sweeps:** Run in the background every `--lifecycle-interval`, defaulting to 1 hour; set to 0 to disable.
- **Supported actions:** Current object expiration by days or date, `ExpiredObjectDeleteMarker`, noncurrent version expiration by age or version count, and `AbortIncompleteMultipartUpload`. Storage-class transitions return 501 NotImplemented.
- **Dynamic expiration header:** Objects matching an enabled current-object expiration rule automatically emit the `x-amz-expiration` header on uploads, reads, and `snowy s3 stat`.
- **Object Lock safety:** Noncurrent versions under active retention or legal hold are skipped cleanly during lifecycle sweeps and reported in `skipped_locked_versions` without failing the run.

---

## Related guides

- Encrypt stored objects with server-managed or customer-provided keys in [Encryption at Rest](../encryption/).
- Compare backend capabilities and quotas in [Storage Backends](../storage-backends/).
