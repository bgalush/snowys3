---
title: Encryption at Rest
weight: 4
aliases:
  - /docs/guides/encryption-and-object-lock/
---

SnowyS3 supports authenticated at-rest encryption on CAS and memory buckets using two S3-standard modes: **SSE-S3** (server-managed keys) and **SSE-C** (customer-provided keys).

{{< callout type="info" >}}
Filetree buckets intentionally reject server-side encryption with 400 InvalidBucketState so objects stay plain, readable files on disk. See [Storage Backends](../storage-backends/) for a full backend comparison.
{{< /callout >}}

## Choosing between SSE-S3 and SSE-C

If you are new to S3 encryption, the difference comes down to who holds the encryption key:

- **SSE-S3** is the right default for most homelabs and applications. You configure one persistent `--master-key` on the server, and SnowyS3 automatically generates, wraps, and manages a unique encryption key for every object. Normal S3 clients read and write objects without extra headers.
- **SSE-C** is for zero-knowledge storage where the server must never possess the decryption key. Your client sends a 32-byte AES-256 key on every upload, read, and copy. SnowyS3 encrypts and decrypts in memory and immediately discards the key—if you lose the key, the object cannot be recovered.

| Aspect | SSE-S3 | SSE-C |
| :--- | :--- | :--- |
| **Who manages the key** | SnowyS3 server via `--master-key` | Your client application or operator |
| **How the key is sent** | Never sent by clients; optional `AES256` header | Sent in HTTP headers on every write, read, and copy |
| **What SnowyS3 stores** | Wrapped per-blob key in SQLite | Base64 MD5 checksum of your key only |
| **Bucket default support** | Yes, encrypts all new uploads automatically | No, must be supplied per request |
| **Static website serving** | Decrypted transparently on anonymous reads | Cannot be served anonymously, returns 400 |
| **Master-key rotation impact** | Re-wrapped cleanly via `snowy encryption rotate` | Unaffected; re-key per object via S3 copy |
| **Best for** | General at-rest protection and backups | Sensitive archives requiring client-held keys |

---

## How encrypted blobs are stored

Both SSE-S3 and SSE-C use a seekable 64 KiB AES-256-GCM chunk format, allowing O(1) HTTP range reads without decrypting the entire object. Each chunk has a unique nonce and authenticated metadata that prevents chunk reordering, truncation, or cross-blob tampering.

Encrypted blobs are addressed on disk by the SHA-256 of their **ciphertext**, never their plaintext. Uploading the same file twice produces distinct ciphertexts and does not deduplicate across uploads, avoiding plaintext confirmation leaks.

---

## Server-managed keys with SSE-S3

With SSE-S3, SnowyS3 generates a fresh random 256-bit data encryption key per blob and wraps it under a key-encryption key derived from `--master-key` via HKDF-SHA256.

Enable default encryption on a bucket so all new uploads are encrypted automatically:

```sh
snowy bucket encryption enable vault
snowy s3 cp ./secret.bin s3://vault/secret.bin
snowy s3 stat s3://vault/secret.bin
```

You can also request SSE-S3 per object with `--sse AES256` or the `x-amz-server-side-encryption: AES256` header.

---

## Customer-provided keys with SSE-C

With SSE-C, you supply your own 32-byte AES-256 key on every write, read, and copy. SnowyS3 **never** persists customer keys to disk, SQLite, logs, or metrics—it stores only the base64 MD5 checksum of the key to verify requests before decrypting.

Prefer `--sse-c-key-file` over inline flags so key material stays out of shell history and process listings:

```sh
# Generate a 32-byte key and upload an object
openssl rand 32 > ./customer.key
snowy s3 cp --sse-c-key-file ./customer.key ./private.bin s3://vault/private.bin

# Inspect and download with the same key
snowy s3 stat --sse-c-key-file ./customer.key s3://vault/private.bin
snowy s3 cp --sse-c-key-file ./customer.key s3://vault/private.bin ./private-out.bin

# Re-key an SSE-C object onto a new customer key via S3 CopyObject
openssl rand 32 > ./customer-new.key
snowy s3 cp \
  --sse-c-copy-source-key-file ./customer.key \
  --sse-c-key-file ./customer-new.key \
  s3://vault/private.bin s3://vault/private-rekeyed.bin
```

---

## Production guards

Outside dev mode, SnowyS3 fails closed on unsafe encryption setups:

- **SSE-S3 requires a persistent master key:** Enabling bucket encryption or reading and writing SSE-S3 objects fails unless `--master-key` or `--master-key-file` is configured.
- **SSE-C requires HTTPS:** Requests carrying SSE-C headers must arrive over native TLS or via `X-Forwarded-Proto: https` from a trusted proxy; plain HTTP fails with 400 InvalidRequest. See [TLS & Reverse Proxies](../../operations/tls-and-reverse-proxies/).
- **Development mode:** SnowyS3 generates an ephemeral 32-byte SSE-S3 key in memory and allows SSE-C over plain HTTP for local testing.

---

## Rotating the master key

When `--master-key` is configured, SnowyS3 derives separate HKDF-SHA256 subkeys for S3 credential secrets, SSE-S3 blob keys, webhook credentials, and HMAC audit redaction. Because blobs use envelope encryption in SQLite, rotating the master key **never rewrites blob files on disk**.

### Zero-downtime online rotation

1. Take a safety snapshot:
   ```sh
   snowy backup create
   ```
2. Point `--master-key-file` at the **new** key and `--previous-master-keys-file` at the **old** key, then restart `snowy serve`:
   ```sh
   # Example /etc/snowy/snowy.env
   SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key-v2
   SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE=/etc/snowy/master-key-v1
   ```
   Existing objects and credentials remain readable immediately while new writes wrap under the new key.
3. Re-wrap existing envelopes online in small batches as an admin:
   ```sh
   snowy encryption rotate -o json
   ```
4. Run `snowy encryption rotate -o json` a second time and confirm all `rewrapped_*` counts are 0. Remove the old key from `--previous-master-keys-file`, restart, and retire the old key material.

### Offline rotation

During maintenance windows or incident recovery, stop `snowy serve` and rotate SQLite directly on the host:

```sh
sudo systemctl stop snowy.service

SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key-v2 \
SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE=/etc/snowy/master-key-v1 \
snowy encryption rotate --offline --data-dir /var/lib/snowy -o json

# Point snowy.env solely at master-key-v2 before starting again
sudo systemctl start snowy.service
```

Pass `--dry-run` to preview rotation counts in read-only mode without modifying SQLite.

{{< callout type="info" >}}
**SSE-C and audit PII hashing:** SSE-C objects are unaffected by server master key rotation because SnowyS3 never stores customer keys. If you use HMAC audit redaction, new audit logs hash under the new master key—pass the archived key to `snowy audit hash` when searching older logs.
{{< /callout >}}

---

## Related guides

- Protect objects from deletion and accidental overwrites in [Versioning & Object Lock](../versioning-and-object-lock/).
- Back up your master key separately from node data—see [Backups & Restore](../../operations/backups-and-restore/).
