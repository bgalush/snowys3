# S3 Conformance Suites

SnowyS3 verifies S3 protocol compatibility through three automated conformance gates:

1. **Tigris S3 API Compatibility Ratchet (PR CI — `.github/workflows/ci.yml`)**
   - Runner: `python3 -m snowy_conformance tigris` (`mise run conformance:tigris`)
   - Ratchet manifest: `tests/conformance/tigris_passlist.txt` (`98 / 98` pass-listed operations passing out of `124` upstream tests, covering all in-scope S3 operations including `SSE-S3` & Bucket Default Encryption `?encryption`, Object Versioning, Object Lock / WORM retention & Legal Hold, Object & Bucket Tagging, Bucket Lifecycle, Bucket Notifications `?notification`, Bucket Ownership Controls `?ownershipControls`, `RenameObject` literal keys, and SHA-256 checksums; the remaining 26 upstream tests cover out-of-scope features such as storage classes, Glacier restore, Deny bucket policies, accelerate, request payment, and STS federation)
   - Runs on every pull request against `snowy serve --dev` with `SNOWY_SERVER_DEFAULT_BUCKET_TYPE=cas`. Any regression in a pass-listed operation fails CI.

2. **Litestream Replication & Restore E2E Suite (PR CI — `.github/workflows/ci.yml`)**
   - Runner: `python3 -m snowy_conformance litestream` (`mise run conformance:litestream`)
   - Replicates a persistent `snowy serve` node (`cas` with `SSE-S3` and versioning, `filetree`, and `vectors/vectors.sqlite`) via pinned `litestream` (`mise.toml`) to a second ephemeral `snowy serve --dev` S3 target using a least-privilege scoped S3 key (`read,write,delete,list`).
   - Verifies live replication alongside `snowy backup create` (`VACUUM INTO`), clean exit-0 server shutdown under active Litestream WAL read locks, total DB/vectors wipe and `filetree` drift recovery via `litestream restore -integrity-check full` → `snowy restore`, TXID point-in-time rollback and post-restore replication resume, and lazy `vectors/vectors.sqlite` pickup.

3. **Ceph `s3-tests` Conformance Suite (Weekly + Manual — `.github/workflows/s3-tests.yml`)**
   - Runner: `python3 -m snowy_conformance ceph` (`mise run conformance:ceph:cas` / `mise run conformance:ceph:filetree`)
   - Teardown plugin: `tests/conformance/snowy_s3tests_plugin.py` (version- and Object Lock-aware `snowy_nuke_bucket` aborting active multipart uploads, paginating `ListObjectVersions` to remove all versions and delete markers with zero extra round-trips on non-locked/`filetree` buckets, and on `AccessDenied` retrying with `BypassGovernanceRetention=True`, clearing active `LegalHold: ON`, and waiting out short `<= 60s` `COMPLIANCE` locks before deleting buckets)
   - Exclusion manifest: `tests/conformance/ceph_s3_tests_exclusions.txt`
   - Runs pinned `ceph/s3-tests` (`s3tests/functional`, commit `5b3987116eca0b4b8fa57d6b10f3db57bab196b6`) against both `cas` (`362` executed tests, `1` upstream-skipped `test_bucket_get_location`, including `5` Bucket Public Access Block tests, Bucket Ownership Controls CRUD, idempotent `CompleteMultipartUpload` retries, `4` dynamic `x-amz-expiration` header tests, `45` SSE-S3/SSE-C/bucket-encryption/encrypted-copy tests, and all `39 / 39` upstream Object Lock tests; `website` is also un-excluded) and `filetree` (`240` executed tests, `1` upstream-skipped `test_bucket_get_location`, including `5` Bucket Public Access Block tests, Bucket Ownership Controls CRUD, idempotent `CompleteMultipartUpload` retries, and `4` dynamic `x-amz-expiration` header tests) storage backends. Any unexcluded test failure (or zero-executed-tests filter error) fails the job.

## Backend Coverage Matrix

- **`cas` backend (`362` executed / `363` selected):** Runs core S3 operations, **Bucket Ownership Controls** (`Get/Put/DeleteBucketOwnershipControls` for `BucketOwnerEnforced`), **Idempotent `CompleteMultipartUpload` Retries**, **Bucket Public Access Block** (`Get/Put/DeletePublicAccessBlock`, `BlockPublicPolicy`, `RestrictPublicBuckets`), **Dynamic `x-amz-expiration` Lifecycle Headers**, **At-Rest Server-Side Encryption (`SSE-S3` & `SSE-C`)** (`Get/Put/DeleteBucketEncryption` `?encryption` with `AES256` default encryption, explicit `x-amz-server-side-encryption: AES256` single-part & multipart uploads up to 8 MiB, `SSE-C` customer-provided AES-256 single-part, 30 MiB aligned/unaligned multipart, `HeadObject`, range reads, `GetObjectAttributes`, key/MD5/conflict validation, all `16 / 16` `test_copy_enc` `SSE-S3`/`SSE-C` copy transitions across `1 B`–`8 MiB`, and `UploadPartCopy` encrypted transitions; `snowy_nuke_bucket` deletes `SSE-C` objects cleanly without customer keys), **Object Versioning** (`Put/GetBucketVersioning` including `MFADelete=Disabled`, `ListObjectVersions`, version-aware `Get/Head/Put/Copy/Delete/DeleteObjects`, delete markers, multipart versioning, versioned `GetObjectAttributes`), **Object Lock / WORM & Legal Hold** (`CreateBucket` `x-amz-bucket-object-lock-enabled`, `Get/PutObjectLockConfiguration` including post-creation enablement on versioned buckets and `<DefaultRetention>` `Days`/`Years`, irreversible versioning lock, `Get/PutObjectRetention` in `GOVERNANCE`/`COMPLIANCE` modes with `BypassGovernanceRetention`, `Get/PutObjectLegalHold` `ON`/`OFF`, write-time & multipart lock headers, versioned & multi-object delete lock enforcement), **Object & Bucket Tagging** (including bare `x-amz-tagging` keys), **Bucket Lifecycle Configuration** CRUD & validation, persisted `Cache-Control`/`Expires`/`Content-Encoding` (`aws-chunked` stripping) HTTP headers, **Flexible S3 Checksums** (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` — `COMPOSITE` and algebraic `FULL_OBJECT`), **Completed-Object `GET`/`HEAD ?partNumber=N`**, **`GetObjectAttributes` (`?attributes`)**, and **`ListBuckets` pagination**.
- **`filetree` backend (`240` executed / `241` selected):** Runs core S3 operations, **Bucket Ownership Controls**, **Idempotent `CompleteMultipartUpload` Retries**, **Bucket Public Access Block**, **Dynamic `x-amz-expiration` Lifecycle Headers**, **Object & Bucket Tagging**, **Bucket Lifecycle Configuration** CRUD & validation, persisted HTTP headers, **Flexible S3 Checksums**, **Completed-Object `GET`/`HEAD ?partNumber=N`**, **`GetObjectAttributes` (`?attributes`)**, and **`ListBuckets` pagination**. Because `filetree` buckets preserve a plain POSIX `buckets/{bucket}/{key}` layout with zero sidecars and intentionally reject `PutBucketVersioning`, Object Lock, `PutBucketEncryption`, and SSE headers with `400 InvalidBucketState`, `snowy_conformance ceph` automatically appends versioning, Object Lock, and SSE/encryption exclusion tokens (plus POSIX file-vs-directory collision deselections) when `STORAGE_BACKEND=filetree`.

## Running Locally

Build the static binary first:

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o target/snowy ./cmd/snowy
```

All conformance and E2E suites live in the pure-stdlib typed Python package `tests/conformance/snowy_conformance/` and run through `python3 -m snowy_conformance <suite>` (or the `mise` tasks below, which build `target/snowy` automatically):

### Tigris Compatibility Suite

```bash
mise run conformance:tigris
# or validate an existing results JSON:
PYTHONPATH=tests/conformance python3 -m snowy_conformance tigris --check-only results.json
```

### Litestream Replication & Restore E2E Suite

```bash
mise run conformance:litestream
```

### Real-Embeddings Vector E2E Suite (Local Only)

Exercises a live `snowy serve` instance against any OpenAI-compatible `/v1/embeddings` provider (oMLX, Ollama, OpenAI, LM Studio) — auto-detecting vector dimension, populating a bucket with markdown fixtures, computing and storing real embeddings via both the Control-Plane REST API and `snowy bucket vectors put`, verifying paraphrased semantic top-1 search, metadata pre-filtering (`$and`, `$gte`, `$startsWith`, strict JSON typing), `max_distance`, non-filterable key guards, multi-chunk S3 `DeleteObject` async cleanup, and restart persistence:

```bash
# Local oMLX (default http://127.0.0.1:8000/v1; auto-selects an embedding model if omitted)
# Also reads EMBED_* / OMLX_API_KEY / OPENAI_API_KEY automatically from repo-root .env if present
mise run conformance:vectors

# Local Ollama (no API key required)
EMBED_BASE_URL=http://127.0.0.1:11434/v1 EMBED_MODEL=embeddinggemma mise run conformance:vectors

# OpenAI
EMBED_BASE_URL=https://api.openai.com/v1 EMBED_API_KEY="sk-..." EMBED_MODEL=text-embedding-3-small mise run conformance:vectors

# Inspect available models or pass flags directly
PYTHONPATH=tests/conformance python3 -m snowy_conformance vectors --list-models
PYTHONPATH=tests/conformance python3 -m snowy_conformance vectors --help
```

### Ceph `s3-tests` Suite

Run against `cas` or `filetree`:

```bash
mise run conformance:ceph:cas
mise run conformance:ceph:filetree
```

Useful local flags and overrides (`PYTHONPATH=tests/conformance python3 -m snowy_conformance ceph ...`):

- `--bootstrap-only` — boots `snowy serve --dev`, mints `main`, `alt`, and `tenant` credentials via the `snowy` CLI, verifies the default bucket backend override, generates and validates `s3tests.conf`, and parses the exclusion manifest without requiring network access.
- `--print-exclusions` — validates `ceph_s3_tests_exclusions.txt` against supported sentinel nodeids and prints the generated `pytest -k` expression for the active `STORAGE_BACKEND` (`cas` or `filetree`).
- `CEPH_S3TESTS_DIR=/path/to/s3-tests` — reuse an existing local clone instead of fetching from GitHub.
- `SNOWY_BIN=/path/to/snowy` — override the `snowy` binary path.

### Python Tooling Checks

Format, lint (including strict Ruff complexity rules in `pyproject.toml`), type-check with `ty`, and run Python unit tests:

```bash
mise run py:check
```

## Maintaining Exclusions & Pass-Lists

- **`tigris_passlist.txt`** is a monotonic pass-list ratchet: only add newly passing operations (sorted alphabetically); never remove passing operations to hide regressions.
- **`ceph_s3_tests_exclusions.txt`** documents remaining out-of-scope S3 features (MFA Delete, multi-grantee ACLs, full IAM/STS policies, lifecycle storage-class transitions, Ceph RGW `rgw_lc_debug_interval`-dependent lifecycle execution tests, SSE-KMS, logging, notifications, replication, Glacier/restore, S3 Select, SigV2, and Ceph RGW-specific extensions). Each section carries a comment explaining why the group is excluded. Remove patterns as SnowyS3 implements additional subresources.
