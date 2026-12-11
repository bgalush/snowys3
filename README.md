# SnowyS3

Single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Highlights

- **Zero external dependencies:** Pure-Go SQLite, embedded background workers, online `VACUUM INTO` backups, scheduled bucket lifecycle sweeps, and Prometheus metrics (`/snowy/metrics`) in one binary. All local dev, lint, OpenSpec, and Hugo docs tooling is pinned in the root `mise.toml`.
- **Three per-bucket storage backends:** `cas` (content-addressed SHA-256 deduplication for `raw` blobs, seekable 64 KiB `AES-256-GCM` at-rest encryption with ciphertext-SHA256 blob naming, zero-copy Part-Manifest multipart/copies, GF(2) algebraic `FULL_OBJECT` CRC-combine, Object Versioning, and S3 Object Lock / WORM), `filetree` (plain POSIX directories with zero on-disk sidecars, online `snowy bucket scan`, and live `--watch`), and `memory` (ephemeral RAM with `SSE-S3`/`SSE-C`, Object Versioning, and Object Lock / WORM).
- **Per-bucket pure-Go vector indexes (`sqlite-vec`):** Create typed vector indexes (`float32`, `cosine` / `euclidean`) scoped to any `cas`, `filetree`, or `memory` bucket via `/snowy/api/v1/buckets/{bucket}/vectors/*` and `snowy bucket vectors`, backed by pure-Go `modernc.org/sqlite/vec` with AWS-aligned JSON metadata pre-filtering (`$eq`, `$ne`, `$gt`, `$gte`, `$lt`, `$lte`, `$in`, `$nin`, `$startsWith`, `$and`, `$or`), bounded disk/memory quotas, atomic `snowy restore` reconciliation, inline cleanup on bucket deletion, and async cleanup on permanent S3 object deletion.
- **Rich S3 protocol support:** At-rest object encryption on `cas` & `memory` (`SSE-S3` `AES256` with bucket default `?encryption`, zero-persistence `SSE-C` with production HTTPS enforcement, and zero-downtime + offline master key rotation), S3 Object Lock / WORM (`GOVERNANCE`/`COMPLIANCE` retention, `LegalHold`, bucket `<DefaultRetention>`, `BypassGovernanceRetention`, backup-safe RBAC, and integrity header enforcement), **Bucket Public Access Block & Policy Status** (`?publicAccessBlock`, `?policyStatus`, safe-by-default `--default-block-public-access=true`, zero-bypass `BlockPublicPolicy` & `RestrictPublicBuckets` across `cas`/`filetree`/`memory`), **Bucket Ownership Controls CRUD** (`?ownershipControls` enforcing `BucketOwnerEnforced`), **Static Website Hosting & Live Single-Port Serving** (`?website`, per-object `x-amz-website-redirect-location`, `--website-domain` & `--website-custom-domains` with strict 4-tier host precedence and `/snowy*` isolation, `IndexDocument`, `ErrorDocument`, `RedirectAllRequestsTo`, `RoutingRules`, and `SSE-S3` transparent serving), **S3 Bucket Event Notifications & Pure In-Memory Webhook Delivery** (`?notification` `<TopicConfiguration>` referencing admin-managed `arn:snowy:webhook::<name>` targets, prefix/suffix filters, zero hot-path SQLite writes, AWS S3 Event Notification JSON + CloudEvents v1.0 Binary headers + Standard Webhooks HMAC-SHA256 + optional Bearer auth across `cas`/`filetree`/`memory`), Persisted Flexible S3 Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` in `COMPOSITE` and `FULL_OBJECT` modes), idempotent `CompleteMultipartUpload` retries, completed-object `GET`/`HEAD ?partNumber=N`, `GetObjectAttributes` (`?attributes`), `ListBuckets` pagination, Object Versioning (`cas` & `memory`), Object & Bucket Tagging, lock-aware Bucket Lifecycle rules with **dynamic `x-amz-expiration` response headers**, persisted object HTTP headers, literal-key `RenameObject`, and SigV4 browser `POST` uploads.
- **Vault-style CLI & `snowy s3`:** Interactive browser device login (`snowy login`, with `--no-browser` for SSH/headless shells and `--force` to bypass valid-token short-circuiting) alongside direct credentials for CI; manage principals, buckets, grants (`snowy bucket grant`), vector indexes (`snowy bucket vectors`), versioning, Object Lock (`snowy bucket lock`, `snowy s3 lock`), bucket default encryption (`snowy bucket encryption`), Bucket Public Access Block (`snowy bucket public-access-block`), Static Website Hosting (`snowy bucket website`), admin-managed webhook targets & recent in-memory delivery inspection (`snowy webhook list|get|create|update|delete|test|deliveries`), bucket event notification rules (`snowy bucket notification get|set|delete`), master key rotation (online `snowy encryption rotate` and offline `snowy encryption rotate --offline`, including encrypted webhook secrets/tokens), lifecycle policies, prefix-scoped S3 keys, and backups; stream `stdin`/`stdout` with `--sse AES256`, `--sse-c-key*`, `--checksum-algorithm`, `--lock-*`, and `--website-redirect`, inspect SSE/checksum/`PARTS_COUNT`/lock/`WEBSITE_REDIRECT_LOCATION` metadata via `snowy s3 stat`, manage object versions and tags, move objects atomically via `RenameObject`, and generate presigned URLs without touching `~/.aws`.
- **Integrity & safety:** Authenticated at-rest encryption (`aes256gcm-v1`) with fail-closed production HTTPS and `--master-key` guards, `SIGHUP` TLS certificate hot-reload and native-TLS HSTS (`--hsts-max-age`), rate limiting on `/bootstrap` and expensive admin endpoints, built-in `snowy healthcheck` for distroless containers, fail-closed SSRF-hardened outbound webhook engine (dial-time DNS/IP blocking, disabled `3xx` redirects, `--webhook-allowed-cidrs` / `--webhook-allow-http` / `--webhook-timeout`, HKDF-SHA256 encrypted target credentials, and `409 Conflict` delete protection), immutable WORM backups resistant to compromised backup keys, end-to-end persisted S3 checksums, strict version-aware quotas with in-flight reservations, encryption-aware background bit-rot scrubber (verifying ciphertext SHA-256 plus `SSE-S3` GCM chunk tags), crash-orphan sweeper, and offline `snowy restore`.
- **Audit & diagnostic logging:** Unified 12-factor `stderr` diagnostic `slog` (`json`/`text`), off-SQLite append-only JSONL audit trail with pure-Go size/age/gzip rotating `0600` file sink (`SIGHUP` reopen for external `logrotate`), `stdout` sink, and **Async Batched Audit HTTP Webhook Sink** (`--audit-webhook-url` shipping NDJSON batches in `best-effort` and synchronous per-event POST quorum in `strict`, with Standard Webhooks HMAC-SHA256 and optional Bearer auth), tiered `--audit-level` (`off`/`control`/`mutations`/`all`), `best-effort` and Vault-style 2-stage `strict` fail-closed delivery (`intent` + `outcome` with per-write `fsync` and multi-sink quorum), always-on hard secret redaction, HKDF-SHA256 PII `hmac` (with offline `snowy audit hash`) and `omit` modes, `request_id`/`run_id` and W3C `traceparent` correlation, and bounded Prometheus audit & webhook metrics.

## Installation

### mise

```sh
mise use -g "github:bgalush/snowys3[bin=snowy]@latest"
```

Or pin it in `~/.config/mise/config.toml`:

```toml
[tools]
"github:bgalush/snowys3[bin=snowy]" = "latest"
```

Verify the installation with `snowy --version` (`-v`) or `snowy version`. Prebuilt archives (Linux, macOS, and Windows `amd64`/`arm64`, including `windows/arm64`), Linux packages (`.deb`/`.rpm`/`.apk`/`archlinux` with mode `0640` `/etc/snowy/snowy.env`), Sigstore attestations, and multi-arch container images are also available on [GitHub Releases](https://github.com/bgalush/snowys3/releases) — see the [Getting Started](site/content/docs/getting-started.md) guide.

## Quickstart

```sh
# Start an ephemeral local server on http://127.0.0.1:9000
snowy serve --dev

# Run the distroless OCI image with persistent storage (defaults to: serve --data-dir /data)
docker run --rm -p 9000:9000 -v snowy-data:/data ghcr.io/bgalush/snowys3:latest

# Or run the OCI image in ephemeral --dev mode directly out of the box
docker run --rm -p 9000:9000 ghcr.io/bgalush/snowys3:latest serve --dev
```

## Documentation

Full guides and reference documentation live in [`site/content/docs/`](site/content/docs/) and are published at <https://bgalush.github.io/snowys3/docs/>.
