# SnowyS3

Single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Highlights

- **Zero external dependencies:** Pure-Go SQLite, embedded background workers, online `VACUUM INTO` backups, scheduled bucket lifecycle sweeps, and Prometheus metrics (`/snowy/metrics`) in one binary.
- **Three per-bucket storage backends:** `cas` (content-addressed SHA-256 deduplication, zero-copy Part-Manifest multipart/copies, and Object Versioning), `filetree` (plain POSIX directories with online `snowy bucket scan` and live `--watch`), and `memory` (ephemeral RAM with Object Versioning).
- **Rich S3 protocol support:** Object Versioning (`cas` & `memory`), Object & Bucket Tagging, Bucket Lifecycle rules (expiration, noncurrent version expiration, expired delete markers, abort incomplete multipart), persisted object HTTP headers, `RenameObject`, and SigV4 browser `POST` uploads.
- **Vault-style CLI & `snowy s3`:** Manage principals, buckets, versioning, lifecycle policies, prefix-scoped S3 keys, and backups; stream `stdin`/`stdout`, manage object versions and tags, move objects atomically via `RenameObject`, and generate presigned URLs without touching `~/.aws`.
- **Integrity & safety:** End-to-end S3 checksums, strict version-aware quotas with in-flight reservations, background bit-rot scrubber, crash-orphan sweeper, and offline `snowy restore`.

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

Verify the installation with `snowy --version` (`-v`) or `snowy version`. Prebuilt archives, `.deb`/`.rpm` packages, and container images are also available on [GitHub Releases](https://github.com/bgalush/snowys3/releases) — see the [Getting Started](site/content/docs/getting-started.md) guide.

## Quickstart

```sh
# Start an ephemeral local server on http://127.0.0.1:9000
snowy serve --dev

# Or run the distroless OCI image with persistent storage
docker run --rm -p 9000:9000 -v snowy-data:/data ghcr.io/bgalush/snowys3:latest
```

## Documentation

Full guides and reference documentation live in [`site/content/docs/`](site/content/docs/) and are published at <https://bgalush.github.io/snowys3/docs/>.
