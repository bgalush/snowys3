# SnowyS3

Single-node, S3-compatible object storage server and Vault-style CLI distributed as a single static binary (`snowy`, `CGO_ENABLED=0`) backed by pure-Go SQLite.

## Highlights

- **Zero external dependencies:** Pure-Go SQLite, embedded background workers, online `VACUUM INTO` backups, scheduled bucket lifecycle sweeps, and Prometheus metrics (`/snowy/metrics`) in one binary. Root `mise.toml` is Go-only (Hugo docs tooling is isolated in `site/mise.toml`).
- **Three per-bucket storage backends:** `cas` (content-addressed SHA-256 deduplication, zero-copy Part-Manifest multipart/copies, GF(2) algebraic `FULL_OBJECT` CRC-combine, Object Versioning, and S3 Object Lock / WORM), `filetree` (plain POSIX directories with zero on-disk sidecars, online `snowy bucket scan`, and live `--watch`), and `memory` (ephemeral RAM with Object Versioning and Object Lock / WORM).
- **Rich S3 protocol support:** S3 Object Lock / WORM (`cas` & `memory`: `GOVERNANCE`/`COMPLIANCE` retention, `LegalHold`, bucket `<DefaultRetention>`, `BypassGovernanceRetention`, backup-safe RBAC, and integrity header enforcement), Persisted Flexible S3 Checksums (`CRC32`, `CRC32C`, `SHA1`, `SHA256`, `CRC64NVME` in `COMPOSITE` and `FULL_OBJECT` modes), completed-object `GET`/`HEAD ?partNumber=N`, `GetObjectAttributes` (`?attributes`), `ListBuckets` pagination, Object Versioning (`cas` & `memory`), Object & Bucket Tagging, lock-aware Bucket Lifecycle rules, persisted object HTTP headers, `RenameObject`, and SigV4 browser `POST` uploads.
- **Vault-style CLI & `snowy s3`:** Manage principals, buckets, versioning, Object Lock (`snowy bucket lock`, `snowy s3 lock`), lifecycle policies, prefix-scoped S3 keys, and backups; stream `stdin`/`stdout` with `--checksum-algorithm` and `--lock-*`, inspect checksums, `PartsCount`, and lock state via `snowy s3 stat`, manage object versions and tags, move objects atomically via `RenameObject`, and generate presigned URLs without touching `~/.aws`.
- **Integrity & safety:** Immutable WORM backups resistant to compromised backup keys, end-to-end persisted S3 checksums, strict version-aware quotas with in-flight reservations, background bit-rot scrubber, crash-orphan sweeper, and offline `snowy restore`.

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
