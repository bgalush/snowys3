# SnowyS3

Object storage for small spaces.

SnowyS3 is a single-node, S3-compatible object storage server and CLI backed by SQLite. It ships as a single static binary with no external dependencies—built for homelabs, small teams, edge deployments, and local development where running a distributed cluster is overkill.

[Documentation](https://bgalush.github.io/snowys3/docs/) · [Getting Started](https://bgalush.github.io/snowys3/docs/getting-started/) · [Releases](https://github.com/bgalush/snowys3/releases)

## Highlights

- **Single static binary:** Server, SQLite metadata store, background workers, and CLI in one executable—no external services required.
- **Three storage backends:** Mix plain filesystem folders, deduplicated content-addressed storage, and in-memory buckets in the same server.
- **Built-in admin and S3 CLI:** Manage users, buckets, and keys—with browser or password login—and upload, stream, or presign objects from `snowy` without touching `~/.aws`.
- **Security and integrity:** Role-based access control, at-rest encryption with key rotation, Object Lock (WORM), end-to-end checksums, bit-rot scrubbing, and audit logging.
- **Rich S3 support:** Versioning, lifecycle rules, static website hosting, event webhooks, and per-bucket vector search.
- **Simple to operate:** Online SQLite backups, Litestream replication, offline restore, Prometheus metrics, and distroless container images.

## Installation

Install with [mise](https://mise.jdx.dev/):

```sh
mise use -g "github:bgalush/snowys3[bin=snowy]@latest"
```

Prebuilt binaries for Linux, macOS, and Windows, Linux packages (`.deb`, `.rpm`, `.apk`, Arch), and multi-arch container images are available on [GitHub Releases](https://github.com/bgalush/snowys3/releases). See the [installation guide](https://bgalush.github.io/snowys3/docs/getting-started/#installation) for all options.

## Quickstart

Start an ephemeral local server on `http://127.0.0.1:9000`:

```sh
snowy serve --dev
```

In another terminal, log in with the dev admin credentials printed on startup, create a bucket, and store an object:

```sh
snowy login --addr http://127.0.0.1:9000 --username admin
snowy bucket create notes --type cas
snowy key create local --save

echo "hello snowy" | snowy s3 cp - s3://notes/hello.txt
snowy s3 cp s3://notes/hello.txt -
```

### Docker

Run with persistent storage mounted at `/data`:

```sh
docker run --rm -p 9000:9000 -v snowy-data:/data ghcr.io/bgalush/snowys3:latest
```

Or start ephemeral dev mode directly:

```sh
docker run --rm -p 9000:9000 ghcr.io/bgalush/snowys3:latest serve --dev
```

## Storage Backends

Each bucket chooses its own backend at creation time:

| Backend | Best for | How it stores objects |
| :--- | :--- | :--- |
| **Filetree** | Media libraries, SMB shares, rsync or restic | Plain directories and files on disk with no sidecars |
| **Content-Addressable (CAS)** | Backups, artifacts, encrypted workloads | Deduplicated blobs with zero-copy copies, encryption, and Object Lock |
| **Memory** | Tests, CI pipelines, ephemeral caches | RAM only, with nothing written to disk |

## Documentation

Full guides and reference documentation are published at [bgalush.github.io/snowys3/docs](https://bgalush.github.io/snowys3/docs/):

- [Getting Started](https://bgalush.github.io/snowys3/docs/getting-started/) — Installation, local quickstart, and production setup
- [Storage Backends](https://bgalush.github.io/snowys3/docs/guides/storage-backends/) — Filetree, content-addressed, and memory buckets
- [Access Control](https://bgalush.github.io/snowys3/docs/guides/access-control/) — Users, roles, prefix grants, and S3 keys
- [CLI Reference](https://bgalush.github.io/snowys3/docs/reference/cli/) — Command groups, profiles, and `snowy s3`
- [Operations](https://bgalush.github.io/snowys3/docs/operations/) — Deployment, backups, restore, audit logging, and monitoring
- [S3 Compatibility](https://bgalush.github.io/snowys3/docs/reference/s3-compatibility/) — Supported APIs, conformance suites, and non-goals

## License

SnowyS3 is licensed under the [Apache License 2.0](LICENSE).
