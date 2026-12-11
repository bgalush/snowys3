---
title: Getting Started
weight: 1
---

SnowyS3 packages both the S3 server daemon (`snowy serve`) and the remote management & S3 client CLI (`snowy`) into a single static binary with zero external runtime dependencies.

## Installation

### mise

Install the latest release binary globally with [mise](https://mise.jdx.dev/):

```sh
mise use -g "github:bgalush/snowys3[bin=snowy]@latest"
```

Or add SnowyS3 to `~/.config/mise/config.toml`:

```toml
[tools]
"github:bgalush/snowys3[bin=snowy]" = "latest"
```

### Prebuilt Binaries & Packages

Download the latest release archive or Linux package (`.deb`, `.rpm`, `.apk`, `archlinux`) from [GitHub Releases](https://github.com/bgalush/snowys3/releases) for Linux, macOS, and Windows (`amd64` and `arm64`, including `windows/arm64`), accompanied by SHA-256 `checksums.txt` and Sigstore build provenance attestations.

Linux packages install:
- `/usr/bin/snowy`
- `/etc/systemd/system/snowy.service`
- `/etc/snowy/snowy.env` (mode `0640`)
- Bash, Zsh, and Fish shell completions

Verify any binary installation with `snowy --version` (`-v`) or `snowy version`:

```sh
snowy --version
```

### Container Image (OCI / Docker)

Multi-architecture (`linux/amd64`, `linux/arm64`) distroless images with Sigstore build provenance attestations are published to GitHub Container Registry (`ghcr.io/bgalush/snowys3`):

```sh
# Persistent startup with a mounted data volume (defaults to: serve --data-dir /data)
docker run --rm -p 9000:9000 -v snowy-data:/data ghcr.io/bgalush/snowys3:latest

# Ephemeral --dev mode works directly out of the box (no env overrides required)
docker run --rm -p 9000:9000 ghcr.io/bgalush/snowys3:latest serve --dev
```

### Build from Source

Requires Go 1.27+ (all local dev, lint, OpenSpec, and Hugo docs tools are pinned in root `mise.toml`, while compiling `snowy` itself only needs Go):

```sh
CGO_ENABLED=0 go build -o target/snowy ./cmd/snowy
```

## Quickstart (`--dev` Mode)

Start an ephemeral local server on `http://127.0.0.1:9000`:

```sh
snowy serve --dev
```

In `--dev` mode:
- A temporary data directory is created automatically and removed on exit (unless `--data-dir` / `SNOWY_SERVER_DATA_DIR` is explicitly set).
- Default bucket type is `memory` (override with `--default-bucket-type cas` or `filetree`).
- An ephemeral dev `admin` account is seeded and printed to `stderr` on startup.
- An ephemeral random 32-byte `SSE-S3` KEK is generated in memory and plaintext HTTP `SSE-C` is permitted for local testing (in production, `SSE-S3` requires persistent `--master-key` and `SSE-C` requires HTTPS).
- Diagnostic logs default to human-readable `text` on `stderr` and `--audit-level` defaults to `off` (production defaults to `json` diagnostics on `stderr` and `--audit-level=mutations` JSONL audit records on `stdout`).

Endpoints served on the single HTTP port (`127.0.0.1:9000` by default):
- **Status Landing Page:** `http://127.0.0.1:9000/snowy`
- **Control-Plane REST API:** `http://127.0.0.1:9000/snowy/api/v1/*`
- **OpenAPI 3.1 Spec:** `http://127.0.0.1:9000/snowy/api/v1/openapi.json`
- **Health & Readiness Probes:** `/snowy/healthz` and `/snowy/readyz`
- **Prometheus Metrics:** `/snowy/metrics` (Bearer-protected by default)
- **S3 Data Plane:** `/` (path-style and optional virtual-hosted-style)

## First-Boot Production Setup

Outside `--dev` mode, SnowyS3 **never** creates a silent default password. On an empty database, choose one of two bootstrap paths:

### Option A: One-Time Setup Token (`snowy init`)

Start the server:

```sh
snowy serve --data-dir /var/lib/snowy
```

SnowyS3 logs a single-use setup token to `stderr`. Redeem it once with `snowy init` to create the initial `human` `admin` account and save your session token to `~/.config/snowy/profiles.yaml`:

```sh
snowy init \
  --addr http://127.0.0.1:9000 \
  --setup-token <setup-token-from-stderr> \
  --username admin
```

`snowy init` prompts for the admin password interactively (or accepts `--password` for automation), invalidates the setup token immediately, and sets the active CLI profile (`default` unless `--profile <name>` is passed).

### Option B: Declarative First-Boot Environment Variables

For headless/automated deployments (Docker, Kubernetes, systemd), supply both variables before first boot (file-based secrets via `*_FILE` are supported for the password):

```sh
export SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME=admin
export SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE=/run/secrets/snowy_admin_pw
snowy serve --data-dir /var/lib/snowy
```

Once at least one user exists in SQLite, both declarative bootstrap and `POST /snowy/api/v1/bootstrap` are permanently disabled (`409 Conflict`).

## End-to-End Walkthrough

After starting SnowyS3, authenticate, create a bucket, mint an S3 access key, and transfer objects:

```sh
# 1. Log in and store a Control-Plane Bearer token in profiles.yaml
snowy login --addr http://127.0.0.1:9000 --username admin

# 2. Verify identity and server status
snowy whoami
snowy status

# 3. Create a CAS-backed bucket with a 10 GiB logical quota
snowy bucket create artifacts --type cas --max-bytes 10GiB

# 4. Create an S3 SigV4 key and save it into the active CLI profile
snowy key create local-dev --save

# 5. Upload, list, inspect, and download objects with snowy s3
echo "hello snowy" | snowy s3 cp - s3://artifacts/hello.txt
snowy s3 ls s3://artifacts/
snowy s3 stat s3://artifacts/hello.txt
snowy s3 cp s3://artifacts/hello.txt -

# 6. Generate a 15-minute presigned GET URL
snowy s3 presign s3://artifacts/hello.txt --ttl 15m

# 7. (Optional) Create an immutable WORM backup bucket with Object Lock (cas or memory)
snowy bucket create backups --type cas --object-lock
snowy bucket lock set-default backups --mode GOVERNANCE --days 30

# 8. (Optional) Enable default SSE-S3 (AES256) encryption on a CAS bucket
snowy bucket encryption enable artifacts
snowy s3 cp --sse AES256 ./secret.bin s3://artifacts/secret.bin
snowy s3 stat s3://artifacts/secret.bin
```

{{< callout type="info" >}}
`snowy s3` never reads `~/.aws/credentials`, `~/.aws/config`, or EC2 IMDS. It uses only explicit flags, `SNOWY_*` / `AWS_*` environment variables, or your SnowyS3 profile (`profiles.yaml`).
{{< /callout >}}

{{< callout type="tip" >}}
New in `v0.9.0`: **Per-Bucket Vector Indexes (`sqlite-vec`)** add pure-Go similarity search and AWS-aligned metadata pre-filtering across `cas`, `filetree`, and `memory` buckets (`snowy bucket vectors`), alongside **v1 Control-Plane/CLI ergonomics & hardening** (`--master-key`, paginated `{items, next_cursor}` responses, structured exit codes `0–5`, OTel metrics/tracing) and expanded **S3 conformance** (`BucketOwnershipControls` CRUD, literal `RenameObject` keys, idempotent `CompleteMultipartUpload` retries). See [Vector Indexes](../vector-indexes/), [CLI & snowy s3 Reference](../cli-reference/), and [S3 Compatibility & Conformance](../s3-compatibility/).
{{< /callout >}}
