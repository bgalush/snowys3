---
title: Getting Started
weight: 2
---

Before you begin, install the `snowy` binary following the [Installation](../installation/) guide.

## Local quickstart

Start an ephemeral server on `http://127.0.0.1:9000`:

```sh
snowy serve --dev
```

Development mode is designed for fast local iteration:

- Data lives in a temporary directory cleaned up on exit unless `--data-dir` is set.
- New buckets default to in-memory storage; override with `--default-bucket-type`.
- A temporary admin password is generated and printed to standard error on startup.
- Server-side encryption uses an ephemeral in-memory key, and customer-provided encryption works over plain HTTP.
- Diagnostic logs use readable text format and audit logging is turned off.

### Upload your first object

In a second terminal, log in with the printed dev credentials, create a bucket, mint an S3 key, and copy an object:

```sh
# Log in and save a Control-Plane token to your active CLI profile
snowy login --addr http://127.0.0.1:9000 --username admin

# Create a content-addressed bucket with a 10 GiB quota
snowy bucket create artifacts --type cas --max-bytes 10GiB

# Mint an S3 access key and save it into the active CLI profile
snowy key create local-dev --save

# Upload, list, inspect, and download objects
echo "hello snowy" | snowy s3 cp - s3://artifacts/hello.txt
snowy s3 ls s3://artifacts/
snowy s3 stat s3://artifacts/hello.txt
snowy s3 cp s3://artifacts/hello.txt -
```

Generate a temporary presigned link for any object:

```sh
snowy s3 presign s3://artifacts/hello.txt --ttl 15m
```

{{< callout type="info" >}}
`snowy s3` never reads `~/.aws/credentials`, `~/.aws/config`, or cloud instance metadata. It only uses explicit flags, environment variables, or your SnowyS3 profile—see [Profiles](../guides/profiles/) to manage multiple servers and export credentials.
{{< /callout >}}

---

## Single-port layout

SnowyS3 serves the S3 API and its management endpoints on one HTTP port, defaulting to `127.0.0.1:9000`:

| Path | Purpose |
| :--- | :--- |
| `/` | S3 data plane, path-style and optional virtual-hosted-style |
| `/snowy` | Minimal HTML landing page |
| `/snowy/api/v1/*` | Control-Plane REST API |
| `/snowy/api/v1/openapi.json` | OpenAPI 3.1 specification |
| `/snowy/healthz`, `/snowy/readyz` | Liveness and readiness probes |
| `/snowy/metrics` | Prometheus metrics, authenticated by default |

---

## Production first boot

Outside dev mode, SnowyS3 never creates a default password. On a fresh database, choose one of two bootstrap flows.

### Option 1: One-time setup token

Start the server pointing at a persistent data directory:

```sh
snowy serve --data-dir /var/lib/snowy
```

On first boot, SnowyS3 prints a single-use setup token to standard error. Redeem it with `snowy init` to create the initial admin user and configure your CLI [profile](../guides/profiles/):

```sh
snowy init \
  --addr http://127.0.0.1:9000 \
  --setup-token <setup-token-from-stderr> \
  --username admin
```

`snowy init` prompts for a password interactively or accepts `--password`, invalidates the setup token immediately, and activates the profile.

### Option 2: Headless environment variables

For Docker, Kubernetes, or systemd deployments, provide credentials through environment variables before first boot. File-backed `*_FILE` variables are supported for the password:

```sh
export SNOWY_SERVER_BOOTSTRAP_ADMIN_USERNAME=admin
export SNOWY_SERVER_BOOTSTRAP_ADMIN_PASSWORD_FILE=/run/secrets/snowy_admin_pw
snowy serve --data-dir /var/lib/snowy
```

Once at least one user exists in SQLite, both bootstrap methods are permanently disabled.

## Next steps

- Learn how the three [Storage Backends](../guides/storage-backends/) differ and when to use each one.
- Set up users, roles, and scoped S3 keys in [Access Control](../guides/access-control/).
- Switch between servers and export S3 credentials in [Profiles](../guides/profiles/).
- Configure systemd, Docker, or a reverse proxy in [Deployment](../operations/deployment/).
