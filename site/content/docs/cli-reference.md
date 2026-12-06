---
title: CLI & snowy s3 Reference
weight: 5
---

The `snowy` binary includes a Vault-style remote CLI for managing SnowyS3 servers and transferring objects over S3.

## Profiles (`profiles.yaml`)

Connection settings and credentials are stored in `$XDG_CONFIG_HOME/snowy/profiles.yaml` (default `~/.config/snowy/profiles.yaml`). SnowyS3 creates the directory with mode `0700` and writes `profiles.yaml` atomically with mode `0600`.

```yaml
active_profile: prod
profiles:
  prod:
    addr: https://s3.example.com
    token: snowy_tok_...
    access_key_id: AKIA...
    secret_access_key: ...
    ca_cert: /etc/ssl/certs/homelab-ca.pem
  dev:
    addr: http://127.0.0.1:9000
    token: snowy_tok_...
```

- `snowy init` and `snowy login` save `addr`, `token`, `ca_cert`, and `insecure` into `--profile` (default `default`) and set `active_profile` (pass `--no-save` to skip writing `profiles.yaml`).
- `snowy key create <name> --save` saves the newly minted `access_key_id` and `secret_access_key` into the active profile.
- `snowy profile update <name>` allows manual edits to any profile field (`--addr`, `--token`, `--access-key-id`, `--secret-access-key`, `--session-token`, `--ca-cert`, `--insecure`).

### Precedence

All remote commands resolve settings in strict order:
1. CLI flags (`--addr`, `--token`, `--profile`, `--ca-cert`, `--insecure`, `-o/--output`)
2. Environment variables (`SNOWY_ADDR`, `SNOWY_TOKEN`, `SNOWY_PROFILE`, `SNOWY_CA_CERT`, `SNOWY_INSECURE`, `SNOWY_OUTPUT`)
3. Selected profile in `profiles.yaml`

### Output Formats & Confirmations

- `-o table` *(default)*: Human-readable deterministic aligned table.
- `-o json` / `-o yaml`: Structured `snake_case` output for scripts and automation.
- Destructive commands (`delete`, `bucket scan --prune`, `s3 rm --recursive`, `restore`) prompt for confirmation interactively unless `-y` / `--yes` is passed.
- `snowy bucket delete <bucket> --force` additionally authorizes deleting a non-empty bucket (server-side `DELETE /snowy/api/v1/buckets/{bucket}?force=true`). Combine `--force -y` for non-interactive force deletion.

---

## Control-Plane Commands

### Authentication & Server Status

| Command | Description |
| :--- | :--- |
| `snowy init [--setup-token ...] [--username ...] [--password ...] [--no-save]` | Redeem the one-time setup token on a fresh server and create the initial `human` `admin`. |
| `snowy login [--username ...] [--password ...] [--token-name ...] [--expires ...] [--no-save]` | Authenticate with username/password and store a Bearer token in `profiles.yaml`. |
| `snowy logout` | Revoke the current Bearer token on the server and clear it from the profile. |
| `snowy whoami` | Display the currently authenticated principal and role. |
| `snowy status` | Display server status, version, bucket count, corruption counts, and scrubber state. |
| `snowy version` | Print `snowy` binary version, commit, and build date. |

### Users & Principals (`snowy user`)

| Command | Description |
| :--- | :--- |
| `snowy user list` | List all principals (`admin` and `auditor`). |
| `snowy user get <user>` | Inspect a principal. |
| `snowy user create <user> [--kind human\|service] [--role admin\|member\|auditor] [--password ...]` | Create a `human` or `service` principal (`admin`). |
| `snowy user update <user> [--role ...] [--password ...] [--disabled=true\|false]` | Update role, password, or disable/re-enable a principal (`admin`). |
| `snowy user delete <user> [-y]` | Delete a principal (`admin`; last enabled `human` `admin` is protected). |

### Buckets, Grants & Filetree Scans (`snowy bucket`)

| Command | Description |
| :--- | :--- |
| `snowy bucket list` | List buckets visible to the caller. |
| `snowy bucket get <bucket>` | Show bucket metadata, backend type, quotas, and usage counters. |
| `snowy bucket create <bucket> [--type cas\|filetree\|memory] [--access private\|download\|public] [--max-bytes ...] [--max-objects ...] [--owner ...] [--cors ...]` | Create a new bucket. |
| `snowy bucket update <bucket> [--access ...] [--max-bytes ...] [--max-objects ...] [--owner ...] [--cors ...]` | Update bucket settings or quotas. |
| `snowy bucket delete <bucket> [--force] [-y]` | Delete an empty bucket, or a non-empty bucket with `--force`. |
| `snowy bucket scan <bucket> [--dry-run] [--prune] [--no-wait] [-y]` | Scan a `filetree` bucket for out-of-band disk changes. |
| `snowy bucket grants <bucket>` | List collaborator grants on a bucket. |
| `snowy bucket grant <bucket> <user> --permissions read,write,delete,list,manage` | Grant or update a principal's permissions on a bucket. |
| `snowy bucket ungrant <bucket> <user>` | Revoke a principal's grant on a bucket. |

### S3 Keys (`snowy key`) & Bearer Tokens (`snowy token`)

| Command | Description |
| :--- | :--- |
| `snowy key list [--user <user>]` | List S3 access keys. |
| `snowy key get <key>` | Show S3 key metadata and grants (secret is never returned after creation). |
| `snowy key create <name> [--user ...] [--grants inherit\|...] [--expires ...] [--default-bucket-type ...] [--save]` | Mint an S3 SigV4 key; `--save` writes credentials into the active profile. |
| `snowy key update <key> [--name ...] [--grants ...] [--expires ...] [--default-bucket-type ...]` | Update key metadata, grants, or expiration. |
| `snowy key delete <key> [-y]` | Revoke and delete an S3 access key. |
| `snowy token list [--user <user>]` | List Control-Plane Bearer tokens. |
| `snowy token create <name> [--user ...] [--expires ...]` | Mint a new Control-Plane Bearer token (secret shown once). |
| `snowy token update <token> [--user ...] [--name ...] [--expires ...]` | Update token label or expiration. |
| `snowy token delete <token> [--user ...] [-y]` | Revoke a Control-Plane Bearer token. |

### Backups (`snowy backup`) & Profiles (`snowy profile`)

| Command | Description |
| :--- | :--- |
| `snowy backup list` | List online SQLite snapshots in `BackupDir` (`admin`). |
| `snowy backup create` | Trigger an immediate online `VACUUM INTO` snapshot (`admin`). |
| `snowy backup download <backup> <dest-file>` | Stream a snapshot atomically to a local file (`admin`). |
| `snowy backup delete <backup> [-y]` | Delete a snapshot from `BackupDir` (`admin`). |
| `snowy profile list` | List configured profiles in `profiles.yaml`. |
| `snowy profile get <name>` | Inspect a named profile. |
| `snowy profile use <name>` | Switch `active_profile`. |
| `snowy profile update <name> [--addr ...] [--token ...] [--access-key-id ...] [--secret-access-key ...] [--session-token ...] [--ca-cert ...] [--insecure]` | Create or update fields in a named profile. |
| `snowy profile delete <name> [-y]` | Remove a profile from `profiles.yaml`. |

---

## `snowy s3` Reference

`snowy s3` talks directly to the SnowyS3 S3 Data Plane using SigV4.

### Credential Isolation (`~/.aws` & IMDS Disabled)

`snowy s3` is strictly explicit:
- It **never** reads `~/.aws/credentials`, `~/.aws/config`, or EC2 IMDS.
- It **never** auto-mints hidden S3 keys in the background.
- Credentials resolve strictly from: `SNOWY_ACCESS_KEY_ID` / `SNOWY_SECRET_ACCESS_KEY` / `SNOWY_SESSION_TOKEN` -> `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` -> active profile in `profiles.yaml`.
- If credentials are missing, `snowy s3` exits with a hint to run `snowy key create --save` or set `SNOWY_ACCESS_KEY_ID` and `SNOWY_SECRET_ACCESS_KEY`.

### Commands

| Command | Description |
| :--- | :--- |
| `snowy s3 ls [s3://bucket[/prefix]] [-r/--recursive]` | List buckets (no arg), or list objects/common prefixes (`-r` lists recursively without `/` delimiter). |
| `snowy s3 cp <src> <dst> [-r/--recursive]` | Copy local ↔ S3, S3 ↔ S3, or stream stdin/stdout using `-`. |
| `snowy s3 mv <src> <dst> [-r/--recursive]` | Move objects: uses atomic `RenameObject` for same-bucket S3→S3 moves (zero payload copy), falls back to `CopyObject` + `DeleteObject` across buckets, and streams + deletes source for local ↔ S3 moves. |
| `snowy s3 stat s3://<bucket>/<key>` | Display object metadata (`HeadObject`: size, ETag, Content-Type, Last-Modified, checksums). |
| `snowy s3 rm s3://<bucket>[/<key>] [-r/--recursive] [-y/--yes]` | Delete a single object or recursively delete all objects under a prefix. |
| `snowy s3 presign s3://<bucket>/<key> [--ttl 15m] [--method GET\|PUT]` | Generate a SigV4 presigned URL (default `15m`, `GET`). |

### Streaming `stdin` / `stdout` Examples

`snowy s3 cp - s3://...` streams directly via multipart upload chunks without buffering the entire input into RAM:

```sh
# Stream a compressed tarball directly into S3 without a local temp file
tar czf - ./project | snowy s3 cp - s3://backups/project.tar.gz

# Stream an object to stdout
snowy s3 cp s3://backups/project.tar.gz - | tar tzf -

# Atomically rename an object within the same bucket (zero bytes copied)
snowy s3 mv s3://data/staging/report.parquet s3://data/final/report.parquet
```

---

## Shell Completion

Generate static + dynamic shell completions for `bash`, `zsh`, or `fish`:

```sh
# Bash
source <(snowy completion bash)

# Zsh
source <(snowy completion zsh)

# Fish
snowy completion fish | source
```

`snowy` supports dynamic tab completion for profile names, bucket names, and `s3://bucket/prefix` keys with a built-in `1s` timeout so unreachable servers never stall your shell prompt.
