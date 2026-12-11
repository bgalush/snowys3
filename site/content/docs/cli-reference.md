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
    access_key_id: SNOWY...
    secret_access_key: ...
    ca_cert: /etc/ssl/certs/homelab-ca.pem
  dev:
    addr: http://127.0.0.1:9000
    token: snowy_tok_...
```

- `snowy init` and `snowy login` save `addr` and `token` into `--profile` (default `default`) and set `active_profile` (pass `--no-save` to skip writing `profiles.yaml`). One-off `--insecure` or `--ca-cert` flags do **not** persist into `profiles.yaml` unless `--save-tls` is explicitly passed (preserving any TLS settings already saved on the profile).
- `snowy key create <name> --save` saves the newly minted `access_key_id` and `secret_access_key` into the active profile.
- `snowy profile create <name>` creates a new profile (failing with exit code `5` if it already exists), while `snowy profile update <name>` modifies an existing profile (failing with exit code `4` if missing) using `--addr`, `--token`, `--access-key`, `--secret-key`, `--session-token`, `--ca-cert`, `--insecure`, or `--clear-*` flags to unset fields.

### Command Groups (`snowy --help`)

Top-level commands are organized into five help groups:
- **Server & Maintenance:** `serve`, `restore`, `healthcheck`, `encryption`, `audit`
- **Auth & Profiles:** `init`, `login`, `logout`, `whoami`, `profile`
- **Control Plane:** `status`, `bucket`, `user`, `key`, `token`, `backup`, `webhook`
- **S3 Data Plane:** `s3`
- **Utilities:** `completion`, `version`

All `snowy bucket` subcommands (including `versioning`, `lifecycle`, `lock`, `encryption`, `public-access-block`, `website`, `notification`, `vectors`, `grant`, and `scan`) authenticate uniformly with Control-Plane Bearer tokens (`--token` / `SNOWY_TOKEN` / profile), while `snowy s3` authenticates with S3 SigV4 credentials.

### Precedence

All remote commands resolve settings in strict order:
1. CLI flags (`--addr`, `--token`, `--profile`, `--ca-cert`, `--insecure`, `-o/--output`, `-q/--quiet`)
2. Environment variables (`SNOWY_ADDR`, `SNOWY_TOKEN`, `SNOWY_PROFILE`, `SNOWY_CA_CERT`, `SNOWY_INSECURE`, `SNOWY_OUTPUT`)
3. Selected profile in `profiles.yaml`

### Output Formats, Quiet Mode, Exit Codes & Confirmations

- `-o table` *(default)*: Human-readable deterministic aligned table with `UPPER_SNAKE_CASE` keys.
- `-o json` / `-o yaml`: Structured `snake_case` output for scripts and automation (supported uniformly across all output-producing commands, including `version`, `restore`, `healthcheck`, `audit hash`, and `s3 cp|mv|rm|presign`).
- `-q` / `--quiet`: In `table` mode, emit bare identifiers one per line on `list`, bare values on scalar/secret commands (`login`/`init`/`token create` print `<token>`; `key create` prints `<access_key_id>\t<secret_access_key>`; `whoami`/`status`/`version`/`s3 presign`/`audit hash` print the bare value), and suppress detail tables, empty notices, and mutation chatter on stdout while preserving exit codes (e.g., `snowy s3 stat -q` or `snowy bucket get -q` as existence probes).
- **Structured Exit Codes & JSON Errors:**
  - `0` — Success
  - `1` — General runtime, I/O, or server (`5xx`) error
  - `2` — Usage, flag, or validation (`400` / `422`) error
  - `3` — Authentication, permission (`401` / `403`), or denied/expired device login error
  - `4` — Resource not found (`404`)
  - `5` — Conflict or precondition failure (`409` / `412`, including lock contention)
  - When `-o json` (including shorthand clusters like `-qo json` / `-qojson`) or `SNOWY_OUTPUT=json` is active, errors are emitted to `stderr` as a single structured JSON envelope `{"error": {"code": "...", "status": ..., "message": "...", "errors": {...}, "details": {...}}}` (partial `encryption rotate` failures populate `error.details`).
- Destructive commands (`delete` / `rm`, `bucket encryption disable`, `bucket scan --prune`, `s3 rm --recursive`, `s3 rm --all-versions`, `restore`) prompt for confirmation interactively unless `-y` / `--yes` is passed (non-TTY runs without `-y` fail immediately with exit code `2`). All `delete` subcommands accept `rm` as an alias, and `s3 rm` / `s3 tag rm` accept `delete`.
- `--force` and `--bypass-governance` enable explicit destructive overrides: `snowy bucket delete <bucket> --force` authorizes deleting a non-empty bucket (`DELETE /snowy/api/v1/buckets/{bucket}?force=true`), adding `--bypass-governance` (`?force=true&bypass_governance=true`, `admin`/owner only) additionally bypasses active `GOVERNANCE` locks (while still strictly refusing active `COMPLIANCE` or `LegalHold: ON`), and `--bypass-governance` on `snowy s3 rm` or `snowy s3 lock set-retention` sends `x-amz-bypass-governance-retention: true`. Combine with `-y` for non-interactive runs.

---

## Server & Maintenance Commands (`snowy serve`, `snowy restore`, `snowy healthcheck`, `snowy encryption`, `snowy audit`)

Host commands (`serve`, `restore`, `audit hash`, and `encryption rotate --offline`) operate locally on the host and **never** inherit remote client flags (`--addr`, `--token`, `--profile`):

| Command | Description |
| :--- | :--- |
| `snowy serve [flags]` | Start the single-port S3 Data-Plane and `/snowy` Control-Plane server (handles `SIGHUP` to reopen `--audit-log-path` and hot-reload `--tls-cert`/`--tls-key`). See [Configuration Reference](../configuration/). |
| `snowy restore <snapshot-file> [--data-dir ...] [--log-level ...] [--log-format ...] [--audit-level ...] [--audit-log-path ...] [--audit-stdout] [-o table\|json\|yaml] [-q] [-y]` | Offline SQLite snapshot restore and storage drift reconciliation while `snowy serve` is stopped; emits `run_id`-correlated `slog` diagnostics on `stderr` and `system_mutation` (`Restore.Run`) audit records. |
| `snowy encryption rotate [--offline --data-dir ... --master-key <new> --previous-master-keys <old,...> --dry-run] [-o table\|json\|yaml] [-q]` | Re-wrap encrypted DEKs, S3 credentials, and webhook secrets onto the active master key. Online by default (`POST /snowy/api/v1/encryption/rotate`, `admin` only); pass `--offline` while `snowy serve` is stopped to acquire `db/snowy.lock` and rotate SQLite directly (mutually exclusive with `--addr`/`--token`/`--profile`). |
| `snowy healthcheck [--url <url>] [--probe readyz\|healthz] [--timeout 5s] [--ca-cert <path>] [--insecure] [-o table\|json\|yaml] [-q]` | Zero-dependency HTTP(S) probe helper for distroless container `HEALTHCHECK` and orchestrators. Defaults from `SNOWY_SERVER_LISTEN` and `SNOWY_SERVER_TLS_CERT`, exiting `0` on HTTP `200` and non-zero otherwise. |
| `snowy audit hash [value] [--stdin] [--master-key <key> \| --master-key-file <path>] [-o table\|json\|yaml] [-q]` | Offline host utility that computes deterministic `hmac-sha256:<hex>` digests matching `--audit-redact-pii=hmac` (`HKDF-SHA256`, `info="snowys3-audit-pii-hmac-v1"`). Resolves keys from `--master-key`, `--master-key-file`, `SNOWY_SERVER_MASTER_KEY`, or `SNOWY_SERVER_MASTER_KEY_FILE` without network or SQLite access. |

---

## Control-Plane Commands

### Authentication & Server Status

| Command | Description |
| :--- | :--- |
| `snowy init [--setup-token ...] [--username ...] [--password ...] [--save-tls] [--no-save]` | Redeem the one-time setup token on a fresh server and create the initial `human` `admin`. |
| `snowy login [--force] [--no-browser] [--username ...] [--password ...] [--token-name ...] [--expires ...] [--save-tls] [--no-save]` | Authenticate a `human` principal and store a Control-Plane Bearer token in `profiles.yaml`. Defaults to interactive browser device login when `--username`/`--password` are omitted, short-circuiting via `/whoami` if the profile already holds a valid token for `--addr` (pass `--force` to bypass). |
| `snowy logout` | Revoke the current Bearer token on the server and clear it from the profile. |
| `snowy whoami` | Display the currently authenticated principal and role. |
| `snowy status` | Display server status, version, bucket count, corruption counts, scrubber state, and audit summary (`level`, `mode`, `redact_pii`, active `sinks`, `healthy`, `dropped_total`, `sink_errors_total`) across `table`/`json`/`yaml`. |
| `snowy version [-o table\|json\|yaml] [-q]` / `snowy --version` (`-v`) | Print `snowy` binary version, commit, and build date (`--version` and `-v` match default `snowy version` output). |

#### Interactive Browser Login & Direct Credentials (`snowy login`)

- **Default Interactive Browser Flow:** Running `snowy login` without `--username` or `--password` starts a device authorization challenge (`POST /snowy/api/v1/auth/device`), writes the verification URL and 8-character `user_code` strictly to `stderr` (keeping `stdout` pure for `-o json`, `-o yaml`, and `-q`), opens your system browser automatically on local interactive desktops (`open` on macOS, `xdg-open` on Linux/Unix, `rundll32` on Windows), and polls until approved, denied (exit `3`), expired (exit `3`), or canceled (`Ctrl+C`).
- **Valid-Token Short-Circuit & `--force`:** When the target profile already stores a Bearer token for the matching `--addr` and none of `--force`, `--no-save`, `--token-name`, or `--expires` are set, `snowy login` checks `GET /snowy/api/v1/whoami` first. If valid (`200 OK`), it exits `0` immediately without opening a browser (`already_logged_in` in table/JSON/YAML; `-q` prints the active token so `TOKEN=$(snowy login -q)` stays idempotent). Pass `--force` to bypass the short-circuit and mint a fresh token; if the saved token is expired (`401`), `snowy login` falls through automatically to device login.
- **SSH, Containers & Headless (`--no-browser`):** Pass `--no-browser` to print the verification URL and `user_code` on `stderr` without launching a browser—suitable for SSH sessions, containers, and non-TTY shells. Even without `--no-browser`, `snowy login` detects SSH sessions (`SSH_CONNECTION`, `SSH_CLIENT`, `SSH_TTY`) to skip auto-launching a local browser and falls back cleanly to manual URL instructions if launching the browser fails.
- **Non-TTY Fail-Fast (Exit `2`):** Running bare `snowy login` in a non-TTY environment without a valid saved token, `--no-browser`, or `--username`/`--password` fails immediately with exit code `2` instead of blocking on polling.
- **Direct Password Login for CI/Scripts (`--username` / `--password`):** Passing `--username` or `--password` uses direct authentication (`POST /snowy/api/v1/login`) and never opens a browser. Direct login also serves as an immediate fallback if the server uses a private self-signed CA passed only to the CLI via `--ca-cert` rather than installed in the OS/browser trust store.

```sh
# Default interactive browser login (reuses active profile token if still valid)
snowy login --addr https://s3.example.com

# Force a fresh browser login even when the profile token is still valid
snowy login --force

# SSH / container / headless login with machine-readable JSON output on stdout
snowy login --addr https://s3.example.com --no-browser -o json

# Non-interactive CI / scripted direct login without modifying profiles.yaml
snowy login --addr https://s3.example.com \
  --username ci-ops --password "$SNOWY_PASS" \
  --token-name ci-run --expires 24h --no-save -q
```

### Users & Principals (`snowy user`)

| Command | Description |
| :--- | :--- |
| `snowy user list` | List all principals (`admin` and `auditor`). |
| `snowy user get <user>` | Inspect a principal. |
| `snowy user create <user> [--kind human\|service] [--role admin\|member\|auditor] [--password ...]` | Create a `human` or `service` principal (`admin`). |
| `snowy user update <user> [--role ...] [--password ...] [--enabled \| --disabled]` | Update role, password, or enable/disable a principal (`admin`). |
| `snowy user delete <user> [-y]` *(alias: `rm`)* | Delete a principal (`admin`; last enabled `human` `admin` is protected). |

### Buckets, Grants, Versioning, Object Lock, Encryption, Lifecycle & Filetree Scans (`snowy bucket`)

All `snowy bucket` subcommands authenticate via Control-Plane Bearer tokens.

| Command | Description |
| :--- | :--- |
| `snowy bucket list` | List buckets visible to the caller. |
| `snowy bucket get <bucket>` | Show bucket metadata, backend type, `versioning_status`, `object_lock_enabled`, quotas, and usage counters. |
| `snowy bucket create <bucket> [--type cas\|filetree\|memory] [--access private\|download\|public] [--object-lock] [--max-bytes ...] [--max-objects ...] [--owner ...] [--cors ...]` | Create a new bucket. `--object-lock` enables Object Lock and auto-enables versioning on `cas`/`memory` buckets (rejected with `422` on `filetree`). |
| `snowy bucket update <bucket> [--access ...] [--max-bytes ...] [--max-objects ...] [--owner ...] [--cors ...]` | Update bucket settings or quotas. |
| `snowy bucket delete <bucket> [--force] [--bypass-governance] [-y]` *(alias: `rm`)* | Delete an empty bucket, or a non-empty bucket with `--force` (add `--bypass-governance` for `admin`/owner to override active `GOVERNANCE` locks; active `COMPLIANCE` and `LegalHold: ON` are always refused with `409 Conflict`). |
| `snowy bucket scan <bucket> [--dry-run] [--prune] [--no-wait] [-y]` | Scan a `filetree` bucket for out-of-band disk changes. |
| `snowy bucket scan status <bucket> <run-id> [--wait]` | Inspect the status and counters of an existing `filetree` scan run (optionally waiting until completion). |
| `snowy bucket versioning get <bucket>` | Show the bucket's Object Versioning status (`unversioned`, `enabled`, or `suspended`). |
| `snowy bucket versioning enable <bucket>` | Enable Object Versioning on a `cas` or `memory` bucket (rejected with `409 Conflict` on `filetree`). |
| `snowy bucket versioning suspend <bucket>` | Suspend Object Versioning on a `cas` or `memory` bucket (rejected with `409 Conflict` once Object Lock is enabled). |
| `snowy bucket lock get <bucket>` | Show the bucket's Object Lock status (`enabled`/`disabled`) and default retention (`table`, `json`, or `yaml`). |
| `snowy bucket lock enable <bucket>` | Enable Object Lock on an existing `enabled` versioned `cas` or `memory` bucket. |
| `snowy bucket lock set-default <bucket> --mode GOVERNANCE\|COMPLIANCE (--days N \| --years N)` | Configure or update the bucket's default retention rule (`--days` and `--years` are mutually exclusive positive integers). |
| `snowy bucket encryption get <bucket>` | Show the bucket's default server-side encryption configuration (`AES256` in `table`, `json`, or `yaml`; returns `404` when unset). |
| `snowy bucket encryption enable <bucket>` | Enable default `SSE-S3` (`AES256`) encryption on a `cas` or `memory` bucket (rejected with `409 Conflict` on `filetree`). |
| `snowy bucket encryption disable <bucket> [-y]` *(aliases: `delete`, `rm`)* | Disable default server-side encryption on a bucket. |
| `snowy bucket public-access-block get <bucket>` | Show the bucket's Public Access Block configuration (`table`, `json`, or `yaml`; `admin`, `auditor`, or bucket owner; returns `404` when unset). |
| `snowy bucket public-access-block set <bucket> [--all] [--block-public-acls] [--ignore-public-acls] [--block-public-policy] [--restrict-public-buckets]` | Configure Public Access Block flags on a bucket via the Control Plane (`admin` or bucket owner; `--all` enables all four flags and can be combined with explicit `=false` overrides). |
| `snowy bucket public-access-block delete <bucket> [-y]` *(alias: `rm`)* | Remove Public Access Block configuration from a bucket idempotently (`admin` or bucket owner). |
| `snowy bucket website get <bucket>` | Show the bucket's Static Website Hosting configuration (`table`, `json`, or `yaml`; `admin`, `auditor`, or bucket owner; returns `404` when unset). |
| `snowy bucket website set <bucket> [--index <suffix>] [--error <key>] [--redirect-all-host <host> [--redirect-all-protocol http\|https]] [-f/--file <path\|->]` | Configure Static Website Hosting on a bucket via the Control Plane (`admin` or bucket owner; `-f/--file` loads full JSON including `routing_rules` from disk or `-` for stdin). |
| `snowy bucket website delete <bucket> [-y]` *(alias: `rm`)* | Remove Static Website Hosting configuration from a bucket idempotently (`admin` or bucket owner). |
| `snowy bucket notification get <bucket> [-o table\|json\|yaml]` | Show S3 event notification rules configured on a bucket (`admin`, `auditor`, or bucket owner). |
| `snowy bucket notification set <bucket> (--target <name> --event <pattern>... [--id ...] [--prefix ...] [--suffix ...] \| -f/--file <path\|->)` | Replace S3 event notification rules on a bucket (`admin` or bucket owner; every referenced webhook target must exist and be enabled). |
| `snowy bucket notification delete <bucket> [-y]` *(alias: `rm`)* | Clear all S3 event notification rules from a bucket idempotently (`admin` or bucket owner). |
| `snowy bucket lifecycle get <bucket>` | Display the bucket's current S3 Lifecycle configuration (`table`, `json`, `yaml`, or `xml`). |
| `snowy bucket lifecycle set <bucket> -f/--file <path\|->` | Upload a bucket Lifecycle configuration (JSON or S3 XML) from a local file or `stdin` (`-`). |
| `snowy bucket lifecycle delete <bucket> [-y]` *(alias: `rm`)* | Remove the bucket's S3 Lifecycle configuration. |
| `snowy bucket lifecycle run <bucket> [--dry-run]` | Trigger on-demand lifecycle evaluation via the Control Plane (`--dry-run` previews candidate expirations and `skipped_locked_versions` without mutating data). |
| `snowy bucket grant list <bucket>` | List collaborator grants on a bucket. |
| `snowy bucket grant set <bucket> <user> --permissions read,write,delete,list,manage` | Grant or replace a principal's permissions on a bucket. |
| `snowy bucket grant delete <bucket> <user> [-y]` *(alias: `rm`)* | Revoke a principal's grant on a bucket. |

### Bucket Vector Indexes (`snowy bucket vectors`)

Manage per-bucket pure-Go `sqlite-vec` vector indexes and similarity queries via the Control Plane (Bearer auth). All commands default `--index` to `default`; see [Vector Indexes](../vector-indexes/) for full storage, RBAC, and pre-filter semantics.

| Command | Description |
| :--- | :--- |
| `snowy bucket vectors index create <bucket> --dimension <1..4096> [--index default] [--metric cosine\|euclidean] [--non-filterable-key <key>...]` | Create a named `float32` vector index on a `cas`, `filetree`, or `memory` bucket (`admin`, owner, or `manage` grant). |
| `snowy bucket vectors index list <bucket> [--limit N] [--cursor <cur>]` *(alias: `ls`)* | List vector indexes on a bucket (auto-paginates unless `--limit`/`--cursor` is set; `-q` prints bare index names). |
| `snowy bucket vectors index get <bucket> [index] [--index default]` | Show index schema, non-filterable keys, and `vector_count` (`table`, `json`, or `yaml`). |
| `snowy bucket vectors index delete <bucket> [index] [--index default] [-y]` *(alias: `rm`)* | Permanently delete a vector index and all its vectors (`-y` required in non-interactive mode). |
| `snowy bucket vectors put <bucket> [--index default] (-f/--file <path\|-> \| --key <k> --vector '[...]' [--metadata '{...}'] [--object-key <k>] [--version-id <id>] [--content-hash <h>])` | Upsert vectors inline or from JSON (`{"items":[...]}`, `[...]`, `{...}`) or JSONL (`-f -` for stdin), auto-chunking batches of up to `500` items. |
| `snowy bucket vectors get <bucket> [key...] [--index default] [--key <k>...] [--return-vector] [--return-metadata=true\|false]` | Fetch vector items by key (repeatable `--key` and/or positional arguments; auto-chunks `> 100` keys). |
| `snowy bucket vectors list <bucket> [--index default] [--prefix <p>] [--limit N] [--cursor <cur>] [--return-metadata]` *(alias: `ls`)* | List stored vector keys ordered by key (auto-paginates unless `--limit`/`--cursor` is set; `-q` prints bare keys). |
| `snowy bucket vectors delete <bucket> [key...] [--index default] [--key <k>...]` *(alias: `rm`)* | Delete vector items by key (repeatable `--key` and/or positional arguments; auto-chunks `> 100` keys). |
| `snowy bucket vectors query <bucket> [--index default] (--vector '[...]' \| --vector-file <path\|->) [--top-k 10] [--max-distance <d>] [--filter '{...}'] [--return-distance=true\|false] [--return-metadata=true\|false] [--return-vector]` | Run a top-K similarity query with optional AWS-aligned JSON metadata pre-filter and distance cutoff (`-q` prints matching keys). |

### Encryption Key Rotation (`snowy encryption`)

| Command | Description |
| :--- | :--- |
| `snowy encryption rotate [-o table\|json\|yaml] [-q]` | Trigger online master key rotation (`POST /snowy/api/v1/encryption/rotate`, `admin` only). Re-wraps all decryptable `blobs.wrapped_dek`, `s3_credentials`, and `webhooks.{encrypted_secret,encrypted_auth_token}` rows encrypted under `--previous-master-keys` onto the active persistent `--master-key` in bounded batches without modifying blob files on disk, printing `{rewrapped_blobs, rewrapped_credentials, rewrapped_webhooks, skipped_current}`. Add `--offline` when `snowy serve` is stopped to rotate local SQLite directly. |

### Webhook Targets (`snowy webhook`)

| Command | Description |
| :--- | :--- |
| `snowy webhook list [-o table\|json\|yaml]` | List admin-managed webhook targets. `admin` sees `{name, arn, url, enabled, has_secret, has_auth_token, created_at, updated_at}`; `member` and `auditor` receive a safe non-secret catalog `{name, arn, enabled, created_at, updated_at}` omitting target URLs and credential flags. |
| `snowy webhook get <name> [-o table\|json\|yaml]` | Inspect a single webhook target (`admin` sees URL and credential presence flags; non-admins receive the safe catalog view). Raw signing secrets and auth tokens are never returned. |
| `snowy webhook create <name> --url <url> [--secret ... \| --secret-file ...] [--auth-token ... \| --auth-token-file ...] [--enabled \| --disabled]` | Register an admin-managed webhook target (`admin` only) with deterministic ARN `arn:snowy:webhook::<name>`, SSRF URL validation, and AES-256-GCM at-rest encryption (`HKDF-SHA256` `"snowy-webhook-secret-v1"`) for optional secrets/tokens. |
| `snowy webhook update <name> [--url ...] [--enabled \| --disabled] [--secret ... \| --secret-file ... \| --clear-secret] [--auth-token ... \| --auth-token-file ... \| --clear-auth-token]` | Update a webhook target's URL, enabled state, or encrypted credentials (`admin` only). |
| `snowy webhook delete <name> [-y]` | Delete a webhook target (`admin` only; returns `409 Conflict` if any bucket's notification rules still reference the target). |
| `snowy webhook test <name> [-o table\|json\|yaml]` | Send a synchronous AWS S3 `s3:TestEvent` JSON ping with CloudEvents v1.0 Binary headers (`ce-specversion`, `ce-id`, `ce-source`, `ce-type: s3.TestEvent`, `ce-time`), optional Standard Webhooks HMAC-SHA256 signature, and optional Bearer token through the SSRF-hardened webhook client (`admin` only), printing `{delivered, status_code, latency_ms, error}`. |
| `snowy webhook deliveries <name> [-o table\|json\|yaml]` | Inspect up to 100 recent in-memory bucket event deliveries for a webhook target newest-first (`admin` or `auditor`; zero SQLite writes). |

### S3 Keys (`snowy key`) & Bearer Tokens (`snowy token`)

| Command | Description |
| :--- | :--- |
| `snowy key list [--user <user>]` | List S3 access keys. |
| `snowy key get <key>` | Show S3 key metadata and grants (secret is never returned after creation). |
| `snowy key create <name> [--user ...] [--grants inherit\|...] [--expires ...] [--default-bucket-type ...] [--save]` | Mint an S3 SigV4 key; `--save` writes credentials into the active profile. |
| `snowy key update <key> [--name ...] [--grants ...] [--expires ...] [--default-bucket-type ...]` | Update key metadata, grants, or expiration. |
| `snowy key delete <key> [-y]` *(alias: `rm`)* | Revoke and delete an S3 access key. |
| `snowy token list [--user <user>]` | List Control-Plane Bearer tokens. |
| `snowy token get <token> [--user <user>]` | Inspect a Control-Plane Bearer token by ID or name (secret is never returned). |
| `snowy token create <name> [--user ...] [--expires ...]` | Mint a new Control-Plane Bearer token (secret shown once). |
| `snowy token update <token> [--user ...] [--name ...] [--expires ...]` | Update token label or expiration. |
| `snowy token delete <token> [--user ...] [-y]` *(alias: `rm`)* | Revoke a Control-Plane Bearer token. |

### Backups (`snowy backup`) & Profiles (`snowy profile`)

| Command | Description |
| :--- | :--- |
| `snowy backup list` | List online SQLite snapshots in `BackupDir` (`admin`). |
| `snowy backup create` | Trigger an immediate online `VACUUM INTO` snapshot (`admin`). |
| `snowy backup download <backup> <dest-file>` | Stream a snapshot atomically to a local file (`admin`). |
| `snowy backup delete <backup> [-y]` *(alias: `rm`)* | Delete a snapshot from `BackupDir` (`admin`). |
| `snowy profile list` | List configured profiles in `profiles.yaml`. |
| `snowy profile get <name>` | Inspect a named profile. |
| `snowy profile use <name>` | Switch `active_profile`. |
| `snowy profile create <name> [--addr ...] [--token ...] [--access-key ...] [--secret-key ...] [--session-token ...] [--ca-cert ...] [--insecure]` | Create a new named profile in `profiles.yaml` (fails with exit code `5` if it already exists). |
| `snowy profile update <name> [--addr ...] [--token ...] [--access-key ...] [--secret-key ...] [--session-token ...] [--ca-cert ...] [--insecure] [--clear-*]` | Update fields in an existing named profile (fails with exit code `4` if missing; `--clear-token`, `--clear-access-key`, `--clear-secret-key`, `--clear-session-token`, `--clear-ca-cert` unset fields). |
| `snowy profile delete <name> [-y]` *(alias: `rm`)* | Remove a profile from `profiles.yaml`. |

---

## `snowy s3` Reference

`snowy s3` talks directly to the SnowyS3 S3 Data Plane using SigV4.

### Credential Isolation (`~/.aws` & IMDS Disabled)

`snowy s3` is strictly explicit:
- It **never** reads `~/.aws/credentials`, `~/.aws/config`, or EC2 IMDS.
- It **never** auto-mints hidden S3 keys in the background.
- Credentials resolve strictly from: `--access-key` / `--secret-key` / `--session-token` CLI flags -> `SNOWY_ACCESS_KEY_ID` / `SNOWY_SECRET_ACCESS_KEY` / `SNOWY_SESSION_TOKEN` -> `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` -> active profile in `profiles.yaml`.
- If credentials are missing, `snowy s3` exits with a hint to run `snowy key create --save` or set `SNOWY_ACCESS_KEY_ID` and `SNOWY_SECRET_ACCESS_KEY`.

### Commands

| Command | Description |
| :--- | :--- |
| `snowy s3 ls [s3://bucket[/prefix]] [-r/--recursive] [--versions]` | List buckets (no arg), current objects/common prefixes (`-r` omits `/` delimiter), or all object versions and delete markers (`--versions` via `ListObjectVersions`). |
| `snowy s3 cp <src> <dst> [-r/--recursive] [--version-id <id>] [--tags k1=v1[,k2=v2]] [--checksum-algorithm CRC32\|CRC32C\|SHA1\|SHA256\|CRC64NVME] [--lock-mode GOVERNANCE\|COMPLIANCE] [--lock-retain-until <rfc3339>] [--lock-legal-hold ON\|OFF] [--sse AES256] [--sse-c-key <b64> \| --sse-c-key-file <path>] [--sse-c-copy-source-key <b64> \| --sse-c-copy-source-key-file <path>] [--website-redirect <location>]` | Copy local ↔ S3, S3 ↔ S3, or stream stdin/stdout using `-`. `--version-id` targets a specific S3 source version; `--tags` attaches `x-amz-tagging` on upload or copy; `--checksum-algorithm` computes, verifies, and persists the requested S3 Additional Checksum on uploads (including multipart stdin); `--lock-mode`/`--lock-retain-until` (paired) and `--lock-legal-hold` attach Object Lock headers on writes; `--sse AES256` enables `SSE-S3` (requires an `s3://` destination); `--sse-c-key-file` (preferred over `--sse-c-key` to avoid exposing key material in process listings or shell history; accepts 32 raw bytes or base64-encoded 32-byte key) sends `SSE-C` headers (automatically computing MD5 and zeroing decoded key byte slices) on uploads, multipart stdin, downloads, and copy destinations; `--sse-c-copy-source-key-file` (or `--sse-c-copy-source-key`) supplies the source `SSE-C` key for S3→S3 copies; `--website-redirect` attaches `x-amz-website-redirect-location` (must start with `/`, `http://`, or `https://`). Simultaneous `--sse` and `--sse-c-key*` are rejected. |
| `snowy s3 mv <src> <dst> [-r/--recursive]` | Move objects: uses atomic `RenameObject` for same-bucket S3→S3 moves on unversioned buckets (zero payload copy), automatically falls back to `CopyObject` + `DeleteObject` across buckets or when `RenameObject` returns `400 InvalidBucketState` on versioned/suspended buckets, and streams + deletes source for local ↔ S3 moves. |
| `snowy s3 stat s3://<bucket>/<key> [--version-id <id>] [--sse-c-key <b64> \| --sse-c-key-file <path>]` | Display object metadata (`HeadObject` with `x-amz-checksum-mode: ENABLED`: size, ETag, Content-Type, Last-Modified, dynamic lifecycle `EXPIRATION` / `expiration` when matched, `WEBSITE_REDIRECT_LOCATION` / `website_redirect_location` when set, `VERSION_ID`, `TAG_COUNT`, persisted checksum algorithm/type/value, multipart `PARTS_COUNT` / `parts_count`, Object Lock `OBJECT_LOCK_MODE` / `OBJECT_LOCK_RETAIN_UNTIL` / `OBJECT_LOCK_LEGAL_HOLD`, SSE `SSE_ALGORITHM` / `SSE_CUSTOMER_ALGORITHM` / `SSE_CUSTOMER_KEY_MD5`, and user metadata) for the latest or targeted version in `table`, `json`, or `yaml`. Pass `--sse-c-key` or `--sse-c-key-file` when inspecting an `SSE-C` object. |
| `snowy s3 rm s3://<bucket>[/<key>] [-r/--recursive] [--version-id <id>] [--all-versions] [--bypass-governance] [-y/--yes]` *(alias: `delete`)* | Delete a single object (inserts a delete marker on versioned buckets), permanently delete a specific version or delete marker (`--version-id`), or permanently delete all versions and delete markers (`--all-versions`, requires confirmation or `-y`). `--bypass-governance` passes `x-amz-bypass-governance-retention: true` (`admin`/owner only). Supports `-o table\|json\|yaml` and `-q`. |
| `snowy s3 tag get s3://<bucket>/<key> [--version-id <id>]` | Display object tags (`GetObjectTagging`) in `table`, `json`, or `yaml`. |
| `snowy s3 tag set s3://<bucket>/<key> <k1=v1> [k2=v2 ...] [--version-id <id>]` | Replace object tags (`PutObjectTagging`) on the latest or targeted version. |
| `snowy s3 tag rm s3://<bucket>/<key> [--version-id <id>]` *(alias: `delete`)* | Delete all object tags (`DeleteObjectTagging`) from the latest or targeted version. |
| `snowy s3 lock get s3://<bucket>/<key> [--version-id <id>]` | Inspect an object version's retention (`GetObjectRetention`) and legal hold (`GetObjectLegalHold`) state in `table`, `json`, or `yaml`. |
| `snowy s3 lock set-retention s3://<bucket>/<key> [--mode GOVERNANCE\|COMPLIANCE --retain-until <rfc3339> \| --clear] [--version-id <id>] [--bypass-governance]` | Set, update, or clear (`--clear`) an object version's retention (`PutObjectRetention`). `--bypass-governance` (`admin`/owner only) is required to shorten, clear, or upgrade active `GOVERNANCE` retention to `COMPLIANCE`. |
| `snowy s3 lock set-legal-hold s3://<bucket>/<key> --status ON\|OFF [--version-id <id>]` | Enable or lift an object version's legal hold (`PutObjectLegalHold`, `admin`/owner only). |
| `snowy s3 presign s3://<bucket>/<key> [--ttl 15m] [--method GET\|PUT]` | Generate a SigV4 presigned URL (default `15m`, `GET`). |

### Streaming, Encryption, Checksums, Versioning, Object Lock, Tagging & Lifecycle Examples

`snowy s3 cp - s3://...` streams directly via multipart upload chunks without buffering the entire input into RAM:

```sh
# Stream a compressed tarball directly into S3 with object tags and CRC32C checksum verification
tar czf - ./project | snowy s3 cp - s3://backups/project.tar.gz \
  --tags env=prod,app=web \
  --checksum-algorithm CRC32C

# Inspect persisted checksum metadata (ChecksumMode=ENABLED) and multipart parts_count
snowy s3 stat s3://backups/project.tar.gz -o json

# Upload a local file with CRC64NVME checksum persistence
snowy s3 cp ./release.tar.gz s3://artifacts/release.tar.gz --checksum-algorithm CRC64NVME

# Stream an object to stdout
snowy s3 cp s3://backups/project.tar.gz - | tar tzf -

# Atomically rename an object within an unversioned bucket (zero bytes copied;
# on versioned buckets snowy s3 mv falls back automatically to CopyObject + DeleteObject)
snowy s3 mv s3://data/staging/report.parquet s3://data/final/report.parquet

# Enable versioning, inspect version history, download an older version, and manage tags
snowy bucket versioning enable artifacts
snowy s3 ls --versions s3://artifacts/
snowy s3 stat s3://artifacts/model.bin --version-id <version-id>
snowy s3 cp s3://artifacts/model.bin ./model-old.bin --version-id <version-id>
snowy s3 tag set s3://artifacts/model.bin stage=release --version-id <version-id>
snowy s3 tag get s3://artifacts/model.bin --version-id <version-id>

# Configure and dry-run bucket lifecycle rules (reports skipped_locked_versions on Object Lock buckets)
snowy bucket lifecycle set artifacts --file ./lifecycle.xml
snowy bucket lifecycle run artifacts --dry-run

# Provision an Object Lock bucket, configure default retention, and manage per-object locks
snowy bucket create backups --type cas --object-lock
snowy bucket lock set-default backups --mode GOVERNANCE --days 30
snowy bucket lock get backups

# Upload with explicit retention and legal hold, inspect via stat/lock get, and manage governance bypass
snowy s3 cp ./snapshot.tar.zst s3://backups/snapshot.tar.zst \
  --lock-mode GOVERNANCE \
  --lock-retain-until 2027-01-01T00:00:00Z \
  --lock-legal-hold ON
snowy s3 stat s3://backups/snapshot.tar.zst -o json
snowy s3 lock get s3://backups/snapshot.tar.zst
snowy s3 lock set-legal-hold s3://backups/snapshot.tar.zst --status OFF
snowy s3 lock set-retention s3://backups/snapshot.tar.zst \
  --mode GOVERNANCE --retain-until 2026-12-15T00:00:00Z --bypass-governance
snowy s3 rm s3://backups/snapshot.tar.zst --version-id <version-id> --bypass-governance

# Enable default SSE-S3 (AES256) encryption on a CAS bucket and upload/inspect objects
snowy bucket encryption enable vault
snowy bucket encryption get vault
snowy s3 cp --sse AES256 ./secret.bin s3://vault/secret.bin
snowy s3 stat s3://vault/secret.bin -o json

# Upload, inspect, download, and re-key an SSE-C object using a 32-byte key file
openssl rand 32 > ./customer.key
snowy s3 cp --sse-c-key-file ./customer.key ./private.bin s3://vault/private.bin
snowy s3 stat --sse-c-key-file ./customer.key s3://vault/private.bin -o json
snowy s3 cp --sse-c-key-file ./customer.key s3://vault/private.bin ./private-out.bin

# Rotate an SSE-C object onto a new customer key via S3 CopyObject
openssl rand 32 > ./customer-new.key
snowy s3 cp \
  --sse-c-copy-source-key-file ./customer.key \
  --sse-c-key-file ./customer-new.key \
  s3://vault/private.bin s3://vault/private-rekeyed.bin

# Configure Bucket Public Access Block flags
snowy bucket public-access-block set vault --all
snowy bucket public-access-block get vault -o json
snowy bucket public-access-block set vault --block-public-policy=false --restrict-public-buckets=true
snowy bucket public-access-block delete vault -y

# Configure Static Website Hosting and per-object redirects
snowy bucket website set docs --index index.html --error 404.html
snowy bucket website get docs -o json
snowy s3 cp ./moved.html s3://docs/old-page.html --website-redirect /new-page.html
snowy s3 stat s3://docs/old-page.html
snowy bucket website delete docs -y

# Trigger online master key rotation (admin, after booting with --previous-master-keys)
snowy encryption rotate -o json

# Compute deterministic PII HMAC tokens offline for searching --audit-redact-pii=hmac logs
snowy audit hash hr/alice-passport.pdf --master-key-file /etc/snowy/master-key
printf "hr/alice-passport.pdf\n203.0.113.42\n" | SNOWY_SERVER_MASTER_KEY_FILE=/etc/snowy/master-key snowy audit hash --stdin

# Create a per-bucket vector index, bulk-upsert JSONL embeddings, and run a filtered similarity query
snowy bucket vectors index create docs --dimension 768 --metric cosine
snowy bucket vectors put docs -f ./embeddings.jsonl
snowy bucket vectors query docs --vector-file ./query.json --top-k 5 --max-distance 0.35 --filter '{"category":"tax"}' -o json
snowy bucket vectors index delete docs default -y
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

Dynamic tab completion covers local profiles (`profile get|use|update|delete`, `--profile`), Control-Plane resources (`bucket`, `bucket vectors index`, `user`, `key`, `token`, `webhook`, `backup`), all enum flags (`-o/--output`, `--type`, `--access`, `--role`, `--kind`, `--method`, `--permissions`, `--probe`, `--metric`, `--log-*`, `--audit-*`), and `snowy s3` `s3://` buckets and object prefixes—all with a built-in `1s` timeout so unreachable servers never stall your shell prompt.
