---
title: CLI Reference
weight: 1
aliases:
  - /docs/cli-reference/
---

The `snowy` binary bundles the server daemon, offline maintenance utilities, a Vault-style remote management CLI, and an S3 client (`snowy s3`).

## Profiles

Connection settings and credentials live in `$XDG_CONFIG_HOME/snowy/profiles.yaml` (default `~/.config/snowy/profiles.yaml`, directory `0700`, file `0600`):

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

- `snowy init` and `snowy login` save `addr` and `token` to `--profile` (default `default`) and make it active (pass `--no-save` to skip). One-off `--insecure` or `--ca-cert` flags are not saved unless `--save-tls` is passed.
- `snowy key create <name> --save` writes the new S3 key pair into the active profile.
- `snowy profile create` fails with exit code `5` if the profile exists; `snowy profile update` fails with exit code `4` if missing and supports `--clear-*` flags to unset individual fields.
- `snowy profile get [name]` defaults to the active profile, `snowy profile current` prints the active profile name, and `snowy profile env [name] [--format snowy|aws]` prints shell-safe `export` statements for external tools. Pass `--profile ""` to bypass the active profile explicitly, or set `SNOWY_PROFILES_FILE` to point to a custom `profiles.yaml`.

### Settings precedence

Remote commands resolve settings in strict order:

1. CLI flags (`--addr`, `--token`, `--profile`, `--ca-cert`, `--insecure`, `-o`, `-q`)
2. Environment variables (`SNOWY_ADDR`, `SNOWY_TOKEN`, `SNOWY_PROFILE`, `SNOWY_CA_CERT`, `SNOWY_INSECURE`, `SNOWY_OUTPUT`, `SNOWY_QUIET`)
3. Active profile in `profiles.yaml` (skipped when `--profile ""` is passed)

---

## Output formats, exit codes, and confirmations

- **`-o table`** *(default)*: Aligned human-readable tables.
- **`-o json` / `-o yaml`**: Structured `snake_case` output supported across all commands (including `version`, `restore`, `healthcheck`, `audit hash`, and `s3`).
- **`-q` / `--quiet`**: In table mode, prints bare IDs one per line on list commands, created ID/token on `create` (`<access_key_id>\t<secret_access_key>` on `key create`), primary scalar/ID on `get`, and nothing on `update`/`set`/`delete` mutations while preserving exit codes.
- **Confirmations & aliases:** Destructive commands (`* delete`/`rm`, `bucket vector delete`, `bucket encryption disable`, `bucket scan run --prune`, `s3 rm --recursive|--all-versions`, `s3 rm --version-id --bypass-governance`, `s3 sync --delete`, `s3 rb`, `s3 multipart abort --all`, `s3 tag rm`, `bucket notification remove`, irreversible `COMPLIANCE` Object Lock retention commands, and `restore`) prompt interactively unless `-y`/`--yes` is set (non-TTY runs fail with exit code `2`). All `delete` subcommands accept `rm` as an alias, all Control-Plane `list` commands accept `ls`, `s3 ls` accepts `list`, `s3 stat` accepts `head`, `s3 rm` / `s3 tag rm` accept `delete`, and `bucket public-access-block` accepts `pab`.

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | General runtime, I/O, or server (`5xx`) error |
| `2` | Usage, flag, or validation (`400` / `422`) error |
| `3` | Authentication, permission (`401` / `403`), or denied/expired device login error |
| `4` | Resource not found (`404`) |
| `5` | Conflict or precondition failure (`409` / `412`) |

When `-o json` / `-o yaml` or `SNOWY_OUTPUT=json|yaml` is active, errors are written to standard error in the matching structured format as `{"error": {"code", "status", "message", "errors", "details"}}`.

---

## Server and host commands

Host commands operate locally and never inherit remote client flags (`--addr`, `--token`, `--profile`):

| Command | Description |
| :--- | :--- |
| `snowy serve [flags]` | Start the single-port S3 and Control-Plane server (handles `SIGHUP` for audit log reopen and TLS reload). |
| `snowy restore <snapshot-file> [flags]` | Offline SQLite snapshot restore and storage drift reconciliation while `snowy serve` is stopped. |
| `snowy encryption rotate [--dry-run] [--offline ...]` | Re-wrap DEKs, S3 credentials, and webhook secrets onto the active master key (online by default; supports `--dry-run` in both online and `--offline` modes). |
| `snowy healthcheck [--url ...] [--probe readyz\|healthz]` | Zero-dependency HTTP(S) probe helper for distroless containers. Exits `0` on HTTP `200`. |
| `snowy audit hash [value] [--stdin]` | Offline utility computing `hmac-sha256:<hex>` digests matching `--audit-redact-pii=hmac`. |

---

## Control-Plane commands

All Control-Plane commands (including every `snowy bucket` subcommand) authenticate with Bearer tokens.

### Auth, status, and profiles

| Command | Description |
| :--- | :--- |
| `snowy init [--setup-token\|--setup-token-file ...] [--username ...] [--password\|--password-stdin\|--password-file ...]` | Redeem the first-boot setup token and create the initial admin account. |
| `snowy login [--force] [--no-browser] [--username ...] [--password\|--password-stdin\|--password-file ...] [--expires ...]` | Authenticate a `human` principal and save a Bearer token to `profiles.yaml`. Uses browser device login by default, reusing a valid saved token unless `--force` is passed. |
| `snowy logout` | Revoke the active Bearer token and clear it from the profile. |
| `snowy whoami` | Show the authenticated principal, role, active token name and expiry, active profile, and server address. Use `-o json` or `-o yaml` for the full `user`, `auth`, `capabilities`, and `server` envelope, or `-q` for the bare username. |
| `snowy status` | Show server version, bucket count, corruption counts, scrubber state, and audit summary. |
| `snowy metrics` | Fetch Prometheus metrics from `/snowy/metrics` using profile/TLS/Bearer settings. |
| `snowy openapi` | Fetch the Control-Plane OpenAPI specification (`-o json` or `-o yaml`). |
| `snowy version` / `snowy -v` | Print binary version, commit, and build date. |
| `snowy profile list\|get\|current\|env\|use\|create\|update\|delete` | Manage named client profiles and export shell credentials (`--format snowy\|aws`). |

#### Browser login vs. direct credentials (`snowy login`)

- **Default browser flow:** Running `snowy login` without `--username` or `--password` starts a device challenge, prints the URL and 8-character code to standard error (keeping standard output clean for `-o json` and `-q`), opens your browser on local desktops, and polls until approved.
- **Reusing valid tokens:** If the profile already holds a valid token for the same `--addr` (checked via `/whoami`), `snowy login` exits `0` without opening a browser—making `TOKEN=$(snowy login -q)` idempotent. Pass `--force` to mint a fresh token anyway.
- **SSH, containers, and scripts:** Pass `--no-browser` to print the verification URL without launching a browser (SSH sessions skip auto-launching automatically). Bare non-TTY runs without `--no-browser` or credentials fail fast with exit code `2`. Pass `--username` and `--password` for direct password login in CI or with private self-signed CAs.

```sh
# Interactive browser login (reuses an active valid token)
snowy login --addr https://s3.example.com

# Force a fresh browser login
snowy login --force

# Headless / SSH device login with JSON output on stdout
snowy login --addr https://s3.example.com --no-browser -o json

# Direct scripted login without modifying profiles.yaml
snowy login --addr https://s3.example.com \
  --username ci-ops --password "$SNOWY_PASS" --expires 24h --no-save -q
```

### Users, S3 keys, tokens, and backups

All Control-Plane collection commands (`user list`, `key list`, `token list`, `bucket list`, `bucket grant list`, `backup list`, `webhook list`, `webhook deliveries`, `bucket vector list`) auto-paginate by default (bare JSON/YAML array) or fetch a single page (`{"items": [...], "next_cursor": ...}`) when `--limit` or `--cursor` is supplied.

| Command | Description |
| :--- | :--- |
| `snowy user list\|get\|create\|update\|delete` | Manage `human` and `service` principals (`--kind`, `--role`, `--enabled`/`--disabled`, `--password-stdin`, `--password-file`, or interactive TTY prompt). |
| `snowy key list\|get\|create\|update\|delete` | Manage S3 SigV4 keys (`--user`, `--all`, `--grants`, `--expires`, `--clear-expires`, `--default-bucket-type`, `--clear-default-bucket-type`, `--save`; resolves by name or ID). |
| `snowy token list\|get\|create\|update\|delete` | Manage Control-Plane Bearer tokens (`--user`, `--expires`, `--clear-expires`). |
| `snowy backup list\|create\|download\|delete` | Manage online SQLite snapshots (`admin` only; `backup download <id> -` streams archive bytes to stdout). |

### Buckets (`snowy bucket`)

| Command | Description |
| :--- | :--- |
| `snowy bucket list\|get\|create\|update\|delete` | Manage buckets (`--type`, `--access`, `--object-lock`, `--max-bytes`, `--max-objects`, `--cors <json\|@path\|@->`, `--clear-owner`, `--clear-cors`, `--force`, `--bypass-governance`). `bucket get` displays your effective role and bucket permissions, and structured output (`-o json` / `-o yaml`) for `bucket get` and `bucket list` includes `caller_access`. |
| `snowy bucket grant list\|set\|delete` | Manage collaborator grants (`--permissions read,write,delete,list,manage`). |
| `snowy bucket scan run <bucket> [--dry-run] [--prune] [--no-wait]` | Scan a `filetree` bucket for out-of-band disk changes (`scan status <bucket> <run-id>` checks progress). |
| `snowy bucket versioning get\|enable\|suspend` | Manage Object Versioning on `cas` and `memory` buckets. |
| `snowy bucket lock get\|enable\|set-default\|clear-default` | Enable Object Lock and set or clear default retention (`--mode`, `--days` or `--years`). |
| `snowy bucket encryption get\|enable\|disable` | Manage default `AES256` bucket encryption (`cas` and `memory`). |
| `snowy bucket public-access-block get\|set\|delete` | Manage Public Access Block flags (`--all` or partial `--block-*` / `--restrict-*` flags via read-modify-write). |
| `snowy bucket website get\|set\|delete` | Manage Static Website Hosting (`--index`, `--error`, `--redirect-all-host`, or `-f <file\|->`). |
| `snowy bucket notification get\|set\|add\|remove\|delete` | Manage bucket event notification rules (`set` replaces all rules; `add`/`remove <id>` mutate rules incrementally via client-side read-modify-write, last-writer-wins). |
| `snowy bucket lifecycle get\|set\|delete\|run` | Manage lifecycle rules (`-f <file\|->`) and run on-demand evaluation (`--dry-run`). |

### Vector indexes (`snowy bucket vector`, alias `vectors`)

All commands default `--index` to `default`:

| Command | Description |
| :--- | :--- |
| `snowy bucket vector index create\|list\|get\|delete <bucket> [index]` | Manage named `float32` vector indexes (`--dimension`, `--metric cosine\|euclidean`, `--non-filterable-key`). |
| `snowy bucket vector put <bucket>` | Upsert vectors inline (`--key`, `--vector`, `--metadata <json\|@path\|@->`, `--object-key`) or bulk from JSON/JSONL (`-f <path\|->`). |
| `snowy bucket vector get\|list\|delete <bucket>` | Fetch by key, list by `--prefix`, or delete vector items (`-f <path\|->` bulk keys, `-y` required non-interactively; auto-chunks batches). |
| `snowy bucket vector query <bucket>` | Similarity search (`--vector` or `--vector-file`, `--top-k`, `--max-distance`, `--filter <json\|@path\|@->`, `--return-vector`). |

### Webhook targets (`snowy webhook`)

| Command | Description |
| :--- | :--- |
| `snowy webhook list\|get` | List or inspect targets (admins see URLs and credential flags; non-admins see a safe ARN catalog). |
| `snowy webhook create\|update\|delete` | Register, update, or delete targets (`admin` only; `--url`, `--secret-file`, `--auth-token-file`, `--enabled`/`--disabled`). |
| `snowy webhook test <name>` | Send a synchronous `s3:TestEvent` ping (`admin` only). |
| `snowy webhook deliveries <name>` | Inspect up to 100 recent in-memory deliveries (`admin` or `auditor`). |

---

## `snowy s3` client

`snowy s3` talks directly to the S3 Data Plane with SigV4. It **never** reads `~/.aws/credentials`, `~/.aws/config`, or cloud IMDS; credentials resolve in precedence: `--access-key`/`--secret-key`/`--session-token` flags, `SNOWY_*` environment variables, the selected or active profile, and `AWS_*` environment variables strictly as a final fallback.

| Command | Description |
| :--- | :--- |
| `snowy s3 ls [s3://bucket[/prefix]] [flags]` | List buckets (paginated), objects/prefixes, or version history (`-r`, `--versions`, `--limit`, `--start-after`, `--summarize`). |
| `snowy s3 cp <src> <dst> [flags]` | Copy local ↔ S3, S3 ↔ S3, or stream stdin/stdout (`-`). Supports `-r`, `--concurrency`, `--dry-run`, `--include`/`--exclude`, auto MIME detection (`--no-guess-mime-type`), HTTP headers (`--content-type`, `--cache-control`, `--content-disposition`, `--content-encoding`, `--content-language`, `--expires`), `--metadata`/`--metadata-directive`, concurrent multipart upload for files `> 64 MiB`, `--range`, `--part-number`, `--if-match`/`--if-none-match`, `--verify-checksum`, `--version-id`, `--tags`, `--checksum-algorithm`, `--lock-*`, `--sse`/`--sse-c-*`, and `--website-redirect`. |
| `snowy s3 mv <src> <dst> [flags]` | Move objects with full `cp` transfer flags (`-r`, `--concurrency`, `--dry-run`, `--include`/`--exclude`, headers, metadata, SSE/SSE-C). Uses atomic `RenameObject` when possible and falls back to copy-then-delete across buckets, on versioned buckets, or when destination modifiers are set. |
| `snowy s3 sync <src> <dst> [flags]` | Incrementally synchronize directories and prefixes across local ↔ S3 or S3 ↔ S3 (`--delete`, `--dry-run`, `--size-only`, `--concurrency`, `--include`/`--exclude`, `-y`). |
| `snowy s3 cat s3://<bucket>/<key>` | Stream raw object bytes to stdout (`--version-id`, `--range`, `--sse-c-key*`). |
| `snowy s3 stat s3://<bucket>/<key>` | Inspect size, ETag, version, tags, persisted checksum, part count, HTTP headers, expiration, redirect, Object Lock, and SSE metadata (`--version-id`, `--part-number`, `--sse-c-key-file`). |
| `snowy s3 rm s3://<bucket>[/<key>] [flags]` | Delete objects (`-r`, `--version-id`, `--all-versions`, `--bypass-governance`, `--dry-run`, `--include`/`--exclude`, `-y`). |
| `snowy s3 mb s3://<bucket> [--type ...] [--object-lock]` | Create a bucket over S3 SigV4 (`--type cas\|filetree\|memory`, `--object-lock`). |
| `snowy s3 rb s3://<bucket> [--force] [-y]` | Delete a bucket over S3 SigV4 (`--force` purges all object versions, delete markers, and multipart uploads first). |
| `snowy s3 tag get\|set\|add\|unset\|rm s3://<bucket>[/<key>]` | Read, replace, incrementally add/unset (via client-side read-modify-write, last-writer-wins), or delete tags on objects (`--version-id`) or buckets (`s3://<bucket>`). |
| `snowy s3 lock get\|set-retention\|set-legal-hold` | Inspect or update per-version Object Lock retention and legal hold (`--version-id`, `--bypass-governance`). |
| `snowy s3 multipart list\|parts\|abort` | List active multipart uploads, inspect uploaded parts (`--upload-id`), or abort abandoned uploads (`--upload-id` or `--all -y`). |
| `snowy s3 presign s3://<bucket>/<key>` | Generate a SigV4 presigned URL (`--ttl 15m`, `--method GET\|PUT\|HEAD\|DELETE`, `--version-id`, `--content-type`, `--response-*`). |

### Common `snowy s3` examples

```sh
# Stream a tarball directly to S3 with tags and CRC32C verification
tar czf - ./project | snowy s3 cp - s3://backups/project.tar.gz \
  --tags env=prod,app=web \
  --checksum-algorithm CRC32C

# Stream an object back to stdout
snowy s3 cp s3://backups/project.tar.gz - | tar tzf -

# Atomically rename inside an unversioned bucket
snowy s3 mv s3://data/staging/report.parquet s3://data/final/report.parquet

# Inspect full metadata (including checksums, lock state, and expiration) as JSON
snowy s3 stat s3://backups/project.tar.gz -o json
```

---

## Shell completion

Configure tab completion automatically for your active shell (or pass `bash`, `zsh`, `fish`, or `powershell` explicitly):

```sh
# Preview planned changes without modifying files
snowy completion install --dry-run

# Install completions for your active shell
snowy completion install

# Remove SnowyS3's managed completion block or fish completion file
snowy completion uninstall
```

| Command | Description |
| :--- | :--- |
| `snowy completion install [bash\|zsh\|fish\|powershell]` | Detect the login shell from `$SHELL` (or PowerShell environment variables; pass an explicit shell if running a different interactive session) and write an idempotent managed completion block or Fish autoload file (`--dry-run`, `-f`/`--file`, `--no-descriptions`, `-o`, `-q`). |
| `snowy completion uninstall [bash\|zsh\|fish\|powershell]` | Remove SnowyS3's managed completion block or delete its managed Fish completion file without disturbing other lines (`--dry-run`, `-f`/`--file`, `-o`, `-q`). |
| `snowy completion <bash\|zsh\|fish\|powershell>` | Print the raw completion script to stdout for manual or declarative setups (`--no-descriptions`). |

Default installation targets:

- **Bash:** `~/.bashrc` on Linux/Git Bash; `~/.bash_profile` (or `~/.bashrc` when sourced from `~/.bash_profile`) on macOS.
- **Zsh:** `$ZDOTDIR/.zshrc` when `ZDOTDIR` is set, otherwise `~/.zshrc` (initializes `compinit` only if not already loaded).
- **Fish:** `$XDG_CONFIG_HOME/fish/completions/snowy.fish` (default `~/.config/fish/completions/snowy.fish`), autoloaded lazily without editing `config.fish`.
- **PowerShell:** `Documents\PowerShell\Microsoft.PowerShell_profile.ps1` (or `WindowsPowerShell` for PowerShell 5.1) on Windows, and `$XDG_CONFIG_HOME/powershell/Microsoft.PowerShell_profile.ps1` on macOS and Linux.

For manual or declarative environments (such as Nix or Home Manager), generate and load the raw completion script directly:

```sh
# Bash
eval "$(snowy completion bash)"

# Zsh (ensure compinit is enabled)
eval "$(snowy completion zsh)"

# Fish
snowy completion fish | source

# PowerShell
snowy completion powershell | Out-String | Invoke-Expression
```

Dynamic completion covers local profiles, buckets, grant users, key `--grants` (filtered to your effective bucket permissions unless `--user` is specified), vector indexes and keys, users, keys, tokens (`--user`-aware), webhooks, backups, enum flags, directory/file flags, S3 version IDs, and `s3://` paths—with candidate descriptions and a 1-second bounded single-page timeout so an unreachable server never stalls your prompt.
