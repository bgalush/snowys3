---
title: CLI Reference
weight: 1
aliases:
  - /docs/cli-reference/
---

The `snowy` binary bundles the server daemon, offline maintenance utilities, a Vault-style remote management CLI, and the `snowy s3` client.

- For named connection profiles, `profiles.yaml` permissions, and settings precedence, see [Profiles](../../guides/profiles/).
- For Bash, Zsh, Fish, and PowerShell autocompletion setup, see [Installation](../../installation/#shell-completions).

## Output formats, exit codes, and confirmations

- **Table output** *(default, `-o table`)*: Aligned human-readable tables.
- **JSON and YAML** *(`-o json`, `-o yaml`)*: Structured `snake_case` output supported across all commands, including version, restore, healthcheck, audit hash, and S3 commands.
- **Quiet mode** *(`-q`, `--quiet`)*: In table mode, prints bare IDs one per line on list commands, the created ID or token on create (tab-separated key pair for `key create`), the primary scalar or ID on get, and nothing on updates or deletes while preserving exit codes.
- **Confirmations:** Destructive commands—deletes, pruning scans, recursive or all-version removals, sync deletes, irreversible Compliance locks, and restores—prompt interactively unless `-y` or `--yes` is set, and fail with exit code 2 in non-TTY runs.
- **Pagination:** Control-Plane list commands auto-paginate by default into a bare JSON or YAML array, or fetch a single page with `items` and `next_cursor` when `--limit` or `--cursor` is supplied.

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | General runtime, I/O, or 5xx server error |
| `2` | Usage, flag, or 400/422 validation error |
| `3` | Authentication, 401/403 permission, or denied/expired device login error |
| `4` | Resource not found, 404 |
| `5` | Conflict or precondition failure, 409/412 |

When JSON or YAML output is active, errors are written to standard error in the matching structured format:

```json
{"error": {"code": "...", "status": 404, "message": "...", "errors": {}, "details": {}}}
```

---

## Command reference

<!-- BEGIN GENERATED: cli-commands -->
### Server and host commands

Host commands run locally on the server machine and do not inherit remote client flags. See [Configuration](../configuration/#server-flags) for the complete `snowy serve` flag and environment variable reference.

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy serve` | — | Start the SnowyS3 server |
| `snowy restore <snapshot-file>` | — | Restore SQLite metadata from an offline snapshot |
| `snowy healthcheck` | — | Probe a running server's readiness or liveness endpoint |
| `snowy encryption rotate` | — | Re-wrap stored secrets onto the current master key |
| `snowy audit hash [value]` | — | Compute deterministic hmac-sha256:&lt;hex&gt; PII lookup hashes |

<details>
<summary>Flags for snowy restore</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--audit-level` | — | Audit log scope: off, control, mutations, or all (SNOWY_SERVER_AUDIT_LEVEL) |
| `--audit-log-path` | — | Dedicated JSONL audit log file path for recording the restore system_mutation event (SNOWY_SERVER_AUDIT_LOG_PATH) |
| `--audit-stdout` | `false` | Emit restore system_mutation audit JSONL event to stdout (SNOWY_SERVER_AUDIT_STDOUT) |
| `--backup-dir` | — | SQLite backup directory override (SNOWY_SERVER_BACKUP_DIR) |
| `--buckets-dir` | — | Filetree buckets directory override (SNOWY_SERVER_BUCKETS_DIR) |
| `--cas-dir` | — | CAS blob directory override (SNOWY_SERVER_CAS_DIR) |
| `--data-dir` | `./data` | Root data directory (SNOWY_SERVER_DATA_DIR) |
| `--db-dir` | — | SQLite database directory override (SNOWY_SERVER_DB_DIR) |
| `--log-format` | `json` | Diagnostic stderr log format: json or text (SNOWY_SERVER_LOG_FORMAT) |
| `--log-level` | `info` | Diagnostic stderr log level: debug, info, warn, or error (SNOWY_SERVER_LOG_LEVEL) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--vectors-dir` | — | Persistent vector index directory override (SNOWY_SERVER_VECTORS_DIR) |
| `-y`, `--yes` | `false` | Confirm restore without interactive prompt |

</details>

<details>
<summary>Flags for snowy healthcheck</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--probe` | `readyz` | Probe endpoint to query: readyz or healthz |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--timeout` | `5s` | HTTP probe timeout |
| `--url` | — | Target server base URL or full probe URL (defaults from SNOWY_SERVER_LISTEN and SNOWY_SERVER_TLS_CERT) |

</details>

<details>
<summary>Flags for snowy encryption rotate</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--audit-level` | — | Audit log scope for --offline mode: off, control, mutations, or all (SNOWY_SERVER_AUDIT_LEVEL) |
| `--audit-log-path` | — | Dedicated JSONL audit log file path for --offline mode (SNOWY_SERVER_AUDIT_LOG_PATH) |
| `--audit-stdout` | `false` | Emit system_mutation audit JSONL event to stdout for --offline mode (SNOWY_SERVER_AUDIT_STDOUT) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--data-dir` | `./data` | Root data directory for --offline mode (SNOWY_SERVER_DATA_DIR) |
| `--db-dir` | — | SQLite database directory override for --offline mode (SNOWY_SERVER_DB_DIR) |
| `--dry-run` | `false` | Inspect and count rows that would be rotated without modifying SQLite |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `--log-format` | `json` | Diagnostic stderr log format for --offline mode: json or text (SNOWY_SERVER_LOG_FORMAT) |
| `--log-level` | `info` | Diagnostic stderr log level for --offline mode: debug, info, warn, or error (SNOWY_SERVER_LOG_LEVEL) |
| `--master-key` | — | New persistent master encryption key for --offline mode (prefer --master-key-file or SNOWY_SERVER_MASTER_KEY_FILE) |
| `--master-key-file` | — | Path to file containing new persistent master encryption key for --offline mode (SNOWY_SERVER_MASTER_KEY_FILE) |
| `--offline` | `false` | Rotate SQLite directly on disk while snowy serve is stopped |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--previous-master-keys` | — | Comma-separated previous master encryption keys for --offline mode (prefer --previous-master-keys-file) |
| `--previous-master-keys-file` | — | Path to file containing comma-separated previous master encryption keys for --offline mode (SNOWY_SERVER_PREVIOUS_MASTER_KEYS_FILE) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy audit hash</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--master-key` | — | Persistent server master encryption key (SNOWY_SERVER_MASTER_KEY / *_FILE) |
| `--master-key-file` | — | Path to file containing persistent server master encryption key (SNOWY_SERVER_MASTER_KEY_FILE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--stdin` | `false` | Read newline-delimited values from standard input |

</details>

### Auth, status, and profiles

Authenticate with the Control Plane, inspect server health and schemas, and manage named profiles. See [Profiles](../../guides/profiles/) for `profiles.yaml` setup and precedence.

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy init` | — | Bootstrap a SnowyS3 server with the initial admin |
| `snowy login` | — | Authenticate with SnowyS3 and save a session token |
| `snowy logout` | — | Revoke the active session token and clear it |
| `snowy whoami` | — | Show the currently authenticated SnowyS3 principal |
| `snowy status` | — | Show SnowyS3 server status and integrity summary |
| `snowy metrics` | — | Fetch Prometheus metrics from the SnowyS3 server |
| `snowy openapi` | — | Fetch the Control-Plane OpenAPI specification |
| `snowy profile create <name>` | — | Create a new CLI profile in profiles.yaml |
| `snowy profile current` | — | Show the currently active CLI profile |
| `snowy profile delete <name>` | `rm` | Delete a CLI profile from profiles.yaml |
| `snowy profile env [name]` | — | Export profile credentials as shell environment variables |
| `snowy profile get [name]` | — | Show details for a CLI profile |
| `snowy profile list` | `ls` | List configured CLI profiles |
| `snowy profile update <name>` | — | Update or clear fields on a CLI profile |
| `snowy profile use <name>` | — | Set the active CLI profile |

<details>
<summary>Flags for snowy init</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `--no-save` | `false` | Do not save session token to profiles.yaml |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--password` | — | Initial admin password |
| `--password-file` | — | Read initial admin password from a file |
| `--password-stdin` | `false` | Read initial admin password from stdin |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--save-tls` | `false` | Persist --ca-cert and --insecure settings into profiles.yaml |
| `--setup-token` | — | One-time server bootstrap setup token |
| `--setup-token-file` | — | Read bootstrap setup token from a file |
| `--username` | — | Initial admin username |

</details>

<details>
<summary>Flags for snowy login</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--expires` | — | Optional token expiration (RFC3339 or duration like 24h, 7d) |
| `--force` | `false` | Re-authenticate even when the profile already holds a valid token |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `--no-browser` | `false` | Print verification URL and code without launching a browser |
| `--no-save` | `false` | Do not save session token to profiles.yaml |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--password` | — | Account password (uses direct password login) |
| `--password-file` | — | Read account password from a file (uses direct password login) |
| `--password-stdin` | `false` | Read account password from stdin (uses direct password login) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--save-tls` | `false` | Persist --ca-cert and --insecure settings into profiles.yaml |
| `--token-name` | — | Optional label for the minted API token |
| `--username` | — | Account username (uses direct password login) |

</details>

<details>
<summary>Flags for snowy logout</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy whoami</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy status</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy metrics</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy openapi</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Shared flags for snowy profile</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |

</details>

<details>
<summary>Flags for snowy profile create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--access-key` | — | S3 access key ID |
| `--addr` | — | Server base URL |
| `--ca-cert` | — | Path to custom CA certificate PEM file |
| `--insecure` | `false` | Skip TLS certificate verification |
| `--secret-key` | — | S3 secret access key |
| `--session-token` | — | Optional S3 session token |
| `--token` | — | Control-Plane Bearer API token |
| `--use` | `false` | Set the newly created profile as the active profile |

</details>

<details>
<summary>Flags for snowy profile delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy profile env</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--format` | `snowy` | Export variable format: snowy or aws |

</details>

<details>
<summary>Flags for snowy profile update</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--access-key` | — | S3 access key ID |
| `--addr` | — | Server base URL |
| `--ca-cert` | — | Path to custom CA certificate PEM file |
| `--clear-access-key` | `false` | Clear the stored S3 access key ID |
| `--clear-addr` | `false` | Clear the stored server base URL |
| `--clear-ca-cert` | `false` | Clear the stored custom CA certificate path |
| `--clear-secret-key` | `false` | Clear the stored S3 secret access key |
| `--clear-session-token` | `false` | Clear the stored S3 session token |
| `--clear-token` | `false` | Clear the stored Control-Plane Bearer token |
| `--insecure` | `false` | Skip TLS certificate verification |
| `--secret-key` | — | S3 secret access key |
| `--session-token` | — | Optional S3 session token |
| `--token` | — | Control-Plane Bearer API token |

</details>

### Buckets and storage

Manage buckets, grants, versioning, Object Lock, encryption, public access blocks, static websites, event notifications, lifecycle rules, vector indexes, and online SQLite backups.

Group aliases: `snowy bucket public-access-block` (`pab`); `snowy bucket vector` (`vectors`).

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy bucket create <bucket>` | — | Create a storage bucket |
| `snowy bucket delete <bucket>` | `rm` | Delete a storage bucket |
| `snowy bucket encryption disable <bucket>` | `delete`, `rm` | Disable default server-side encryption on a bucket |
| `snowy bucket encryption enable <bucket>` | — | Enable default AES256 (SSE-S3) encryption on a bucket |
| `snowy bucket encryption get <bucket>` | — | Show default server-side encryption for a bucket |
| `snowy bucket get <bucket>` | — | Show details for a storage bucket |
| `snowy bucket grant delete <bucket> <user>` | `rm` | Revoke a principal's permissions on a bucket |
| `snowy bucket grant list <bucket>` | `ls` | List collaboration grants on a bucket |
| `snowy bucket grant set <bucket> <user>` | — | Create or replace a principal's permissions on a bucket |
| `snowy bucket lifecycle delete <bucket>` | `rm` | Delete a bucket's lifecycle configuration |
| `snowy bucket lifecycle get <bucket>` | — | Show a bucket's lifecycle configuration |
| `snowy bucket lifecycle run <bucket>` | — | Evaluate a bucket's lifecycle rules immediately |
| `snowy bucket lifecycle set <bucket>` | — | Set lifecycle rules on a bucket from JSON or XML |
| `snowy bucket list` | `ls` | List storage buckets |
| `snowy bucket lock clear-default <bucket>` | — | Clear bucket-level default Object Lock retention |
| `snowy bucket lock enable <bucket>` | — | Enable S3 Object Lock on an existing versioned bucket |
| `snowy bucket lock get <bucket>` | — | Show S3 Object Lock configuration for a bucket |
| `snowy bucket lock set-default <bucket>` | — | Configure bucket-level default Object Lock retention |
| `snowy bucket notification add <bucket>` | — | Add or update an event notification rule on a bucket |
| `snowy bucket notification delete <bucket>` | `rm` | Clear all event notification rules from a bucket |
| `snowy bucket notification get <bucket>` | — | Show event notification rules configured on a bucket |
| `snowy bucket notification remove <bucket> <id>` | — | Remove a single event notification rule by ID |
| `snowy bucket notification set <bucket>` | — | Replace event notification rules on a bucket |
| `snowy bucket public-access-block delete <bucket>` | `rm` | Remove Public Access Block configuration from a bucket |
| `snowy bucket public-access-block get <bucket>` | — | Show Public Access Block configuration for a bucket |
| `snowy bucket public-access-block set <bucket>` | — | Configure Public Access Block flags on a bucket |
| `snowy bucket scan run <bucket>` | — | Scan a filetree bucket to reconcile files with metadata |
| `snowy bucket scan status <bucket> <run-id>` | — | Check the status of a filetree bucket scan workflow run |
| `snowy bucket update <bucket>` | — | Update bucket access, CORS, quotas, or owner |
| `snowy bucket vector delete <bucket> [key...]` | `rm` | Delete vector items by key from a bucket vector index |
| `snowy bucket vector get <bucket> [key...]` | — | Show vector items by key from a vector index |
| `snowy bucket vector index create <bucket> [index]` | — | Create a named vector index on a bucket |
| `snowy bucket vector index delete <bucket> [index]` | `rm` | Delete a vector index and all its vectors |
| `snowy bucket vector index get <bucket> [index]` | — | Show metadata and vector count for a vector index |
| `snowy bucket vector index list <bucket>` | `ls` | List vector indexes on a bucket |
| `snowy bucket vector list <bucket>` | `ls` | List vector items in a bucket vector index |
| `snowy bucket vector put <bucket>` | — | Upsert one or more vectors into a bucket vector index |
| `snowy bucket vector query <bucket>` | — | Run a top-K similarity query against a bucket vector index |
| `snowy bucket versioning enable <bucket>` | — | Enable object versioning on a bucket |
| `snowy bucket versioning get <bucket>` | — | Show the object versioning status for a bucket |
| `snowy bucket versioning suspend <bucket>` | — | Suspend object versioning on a bucket |
| `snowy bucket website delete <bucket>` | `rm` | Remove Static Website Hosting configuration from a bucket |
| `snowy bucket website get <bucket>` | — | Show Static Website Hosting configuration for a bucket |
| `snowy bucket website set <bucket>` | — | Configure Static Website Hosting on a bucket |
| `snowy backup create` | — | Create a new online SQLite backup snapshot |
| `snowy backup delete <backup>` | `rm` | Delete an online SQLite backup snapshot |
| `snowy backup download <backup> <dest-file\|->` | — | Stream-download a SQLite backup snapshot to file or stdout |
| `snowy backup list` | `ls` | List online SQLite backup snapshots |

<details>
<summary>Shared flags for snowy bucket</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy bucket create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--access` | — | Anonymous access: private, download, or public |
| `--cors` | — | CORS rules JSON document (or '@&lt;path&gt;' / '@-') |
| `--max-bytes` | — | Maximum logical bytes quota (e.g. 10GiB, 0 for unlimited) |
| `--max-objects` | `0` | Maximum object count quota (0 for unlimited) |
| `--object-lock` | `false` | Enable S3 Object Lock (WORM) and object versioning on bucket creation (cas/memory only) |
| `--owner` | — | Bucket owner username (admin only) |
| `--type` | — | Storage backend type: cas, filetree, or memory |

</details>

<details>
<summary>Flags for snowy bucket delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--bypass-governance` | `false` | Bypass active GOVERNANCE Object Lock retention during --force deletion (admin/owner only) |
| `--force` | `false` | Delete bucket even if it contains objects or active multipart uploads |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket encryption disable</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm removal without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket grant delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm revocation without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket grant list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of bucket grants to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy bucket grant set</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--permissions` | — | Comma-separated permissions: read,write,delete,list,manage |

</details>

<details>
<summary>Flags for snowy bucket lifecycle delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket lifecycle run</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dry-run` | `false` | Preview lifecycle expirations without mutating objects or multipart uploads |

</details>

<details>
<summary>Flags for snowy bucket lifecycle set</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-f`, `--file` | — | Path to lifecycle JSON or S3 XML file (or '-' for stdin) |

</details>

<details>
<summary>Flags for snowy bucket list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of buckets to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy bucket lock set-default</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--days` | `0` | Default retention period in days (mutually exclusive with --years) |
| `--mode` | — | Default retention mode: GOVERNANCE or COMPLIANCE |
| `--years` | `0` | Default retention period in years (mutually exclusive with --days) |
| `-y`, `--yes` | `false` | Confirm irreversible COMPLIANCE default retention without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket notification add</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--event` | — | S3 event pattern (repeatable or comma-separated, e.g. s3:ObjectCreated:*) |
| `--id` | — | Optional rule ID (updates existing rule if matched, auto-assigned if omitted) |
| `--prefix` | — | Optional object key prefix filter |
| `--suffix` | — | Optional object key suffix filter |
| `--target` | — | Enabled admin-managed webhook target name |

</details>

<details>
<summary>Flags for snowy bucket notification delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket notification remove</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm removal without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket notification set</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--event` | — | S3 event pattern (repeatable or comma-separated, e.g. s3:ObjectCreated:*) |
| `-f`, `--file` | — | Path to a JSON notification config file ({"rules":[...]}) or '-' for stdin |
| `--id` | — | Optional rule ID (auto-assigned if omitted) |
| `--prefix` | — | Optional object key prefix filter |
| `--suffix` | — | Optional object key suffix filter |
| `--target` | — | Enabled admin-managed webhook target name |

</details>

<details>
<summary>Flags for snowy bucket public-access-block delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket public-access-block set</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--all` | `false` | Enable all four Public Access Block flags |
| `--block-public-acls` | `false` | Reject public ACLs on bucket and object operations |
| `--block-public-policy` | `false` | Reject bucket policies and anonymous access updates granting public access |
| `--ignore-public-acls` | `false` | Ignore any public ACLs on bucket and object operations |
| `--restrict-public-buckets` | `false` | Block all anonymous access even when the bucket has a public access policy |

</details>

<details>
<summary>Flags for snowy bucket scan run</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dry-run` | `false` | Preview filetree differences without modifying metadata |
| `--no-wait` | `false` | Return immediately after starting the durable scan workflow |
| `--prune` | `false` | Remove SQLite rows for files no longer present on disk |
| `-y`, `--yes` | `false` | Confirm --prune without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket scan status</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--wait` | `false` | Wait until the scan run reaches a terminal status |

</details>

<details>
<summary>Flags for snowy bucket update</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--access` | — | Anonymous access: private, download, or public |
| `--clear-cors` | `false` | Clear all CORS rules on the bucket |
| `--clear-owner` | `false` | Clear the bucket owner (admin only) |
| `--cors` | — | CORS rules JSON document (or '@&lt;path&gt;' / '@-') |
| `--max-bytes` | — | Maximum logical bytes quota (e.g. 10GiB, 0 for unlimited) |
| `--max-objects` | `0` | Maximum object count quota (0 for unlimited) |
| `--owner` | — | Bucket owner username (admin only) |

</details>

<details>
<summary>Flags for snowy bucket vector delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-f`, `--file` | — | Path to newline- or JSON-array-delimited keys file, or '-' for stdin |
| `--index` | `default` | Vector index name |
| `--key` | — | Vector key to delete (repeatable; may also be passed positionally) |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket vector get</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--index` | `default` | Vector index name |
| `--key` | — | Vector key to fetch (repeatable; may also be passed positionally) |
| `--return-metadata` | `true` | Include item metadata in output |
| `--return-vector` | `false` | Include raw float32 vector embeddings in output |

</details>

<details>
<summary>Flags for snowy bucket vector index create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dimension` | `0` | Vector embedding dimension (required, 1..4096) |
| `--index` | `default` | Vector index name (2-63 lowercase slug characters) |
| `--metric` | `cosine` | Distance metric: cosine or euclidean |
| `--non-filterable-key` | — | Metadata keys stored but excluded from query filtering (repeatable or comma-separated) |

</details>

<details>
<summary>Flags for snowy bucket vector index delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--index` | `default` | Vector index name |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket vector index get</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--index` | `default` | Vector index name |

</details>

<details>
<summary>Flags for snowy bucket vector index list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of indexes to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy bucket vector list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--index` | `default` | Vector index name |
| `--limit` | `0` | Maximum number of items to return in a single page (1..1000) |
| `--prefix` | — | Optional literal key prefix filter |
| `--return-metadata` | `false` | Include item metadata in response |

</details>

<details>
<summary>Flags for snowy bucket vector put</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--content-hash` | — | Optional caller content hash (inline mode) |
| `-f`, `--file` | — | Path to JSON or JSONL vector file, or '-' for stdin |
| `--index` | `default` | Vector index name |
| `--key` | — | Vector item key (inline mode) |
| `--metadata` | — | Optional JSON object metadata or '@&lt;path&gt;' / '@-' (inline mode) |
| `--object-key` | — | Optional linked S3 object key (inline mode) |
| `--vector` | — | JSON array of float32 values, e.g. '[0.1, 0.2]' (inline mode) |
| `--version-id` | — | Optional linked S3 object version ID (inline mode) |

</details>

<details>
<summary>Flags for snowy bucket vector query</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--filter` | — | Optional JSON metadata pre-filter object or '@&lt;path&gt;' / '@-' |
| `--index` | `default` | Vector index name |
| `--max-distance` | `0` | Optional inclusive maximum distance cutoff (&gt;= 0; &lt;= 2 on cosine) |
| `--return-distance` | `true` | Include similarity distance in results |
| `--return-metadata` | `true` | Include item metadata in results |
| `--return-vector` | `false` | Include stored float32 vectors in results |
| `--top-k` | `10` | Maximum nearest neighbors to return (1..1000) |
| `--vector` | — | Query vector JSON float array (e.g. '[0.1, 0.2]') or '@&lt;path&gt;' / '@-' |
| `--vector-file` | — | Path to file containing query vector JSON array, or '-' for stdin |

</details>

<details>
<summary>Flags for snowy bucket website delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy bucket website set</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--error` | — | Error document object key (e.g. 404.html) |
| `-f`, `--file` | — | Path to a JSON website configuration file (or '-' for stdin) |
| `--index` | — | Index document suffix (e.g. index.html) |
| `--redirect-all-host` | — | Redirect all website requests to this hostname |
| `--redirect-all-protocol` | — | Protocol for --redirect-all-host (http or https) |

</details>

<details>
<summary>Shared flags for snowy backup</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy backup delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy backup list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of backups to return in a single page (1..1000) |

</details>

### Access control and credentials

Manage human and service principals, SigV4 S3 access keys, and Control-Plane Bearer tokens.

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy user create <user>` | — | Create a human or service principal |
| `snowy user delete <user>` | `rm` | Delete a principal |
| `snowy user get <user>` | — | Show details for a principal |
| `snowy user list` | `ls` | List all principals |
| `snowy user update <user>` | — | Update a principal's role, password, or enabled status |
| `snowy key create <name>` | — | Create an S3 access key pair |
| `snowy key delete <access-key-id>` | `rm` | Revoke and delete an S3 access key |
| `snowy key get <access-key-id>` | — | Show metadata for an S3 access key |
| `snowy key list` | `ls` | List S3 access keys |
| `snowy key update <access-key-id>` | — | Update an S3 access key's metadata, grants, or expiration |
| `snowy token create <name>` | — | Create a Control-Plane Bearer API token |
| `snowy token delete <token-id>` | `rm` | Revoke and delete a Control-Plane API token |
| `snowy token get <token-id>` | — | Show metadata for a Control-Plane API token |
| `snowy token list` | `ls` | List Control-Plane API tokens |
| `snowy token update <token-id>` | — | Update a Control-Plane API token's name or expiration |

<details>
<summary>Shared flags for snowy user</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy user create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--kind` | `human` | Principal kind: human or service |
| `--password` | — | Password for human principals |
| `--password-file` | — | Read password for human principals from a file |
| `--password-stdin` | `false` | Read password for human principals from stdin |
| `--role` | `member` | Principal role: admin, member, or auditor |

</details>

<details>
<summary>Flags for snowy user delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy user list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of users to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy user update</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--disabled` | `false` | Disable (true) or re-enable (false) the principal |
| `--enabled` | `false` | Enable (true) or disable (false) the principal |
| `--password` | — | New password for human principals |
| `--password-file` | — | Read new password for human principals from a file |
| `--password-stdin` | `false` | Read new password for human principals from stdin |
| `--role` | — | New role: admin, member, or auditor |

</details>

<details>
<summary>Shared flags for snowy key</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy key create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--default-bucket-type` | — | Default bucket type for S3 CreateBucket: cas, filetree, or memory |
| `--expires` | — | Optional expiration (RFC3339 or duration like 30d) |
| `--grants` | `inherit` | Key grants: 'inherit', JSON array, or 'bucket[/prefix]:action1,action2' |
| `--save` | `false` | Save the new access_key_id and secret_access_key into the active profile |
| `--user` | — | Target principal username (admin only for other users) |

</details>

<details>
<summary>Flags for snowy key delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--user` | — | Target principal username when resolving by key name (admin only for other users) |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy key get</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--user` | — | Target principal username when resolving by key name (admin/auditor only for other users) |

</details>

<details>
<summary>Flags for snowy key list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--all` | `false` | List keys across all users (admin/auditor only) |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of keys to return in a single page (1..1000) |
| `--user` | — | Filter keys by owning username (admin/auditor only for other users) |

</details>

<details>
<summary>Flags for snowy key update</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--clear-default-bucket-type` | `false` | Clear default bucket type override |
| `--clear-expires` | `false` | Clear expiration so the key does not expire |
| `--default-bucket-type` | — | Default bucket type: cas, filetree, or memory |
| `--expires` | — | New expiration (RFC3339 or duration like 30d) |
| `--grants` | — | New grants: 'inherit', JSON array, or 'bucket[/prefix]:action1,action2' |
| `--name` | — | New key name |
| `--user` | — | Target principal username when resolving by key name (admin only for other users) |

</details>

<details>
<summary>Shared flags for snowy token</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |
| `--user` | — | Target principal username (admin only for other users) |

</details>

<details>
<summary>Flags for snowy token create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--expires` | — | Optional expiration (RFC3339 or duration like 30d) |

</details>

<details>
<summary>Flags for snowy token delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy token list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of tokens to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy token update</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--clear-expires` | `false` | Clear expiration so the token does not expire |
| `--expires` | — | New expiration (RFC3339 or duration like 30d) |
| `--name` | — | New token name |

</details>

### Webhooks

Register and inspect outbound bucket event webhook targets.

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy webhook create <name>` | — | Create an admin-managed webhook target |
| `snowy webhook delete <name>` | `rm` | Delete a webhook target |
| `snowy webhook deliveries <name>` | — | List recent in-memory event deliveries for a webhook target |
| `snowy webhook get <name>` | — | Show details for a webhook target |
| `snowy webhook list` | `ls` | List configured webhook targets |
| `snowy webhook test <name>` | — | Send a live s3:TestEvent ping to a webhook target |
| `snowy webhook update <name>` | — | Update a webhook target's URL, state, or credentials |

<details>
<summary>Shared flags for snowy webhook</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--token` | — | Control-Plane Bearer API token (SNOWY_TOKEN) |

</details>

<details>
<summary>Flags for snowy webhook create</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--auth-token` | — | Optional Bearer authorization token |
| `--auth-token-file` | — | Read Bearer authorization token from a file (mutually exclusive with --auth-token) |
| `--disabled` | `false` | Create the webhook target in a disabled state |
| `--enabled` | `true` | Enable the webhook target |
| `--secret` | — | Optional Standard Webhooks signing secret (raw or whsec_&lt;base64&gt;) |
| `--secret-file` | — | Read signing secret from a file (mutually exclusive with --secret) |
| `--url` | — | Destination HTTP(S) webhook URL (required) |

</details>

<details>
<summary>Flags for snowy webhook delete</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-y`, `--yes` | `false` | Confirm deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy webhook deliveries</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of deliveries to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy webhook list</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cursor` | — | Pagination cursor from a previous page |
| `--limit` | `0` | Maximum number of webhooks to return in a single page (1..1000) |

</details>

<details>
<summary>Flags for snowy webhook update</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--auth-token` | — | Replacement Bearer authorization token |
| `--auth-token-file` | — | Read replacement Bearer token from a file |
| `--clear-auth-token` | `false` | Remove any stored Bearer authorization token |
| `--clear-secret` | `false` | Remove any stored signing secret |
| `--disabled` | `false` | Disable (true) or enable (false) the webhook target |
| `--enabled` | `false` | Enable (true) or disable (false) the webhook target |
| `--secret` | — | Replacement Standard Webhooks signing secret |
| `--secret-file` | — | Read replacement signing secret from a file |
| `--url` | — | Updated destination HTTP(S) webhook URL |

</details>

### S3 object client

`snowy s3` communicates directly with the S3 Data Plane using SigV4. It never reads `~/.aws/credentials`, `~/.aws/config`, or cloud instance metadata; credentials resolve in order from CLI flags, `SNOWY_*` environment variables, the selected or active profile, and `AWS_*` environment variables as a final fallback.

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy s3 cat s3://<bucket>/<key>` | — | Stream an S3 object directly to stdout |
| `snowy s3 cp <src> <dst>` | — | Copy files or streams between local storage and S3 |
| `snowy s3 lock get s3://<bucket>/<key>` | — | Show Object Lock retention and legal hold status |
| `snowy s3 lock set-legal-hold s3://<bucket>/<key>` | — | Set Object Lock legal hold status on an S3 object |
| `snowy s3 lock set-retention s3://<bucket>/<key>` | — | Set or clear Object Lock retention on an S3 object |
| `snowy s3 ls [s3://<bucket>[/<prefix>]]` | `list` | List buckets or objects under an S3 URI |
| `snowy s3 mb s3://<bucket>` | — | Create an S3 bucket via the S3 API |
| `snowy s3 multipart abort s3://<bucket>[/<key>]` | — | Abort one or all in-progress multipart uploads |
| `snowy s3 multipart list s3://<bucket>[/<prefix>]` | `ls` | List in-progress multipart uploads |
| `snowy s3 multipart parts s3://<bucket>/<key>` | — | List uploaded parts for a multipart upload |
| `snowy s3 mv <src> <dst>` | — | Move files between local storage and S3 |
| `snowy s3 presign s3://<bucket>/<key>` | — | Generate a SigV4 presigned URL for an S3 object |
| `snowy s3 rb s3://<bucket>` | — | Remove an S3 bucket via the S3 API |
| `snowy s3 rm s3://<bucket>[/<key>]` | `delete` | Delete S3 objects, versions, or prefixes |
| `snowy s3 stat s3://<bucket>/<key>` | `head` | Show metadata for an S3 object |
| `snowy s3 sync <src> <dst>` | — | Synchronize directories and S3 prefixes |
| `snowy s3 tag add s3://<bucket>[/<key>] <k1=v1> [k2=v2 ...]` | — | Add or update tags on an S3 bucket or object |
| `snowy s3 tag get s3://<bucket>[/<key>]` | — | Show tags on an S3 bucket or object |
| `snowy s3 tag rm s3://<bucket>[/<key>]` | `delete` | Delete all tags from an S3 bucket or object |
| `snowy s3 tag set s3://<bucket>[/<key>] <k1=v1> [k2=v2 ...]` | — | Replace all tags on an S3 bucket or object |
| `snowy s3 tag unset s3://<bucket>[/<key>] <key1> [key2 ...]` | — | Remove specific tag keys from an S3 bucket or object |

<details>
<summary>Shared flags for snowy s3</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--access-key` | — | S3 access key ID (SNOWY_ACCESS_KEY_ID, fallback AWS_ACCESS_KEY_ID) |
| `--addr` | — | SnowyS3 server base URL (SNOWY_ADDR) |
| `--ca-cert` | — | Path to custom CA certificate PEM file (SNOWY_CA_CERT) |
| `--insecure` | `false` | Skip TLS certificate verification (SNOWY_INSECURE) |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `--profile` | — | Named profile from profiles.yaml (SNOWY_PROFILE) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |
| `--secret-key` | — | S3 secret access key (SNOWY_SECRET_ACCESS_KEY, fallback AWS_SECRET_ACCESS_KEY) |
| `--session-token` | — | Optional S3 session token (SNOWY_SESSION_TOKEN, fallback AWS_SESSION_TOKEN) |

</details>

<details>
<summary>Flags for snowy s3 cat</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--range` | — | Read a byte range (e.g. bytes=0-63) |
| `--sse-c-key` | — | Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure) |
| `--sse-c-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C |
| `--version-id` | — | Read a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 cp</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cache-control` | — | Set Cache-Control header on upload or copy |
| `--checksum-algorithm` | — | Compute and persist an S3 checksum on upload or copy (CRC32, CRC32C, SHA1, SHA256, CRC64NVME) |
| `--concurrency` | `4` | Maximum concurrent part uploads or recursive transfers (1-64) |
| `--content-disposition` | — | Set Content-Disposition header on upload or copy |
| `--content-encoding` | — | Set Content-Encoding header on upload or copy |
| `--content-language` | — | Set Content-Language header on upload or copy |
| `--content-type` | — | Set Content-Type header on upload or copy (disables extension MIME auto-detection) |
| `--dry-run` | `false` | Preview transfers without modifying source or destination |
| `--exclude` | — | Exclude relative paths matching glob pattern on recursive transfers (repeatable) |
| `--expires` | — | Set Expires header on upload or copy (RFC3339 or HTTP-date) |
| `--if-match` | — | Require matching ETag precondition on download, upload, or copy |
| `--if-none-match` | — | Require non-matching ETag precondition (or '*') on download, upload, or copy |
| `--include` | — | Only include relative paths matching glob pattern on recursive transfers (repeatable) |
| `--lock-legal-hold` | — | Object Lock legal hold status on upload or copy: ON or OFF |
| `--lock-mode` | — | Object Lock retention mode on upload or copy: GOVERNANCE or COMPLIANCE |
| `--lock-retain-until` | — | Object Lock retention expiration timestamp in RFC3339 format (UTC) |
| `--metadata` | — | Set user metadata on upload or copy (k=v, repeatable) |
| `--metadata-directive` | — | Metadata behavior on S3-to-S3 copy: COPY or REPLACE |
| `--no-guess-mime-type` | `false` | Disable extension-based Content-Type auto-detection on local uploads |
| `--part-number` | `0` | Download a specific 1-based part of a multipart object (1-10000) |
| `--range` | — | Download a byte range (e.g. bytes=0-1023, bytes=100-, bytes=-512) |
| `-r`, `--recursive` | `false` | Recursively copy directories or S3 prefixes |
| `--sse` | — | Server-side encryption algorithm on upload or copy (AES256) |
| `--sse-c-copy-source-key` | — | Base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source (prefer --sse-c-copy-source-key-file) |
| `--sse-c-copy-source-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source |
| `--sse-c-key` | — | Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure) |
| `--sse-c-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C |
| `--tags` | — | Attach S3 object tags on upload or copy (k1=v1[,k2=v2], repeatable) |
| `--verify-checksum` | `false` | Request and verify stored S3 object checksums on download |
| `--version-id` | — | Download or copy a specific S3 object version ID |
| `--website-redirect` | — | Set x-amz-website-redirect-location on upload or copy (must start with /, http://, or https://) |

</details>

<details>
<summary>Flags for snowy s3 lock get</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version-id` | — | Inspect lock status for a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 lock set-legal-hold</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--status` | — | Legal hold status: ON or OFF |
| `--version-id` | — | Target a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 lock set-retention</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--bypass-governance` | `false` | Bypass GOVERNANCE retention restrictions (admin/owner only) |
| `--clear` | `false` | Clear active GOVERNANCE retention (requires --bypass-governance) |
| `--mode` | — | Retention mode: GOVERNANCE or COMPLIANCE |
| `--retain-until` | — | Retention expiration timestamp in RFC3339 format (UTC) |
| `--version-id` | — | Target a specific object version ID |
| `-y`, `--yes` | `false` | Confirm irreversible COMPLIANCE retention without interactive prompt |

</details>

<details>
<summary>Flags for snowy s3 ls</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--limit` | `0` | Maximum number of items to return (0 for unlimited) |
| `-r`, `--recursive` | `false` | List objects recursively without '/' delimiter |
| `--start-after` | — | Start listing objects lexicographically after this key |
| `--summarize` | `false` | Display total objects and total size summary |
| `--versions` | `false` | List all object versions and delete markers |

</details>

<details>
<summary>Flags for snowy s3 mb</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--object-lock` | `false` | Enable S3 Object Lock on the new bucket |
| `--type` | — | Bucket storage type: cas, filetree, or memory |

</details>

<details>
<summary>Flags for snowy s3 multipart abort</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--all` | `false` | Abort all in-progress multipart uploads under bucket or prefix |
| `--upload-id` | — | Multipart upload ID to abort |
| `-y`, `--yes` | `false` | Confirm aborting uploads without interactive prompt |

</details>

<details>
<summary>Flags for snowy s3 multipart parts</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--upload-id` | — | Multipart upload ID |

</details>

<details>
<summary>Flags for snowy s3 mv</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cache-control` | — | Set Cache-Control header on upload or copy |
| `--checksum-algorithm` | — | Compute and persist an S3 checksum on upload or copy (CRC32, CRC32C, SHA1, SHA256, CRC64NVME) |
| `--concurrency` | `4` | Maximum concurrent part uploads or recursive transfers (1-64) |
| `--content-disposition` | — | Set Content-Disposition header on upload or copy |
| `--content-encoding` | — | Set Content-Encoding header on upload or copy |
| `--content-language` | — | Set Content-Language header on upload or copy |
| `--content-type` | — | Set Content-Type header on upload or copy (disables extension MIME auto-detection) |
| `--dry-run` | `false` | Preview transfers without modifying source or destination |
| `--exclude` | — | Exclude relative paths matching glob pattern on recursive transfers (repeatable) |
| `--expires` | — | Set Expires header on upload or copy (RFC3339 or HTTP-date) |
| `--if-match` | — | Require matching ETag precondition on download, upload, or copy |
| `--if-none-match` | — | Require non-matching ETag precondition (or '*') on download, upload, or copy |
| `--include` | — | Only include relative paths matching glob pattern on recursive transfers (repeatable) |
| `--lock-legal-hold` | — | Object Lock legal hold status on upload or copy: ON or OFF |
| `--lock-mode` | — | Object Lock retention mode on upload or copy: GOVERNANCE or COMPLIANCE |
| `--lock-retain-until` | — | Object Lock retention expiration timestamp in RFC3339 format (UTC) |
| `--metadata` | — | Set user metadata on upload or copy (k=v, repeatable) |
| `--metadata-directive` | — | Metadata behavior on S3-to-S3 copy: COPY or REPLACE |
| `--no-guess-mime-type` | `false` | Disable extension-based Content-Type auto-detection on local uploads |
| `-r`, `--recursive` | `false` | Recursively move directories or S3 prefixes |
| `--sse` | — | Server-side encryption algorithm on upload or copy (AES256) |
| `--sse-c-copy-source-key` | — | Base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source (prefer --sse-c-copy-source-key-file) |
| `--sse-c-copy-source-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source |
| `--sse-c-key` | — | Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure) |
| `--sse-c-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C |
| `--tags` | — | Attach S3 object tags on upload or copy (k1=v1[,k2=v2], repeatable) |
| `--version-id` | — | Download or copy a specific S3 object version ID |
| `--website-redirect` | — | Set x-amz-website-redirect-location on upload or copy (must start with /, http://, or https://) |

</details>

<details>
<summary>Flags for snowy s3 presign</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--content-type` | — | Require a specific Content-Type header (PUT only) |
| `--method` | `GET` | HTTP method to sign: GET, PUT, HEAD, or DELETE |
| `--response-cache-control` | — | Override response Cache-Control header (GET or HEAD) |
| `--response-content-disposition` | — | Override response Content-Disposition header (GET or HEAD) |
| `--response-content-type` | — | Override response Content-Type header (GET or HEAD) |
| `--ttl` | `15m` | Presigned URL lifetime (e.g. 15m, 1h, 7d) |
| `--version-id` | — | Target a specific object version ID (GET, HEAD, or DELETE) |

</details>

<details>
<summary>Flags for snowy s3 rb</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--force` | `false` | Delete all objects, versions, delete markers, and multipart uploads before removing bucket |
| `-y`, `--yes` | `false` | Confirm bucket deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy s3 rm</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--all-versions` | `false` | Permanently delete all object versions and delete markers |
| `--bypass-governance` | `false` | Bypass active GOVERNANCE Object Lock retention (admin/owner only) |
| `--dry-run` | `false` | Preview matching deletions without deleting any objects |
| `--exclude` | — | Exclude keys matching glob pattern (repeatable, requires -r or --all-versions) |
| `--include` | — | Include only keys matching glob pattern (repeatable, requires -r or --all-versions) |
| `-r`, `--recursive` | `false` | Recursively delete all objects under prefix |
| `--version-id` | — | Permanently delete a specific object version or delete marker |
| `-y`, `--yes` | `false` | Confirm destructive deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy s3 stat</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--part-number` | `0` | Inspect metadata and size of a specific multipart part (1-10000) |
| `--sse-c-key` | — | Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure) |
| `--sse-c-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C |
| `--version-id` | — | Inspect a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 sync</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--cache-control` | — | Set Cache-Control header on upload or copy |
| `--checksum-algorithm` | — | Compute and persist an S3 checksum on upload or copy (CRC32, CRC32C, SHA1, SHA256, CRC64NVME) |
| `--concurrency` | `4` | Maximum concurrent transfers (1-64) |
| `--content-disposition` | — | Set Content-Disposition header on upload or copy |
| `--content-encoding` | — | Set Content-Encoding header on upload or copy |
| `--content-language` | — | Set Content-Language header on upload or copy |
| `--content-type` | — | Set Content-Type header on upload or copy (disables extension MIME auto-detection) |
| `--delete` | `false` | Delete destination files or objects not present in the source |
| `--dry-run` | `false` | Preview sync operations without modifying the destination |
| `--exclude` | — | Exclude relative paths matching glob pattern (repeatable) |
| `--expires` | — | Set Expires header on upload or copy (RFC3339 or HTTP-date) |
| `--include` | — | Only include relative paths matching glob pattern (repeatable) |
| `--lock-legal-hold` | — | Object Lock legal hold status on upload or copy: ON or OFF |
| `--lock-mode` | — | Object Lock retention mode on upload or copy: GOVERNANCE or COMPLIANCE |
| `--lock-retain-until` | — | Object Lock retention expiration timestamp in RFC3339 format (UTC) |
| `--metadata` | — | Set user metadata on upload or copy (k=v, repeatable) |
| `--metadata-directive` | — | Metadata behavior on S3-to-S3 copy: COPY or REPLACE |
| `--no-guess-mime-type` | `false` | Disable extension-based Content-Type auto-detection on local uploads |
| `--size-only` | `false` | Compare entries by byte size only, ignoring modification times |
| `--sse` | — | Server-side encryption algorithm on upload or copy (AES256) |
| `--sse-c-copy-source-key` | — | Base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source (prefer --sse-c-copy-source-key-file) |
| `--sse-c-copy-source-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for decrypting an SSE-C copy source |
| `--sse-c-key` | — | Base64-encoded 32-byte AES-256 customer key for SSE-C (prefer --sse-c-key-file to avoid process-list exposure) |
| `--sse-c-key-file` | — | Path to file containing 32 raw bytes or base64-encoded 32-byte AES-256 customer key for SSE-C |
| `--tags` | — | Attach S3 object tags on upload or copy (k1=v1[,k2=v2], repeatable) |
| `--website-redirect` | — | Set x-amz-website-redirect-location on upload or copy (must start with /, http://, or https://) |
| `-y`, `--yes` | `false` | Confirm --delete removals without interactive prompt |

</details>

<details>
<summary>Flags for snowy s3 tag add</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version-id` | — | Target a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 tag get</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version-id` | — | Target a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 tag rm</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version-id` | — | Target a specific object version ID |
| `-y`, `--yes` | `false` | Confirm tag deletion without interactive prompt |

</details>

<details>
<summary>Flags for snowy s3 tag set</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version-id` | — | Target a specific object version ID |

</details>

<details>
<summary>Flags for snowy s3 tag unset</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--version-id` | — | Target a specific object version ID |

</details>

### Utilities and shell completions

Generate dynamic shell completion scripts (see [Installation](../../installation/#shell-completions)) and print binary build metadata.

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `snowy completion <bash\|zsh\|fish\|powershell>` | — | Generate or install shell completions |
| `snowy completion install [bash\|zsh\|fish\|powershell]` | — | Install completions into your shell configuration |
| `snowy completion uninstall [bash\|zsh\|fish\|powershell]` | — | Remove installed completions from shell configuration |
| `snowy version` | — | Print version, commit, and build date |

<details>
<summary>Flags for snowy completion</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--no-descriptions` | `false` | Disable completion descriptions |

</details>

<details>
<summary>Flags for snowy completion install</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dry-run` | `false` | Preview planned changes without modifying files |
| `-f`, `--file` | — | Custom shell configuration or completion file path |
| `--no-descriptions` | `false` | Disable completion descriptions |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |

</details>

<details>
<summary>Flags for snowy completion uninstall</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dry-run` | `false` | Preview planned removal without modifying files |
| `-f`, `--file` | — | Custom shell configuration or completion file path |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |

</details>

<details>
<summary>Flags for snowy version</summary>

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-o`, `--output` | — | Output format: table, json, or yaml (SNOWY_OUTPUT) |
| `-q`, `--quiet` | `false` | Suppress non-essential output (SNOWY_QUIET) |

</details>
<!-- END GENERATED: cli-commands -->

---

## Common examples

### Browser login and direct credentials

- **Default browser flow:** Running `snowy login` without `--username` or `--password` starts a device challenge, prints the URL and 8-character code to standard error so stdout stays clean for JSON or quiet output, opens your browser on local desktops, and polls until approved.
- **Reusing valid tokens:** If the profile already holds a valid token for the same `--addr`, `snowy login` exits 0 without opening a browser—making `TOKEN=$(snowy login -q)` idempotent. Pass `--force` to mint a fresh token anyway.
- **SSH, containers, and scripts:** Pass `--no-browser` to print the verification URL without launching a browser; SSH sessions skip auto-launching automatically. Bare non-TTY runs without `--no-browser` or credentials fail fast with exit code 2. Pass `--username` and `--password` for direct password login in CI or with private self-signed CAs.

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

### Inspecting caller capabilities and bucket access

- `snowy whoami` displays the authenticated principal, active token name and expiry, profile, and server address in table mode, prints the bare username under `-q`, and emits the full `user`, `auth`, `capabilities`, and `server` envelope under `-o json` or `-o yaml`.
- `snowy bucket get <bucket>` displays your effective role and data permissions alongside bucket metadata, and structured `-o json` or `-o yaml` output for both `bucket get` and `bucket list` includes `caller_access`.

### S3 client examples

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
