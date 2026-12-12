---
title: Profiles
weight: 3
---

The `snowy` CLI stores server URLs, Control-Plane Bearer tokens, S3 credentials, and custom TLS settings in named profiles so you can switch cleanly between local, staging, and production servers.

## Where profiles are stored

Profiles live in `$XDG_CONFIG_HOME/snowy/profiles.yaml`, defaulting to `~/.config/snowy/profiles.yaml`. SnowyS3 writes the file atomically with mode-0700 directory permissions and mode-0600 file permissions so credentials remain owner-readable only.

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

Each profile entry supports `addr`, `token`, `access_key_id`, `secret_access_key`, `session_token`, `ca_cert`, and `insecure`. Profile names must be lowercase slugs matching `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`.

To keep profiles in a custom location—for example in a project repository or an isolated test harness—set `SNOWY_PROFILES_FILE`:

```sh
export SNOWY_PROFILES_FILE=/path/to/profiles.yaml
```

---

## Saving credentials automatically

Most workflows populate `profiles.yaml` for you without manual editing:

- **`snowy init` and `snowy login`:** Save the server address and newly minted Control-Plane Bearer token into the profile specified by `--profile` or `SNOWY_PROFILE`. When neither is set, they update the currently active profile and fall back to `default` only when no profile is active. Pass `--no-save` to authenticate without touching `profiles.yaml`. One-off `--ca-cert` or `--insecure` flags are only written to the profile when `--save-tls` is passed.
- **`snowy key create <name> --save`:** Mints an S3 SigV4 access key pair and saves `access_key_id` and `secret_access_key` into the active profile.
- **`snowy logout`:** Revokes the active Bearer token on the server and clears `token` from the profile.

```sh
# Log in to production and persist a custom CA certificate
snowy login --addr https://s3.example.com --profile prod --ca-cert ./ca.pem --save-tls

# Mint an S3 key and store it in the active profile
snowy key create laptop --save
```

---

## Managing profiles

Use `snowy profile` commands to inspect, switch, create, update, or remove profiles:

```sh
# List all configured profiles and show which one is active
snowy profile list
snowy profile current

# Inspect connection, TLS, and redacted credential status for a profile
snowy profile get
snowy profile get prod

# Switch the active profile
snowy profile use dev

# Create a new profile and activate it immediately
snowy profile create staging \
  --addr https://staging.s3.example.com \
  --ca-cert /etc/ssl/certs/staging-ca.pem \
  --use

# Update fields or unset individual fields on an existing profile
snowy profile update staging --access-key SNOWY... --secret-key ...
snowy profile update staging --clear-ca-cert --insecure=false

# Delete a profile (also clears active_profile if it was active)
snowy profile delete staging -y
```

- `snowy profile create` exits with code 5 if the profile already exists, and sets the new profile active automatically when `--use` is passed or when no active profile is currently set.
- `snowy profile update` exits with code 4 if the profile does not exist and supports `--clear-addr`, `--clear-token`, `--clear-access-key`, `--clear-secret-key`, `--clear-session-token`, and `--clear-ca-cert` to unset individual fields.

---

## Exporting credentials for external tools

Use `snowy profile env` to print POSIX-safe `export` statements for the active profile or a named profile. Pass `--format aws` to export standard AWS environment variables for tools such as `aws`, `rclone`, or `restic`:

```sh
# Export SNOWY_* variables for scripts (default format)
eval "$(snowy profile env prod)"

# Export AWS_ENDPOINT_URL, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and AWS_SESSION_TOKEN
eval "$(snowy profile env prod --format aws)"
aws s3 ls

# Emit structured JSON instead of shell exports
snowy profile env prod --format aws -o json
```

{{< callout type="warning" >}}
`snowy profile env` prints raw secrets from the selected profile. Avoid logging its output or committing it to version control.
{{< /callout >}}

---

## Settings precedence and bypassing profiles

Control-Plane commands resolve settings in strict order:

1. Explicit CLI flags, such as `--addr`, `--token`, `--profile`, and TLS or output flags
2. `SNOWY_*` environment variables, such as `SNOWY_ADDR`, `SNOWY_TOKEN`, and `SNOWY_PROFILE`
3. Selected or active profile in `profiles.yaml`

See [Configuration](../../reference/configuration/) for the full list of client environment variables.

For `snowy s3`, S3 credentials follow the same hierarchy—explicit credential flags, then `SNOWY_*` credential variables, then the selected or active profile—falling back to ambient `AWS_*` credential variables only when none of those supplied a key pair. `snowy s3` never reads `~/.aws/credentials`, `~/.aws/config`, or cloud instance metadata.

To ignore the active profile completely in scripts or CI—ensuring commands rely solely on flags and environment variables—pass an empty profile name:

```sh
SNOWY_ADDR=https://s3.example.com \
SNOWY_TOKEN="$CI_TOKEN" \
snowy bucket list --profile ""
```
