---
title: Installation
weight: 1
---

SnowyS3 bundles both the S3 server and the management CLI into a single static binary, `snowy`, with no external runtime dependencies.

The fastest way to install the latest release is with [mise](https://mise.jdx.dev/):

```sh
mise use -g "github:bgalush/snowys3[bin=snowy]@latest"
```

Or pin it in `~/.config/mise/config.toml`:

```toml
[tools]
"github:bgalush/snowys3[bin=snowy]" = "latest"
```

Verify your installation:

```sh
snowy --version
```

---

## Prebuilt binaries and Linux packages

Download archives for Linux, macOS, and Windows on amd64 and arm64, or native `.deb`, `.rpm`, `.apk`, and Arch packages, from [GitHub Releases](https://github.com/bgalush/snowys3/releases). Every release includes SHA-256 checksums and Sigstore build provenance attestations.

Linux packages install the binary, a hardened systemd unit, a mode-0640 environment file, and Bash, Zsh, and Fish shell completions:

```text
/usr/bin/snowy
/etc/systemd/system/snowy.service
/etc/snowy/snowy.env
```

---

## Docker

Multi-architecture distroless images for `linux/amd64` and `linux/arm64` are published to GitHub Container Registry:

```sh
# Persistent server with a mounted volume (defaults to: serve --data-dir /data)
docker run --rm -p 9000:9000 -v snowy-data:/data ghcr.io/bgalush/snowys3:latest

# Ephemeral dev mode (no configuration required)
docker run --rm -p 9000:9000 ghcr.io/bgalush/snowys3:latest serve --dev
```

---

## Build from source

Compiling SnowyS3 requires Go 1.27 or newer:

```sh
CGO_ENABLED=0 go build -o target/snowy ./cmd/snowy
```

---

## Shell completions

Configure tab completion automatically for your active shell—or pass `bash`, `zsh`, `fish`, or `powershell` explicitly. Native Linux packages already install system-wide completions automatically:

```sh
# Preview planned changes without modifying files
snowy completion install --dry-run

# Install completions for your active shell
snowy completion install

# Remove SnowyS3's managed completion block or fish completion file
snowy completion uninstall
```

Default installation targets:

- **Bash:** `~/.bashrc` on Linux and Git Bash; `~/.bash_profile` on macOS, or `~/.bashrc` when sourced from `~/.bash_profile`.
- **Zsh:** `$ZDOTDIR/.zshrc` when `ZDOTDIR` is set, otherwise `~/.zshrc`—initializing `compinit` only if not already loaded.
- **Fish:** `$XDG_CONFIG_HOME/fish/completions/snowy.fish`, defaulting to `~/.config/fish/completions/snowy.fish`, autoloaded lazily without editing `config.fish`.
- **PowerShell:** `Documents\PowerShell\Microsoft.PowerShell_profile.ps1` (or `WindowsPowerShell` for PowerShell 5.1) on Windows, and `$XDG_CONFIG_HOME/powershell/Microsoft.PowerShell_profile.ps1` on macOS and Linux.

Pass `--file` to target a custom profile path or `--no-descriptions` to omit candidate descriptions. For manual or declarative environments such as Nix or Home Manager, print and source the raw completion script directly:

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

Dynamic completion covers local profiles, buckets, grant users, key `--grants` (filtered to your effective bucket permissions unless an admin targets another principal with `--user`), vector indexes and keys, users, keys, tokens, webhooks, backups, enum flags, directory and file flags, S3 version IDs, and `s3://` paths—with candidate descriptions and a 1-second bounded timeout so an unreachable server never stalls your prompt.

---

## Next steps

- Follow [Getting Started](../getting-started/) to launch a local dev server and upload your first object.
- Manage multiple servers and credentials with [Profiles](../guides/profiles/).
- Configure systemd, Docker, or a reverse proxy in [Deployment](../operations/deployment/).
