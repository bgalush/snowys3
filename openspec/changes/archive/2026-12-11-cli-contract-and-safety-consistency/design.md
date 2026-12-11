# Design

## Context

See `proposal.md` for motivation and scope. SnowyS3 is at v0.10.0, making this the last pre-1.0 window to align CLI command grammar, JSON/YAML/quiet output contracts, and Control-Plane key symmetry without accumulating permanent backwards-compatibility shims.

## Goals / Non-Goals

**Goals:**
- Eliminate every silent data-loss, security, or configuration footgun discovered in the audit (`--no-save`, PAB partial reset, `bucket lock enable` default-retention wipe, `AWS_*` profile hijack, TTY ANSI passthrough, `--otel-headers-file` gap, `restore` stdout-audit summary drop).
- Establish one uniform pre-v1.0 contract for resource grammar (`bucket scan run|status`, `bucket vector`, `--clear-*`), destructive `-y` guardrails, `-q/--quiet`, `table`/`json`/`yaml` outputs, and structured stderr errors.
- Lock in regression prevention via automated CLI contract tests covering all 71 `serve` flags, every leaf command's `-q`/`-o json|yaml` behavior, host flag boundaries, and exit codes.

**Non-Goals:**
- Shell completions overhaul, Cobra command/flag grouping, and TTY progress indicators (owned by Phase 2: `cli-completions-help-and-ux`).
- New S3 data-plane commands or Control-Plane endpoints beyond key lookup/scoping parity (owned by Phase 3: `cli-s3-and-api-parity`).
- Collapsing `--enabled`/`--disabled` pairs or splitting `encryption rotate` into separate subcommands (explicitly excluded during review).

## Decisions

1. **Read-Modify-Write for partial `bucket public-access-block set`:**
   - *Choice:* When `--all` is not passed and fewer than all 4 boolean flags are changed, fetch `GET /snowy/api/v1/buckets/{bucket}/public-access-block` first (treating 404/unset as all `false`), apply changed flags, and `PUT`.
   - *Alternative considered:* Require all 4 flags or `--all`. Rejected because single-flag toggles (`--block-public-policy=false`) are a common operator workflow and should never silently disable the other three protections.

2. **Safe `bucket lock enable` + explicit `bucket lock clear-default`:**
   - *Choice:* `bucket lock enable` checks current lock status via `GET /lock` first (or sends current `default_retention` if already enabled) so re-running `enable` is idempotent and never wipes an existing default retention. `bucket lock clear-default <bucket>` explicitly sends `{"enabled": true}` with nil `default_retention` to clear it.

3. **S3 credential precedence (`flags > SNOWY_* > profile > AWS_*`):**
   - *Choice:* Split `overlayS3Env` in `internal/cli/s3_client.go` into `overlaySnowyS3Env` (applied after profile load, overriding profile) and `overlayAWSS3EnvFallback` (applied only to fields still empty after flags, `SNOWY_*`, and profile).
   - *Rationale:* Prevents ambient AWS shell credentials from hijacking explicit `--profile prod` invocations while preserving drop-in `AWS_*` compatibility when no SnowyS3 profile is configured.

4. **Uniform JSON & YAML serialization:**
   - *Choice:* Add explicit `yaml:` tags matching `json:` tags on `internal/restore.Summary` and `internal/lifecycle` structs, and align `storage.CORSRule` JSON/YAML tags (checking OpenAPI/S3 adapter boundaries so S3 XML serialization stays untouched).
   - *Delete envelopes:* Standardize every `delete`/`rm` command on `{"deleted": true, ...}` with explicit resource identifier field(s) (e.g., `bucket`, `user`, `key`, `token`, `name`, `count`, `items`) so `"deleted"` is always a boolean.
   - *Login envelope:* Always emit `{status, user, profile, addr}` with `status: "logged_in" | "already_logged_in"` and optional `token`/`token_info` on fresh login.
   - *Error envelopes:* Generalize `writeErrorOutput` to honor both `-o json` and `-o yaml` (adding `yaml:` tags to `jsonErrorEnvelope`), remove duplicate flattened validation maps from `error.message` when `error.errors` is populated, and include `run_id` / `s3_code` in `error.details`. For logical failures (`webhook test`, `bucket scan` failed run), attach the failed payload under `error.details` in structured output modes instead of emitting two competing JSON documents across stdout and stderr.

5. **Control-Plane `keys` parity with `tokens`:**
   - *Choice:* Update `actions/keys.go` and `handlers/keys/keys.go` to mirror `actions/tokens.go`: `ListKeysPage` defaults to caller's own keys unless `?user=<username>` or `?all=true` (admin/auditor) is passed; `GetKey`/`UpdateKey`/`DeleteKey` resolve by `access_key_id` first and fall back to `(targetUser.ID, name)` honoring `?user=`; serialize owner `username` alongside `user_id` on key API responses (updating OpenAPI spec/tests accordingly).

6. **Client config resolution without shadowing `-o/--output`:**
   - *Choice:* Extend `ResolveClientConfig` with an optional `extraOutputFormats ...OutputFormat` parameter so `bucket lifecycle get` reuses `bucket`'s persistent `-o/--output` flag and `FlagSet.Changed` semantics while accepting `xml`.
   - *Choice:* Split `bindClientFlags` into `bindConnectionAndOutputFlags` + `bindTokenFlag` so `init` and `login` never register or forward `--token`.

7. **Unconditional data-cell sanitization in `WriteTable`:**
   - *Choice:* Always run control-character/ANSI stripping on cell values inside `WriteTable` regardless of `SupportsColor` (since no CLI command emits intentional ANSI escapes in table cells), preventing terminal escape injection from untrusted remote strings (webhook URLs, remote error strings, object keys).

## Risks / Trade-offs

- **[Risk] Pre-1.0 breaking CLI changes (`bucket scan run`, `bucket vector`, `--clear-*`, JSON delete/login envelopes, `key list` default scoping, `-y` on `bucket vector delete` / `s3 tag rm`) break existing tests and scripts** → Update all internal/CLI/feature tests, OpenSpec specs, and `site/content/docs/` in the same PR; retain `vectors` alias on `bucket vector` for ergonomics.
- **[Risk] Changing `storage.CORSRule` JSON tags from PascalCase to `snake_case` could break existing Control-Plane CORS callers** → Verify whether `bucket create --cors` / `PUT /buckets/{b}` tests expect PascalCase or `snake_case` (and support case-insensitive or canonical `snake_case` consistently across Control-Plane JSON & YAML while keeping S3 XML untouched).
- **[Risk] Adding read-modify-write GET before PUT on `bucket public-access-block set` introduces a minor race under concurrent updates** → Acceptable for infrequent admin configuration mutations; full `--all` still performs a single PUT without an extra GET.
