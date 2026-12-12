# Proposal

## Why

Clients—including the CLI today and a future `/snowy` Management UI—cannot reliably determine what a signed-in principal is permitted to do without guessing or triggering `403`/`422` errors. Non-owner collaborators cannot inspect their own `bucket_grants` (`GET /buckets/{bucket}/grants` is owner/admin/auditor-only), auditors cannot tell which buckets grant them explicit data access from `GET /buckets`, and `GET /snowy/api/v1/whoami` exposes only a bare `User` record with no server-policy or capability context (such as `--allow-member-bucket-create`, `--default-block-public-access`, or persistent `--master-key` availability).

Rather than introducing Kubernetes-style `api-resources` or N+1 `can-i` RPCs—which fit opaque, extensible RBAC poorly suited to SnowyS3's flat three-role model—embedding computed capabilities directly into the two endpoints clients already fetch (`/whoami` and `/buckets*`) gives a single backend source of truth with zero extra round trips.

## What Changes

- **BREAKING** Restructure `GET /snowy/api/v1/whoami` from a flat `User` object into a structured `{user, auth, capabilities, server}` envelope:
  - `user`: existing `User` schema (`$ref: "#/components/schemas/User"`).
  - `auth`: active authentication metadata (`{type: "bearer", token: <APIToken>}` omitting secrets/hashes; future-proofed for `type: "session"` without `token`).
  - `capabilities`: caller-scoped global Control-Plane booleans computed directly from existing `models.*` policies and server flags (`buckets_create`, `users_list`, `users_manage`, `keys_list_all`, `keys_manage_own`, `keys_manage_all`, `tokens_manage_own`, `tokens_manage_all`, `webhooks_view`, `webhooks_manage`, `webhooks_deliveries`, `backups_manage`, `encryption_rotate`, `metrics_view`).
  - `server`: non-secret operational defaults and feature availability (`default_bucket_type`, `default_bucket_max_bytes`, `default_bucket_max_objects`, `default_block_public_access`, `encryption_available`, `dev_mode`).
- Add a `caller_access` object to every Control-Plane `Bucket` response (`GET /buckets`, `GET /buckets/{bucket}`, `POST /buckets`, `PATCH /buckets/{bucket}`) carrying the caller's effective relationship and permissions (`role`, `permissions`, `view_config`, `manage_config`, `manage_grants`, `manage_vectors`, `raise_quota`, `transfer_owner`, `scan`, `delete`), computed in a single batched grant lookup on list endpoints with zero N+1 queries.
- Update OpenAPI 3.1 schemas (`WhoamiResponse`, `WhoamiAuth`, `WhoamiCapabilities`, `WhoamiServerInfo`, `BucketCallerAccess`, and `Bucket.caller_access`) with full bidirectional test parity.
- Update the `snowy` CLI:
  - Decode `{user, auth, capabilities, server}` in `snowy whoami` (displaying active token name/expiry alongside identity, profile, and address in table output, and emitting the full envelope in `-o json|yaml`) and in `snowy login` short-circuit probing.
  - Decode and display `caller_access` in `snowy bucket get` (`YOUR_ROLE`, `YOUR_PERMISSIONS` in table output; full `caller_access` in `-o json|yaml`) and `snowy bucket list` (`-o json|yaml`).
  - Filter `snowy key create|update --grants <bucket>:<TAB>` shell completions using `caller_access.permissions` when targeting the caller's own keys, omitting buckets where the caller holds no data permissions.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `auth-principals-and-rbac`: Define caller-scoped global capability derivation (`WhoamiCapabilities`) and per-bucket `caller_access` visibility so collaborators and auditors can inspect their own effective bucket permissions without relaxing `ViewBucketGrants` or exposing other users' grants.
- `control-plane-and-observability`: Redefine `GET /snowy/api/v1/whoami` to return `{user, auth, capabilities, server}`, include `caller_access` on all Control-Plane `Bucket` payloads, and require OpenAPI 3.1 schema parity.
- `cli-and-config`: Update `snowy whoami`, `snowy login` short-circuiting, `snowy bucket get`/`list`, and dynamic `--grants` shell completions to consume and render the new `/whoami` and `caller_access` contracts.

## Impact

- **Backend**: `actions/auth.go`, `actions/buckets.go`, `handlers/sessions/sessions.go`, `internal/openapi/openapi.json` (plus any helper in `models/`).
- **CLI**: `internal/cli/cmd_auth.go`, `internal/cli/cmd_buckets.go`, `internal/cli/complete.go`.
- **Tests**: `tests/feature/auth_login_test.go`, `tests/feature/bootstrap_test.go`, `tests/feature/buckets_test.go`, `tests/feature/device_login_test.go`, `tests/feature/grants_test.go`, `tests/feature/openapi_test.go`, `tests/feature/tokens_test.go`, `internal/cli/ux_progress_hints_test.go`, `internal/cli/device_login_test.go`, `internal/cli/completions_test.go`, `tests/cli/testdata/script/*.txtar`.
- **Docs**: `site/content/docs/reference/cli.md` and `site/content/docs/guides/access-control.md` (concise updates for `whoami` and bucket access visibility).
