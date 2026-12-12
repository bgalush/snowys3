# Design: Control-Plane Capabilities and Bucket Caller Access

## Context

See [proposal.md](./proposal.md) for motivation and scope.

SnowyS3's Control-Plane authorization lives across three small, deterministic places:
- Principal and credential policies in `models/policies.go` and `models/policies_buckets.go` (`admin`, `member`, `auditor` + `bucket.OwnerID` + `AllowMemberBucketCreate`).
- Bucket data and vector permissions in `internal/s3auth/auth.go` (`EffectiveOwnerPermissions`, combining role, `bucket.OwnerID`, and `bucket_grants` rows).
- Server runtime policy flags in `services.Services` (`Security.AllowMemberBucketCreate`, `Security.DefaultBlockPublicAccess`, `HasPersistentSecretKey`, `Storage.DefaultBucketType`, `Storage.DefaultBucketMaxBytes`, `Storage.DefaultBucketMaxObjects`, `Telemetry.MetricsPublic`, `Dev`).

Currently:
- `GET /snowy/api/v1/whoami` (`handlers/sessions/sessions.go`) serializes `r.User[models.User]()` directly.
- `actions.Bucket` (`actions/buckets.go`) omits caller-specific effective permissions; `filterVisibleBuckets` loads `bucket_grants` for `RoleMember` only and discards the permission slices after checking existence.
- `internal/cli/cmd_auth.go` decodes `/whoami` into `apiUser` for both `snowy whoami` and `snowy login` short-circuit probing.
- `internal/cli/complete.go` (`completeKeyGrants`) suggests all five grant verbs (`read`, `write`, `delete`, `list`, `manage`) regardless of the caller's actual bucket permissions.

## Goals / Non-Goals

**Goals:**
- Provide a single backend source of truth for global caller capabilities, active auth metadata, server defaults, and per-bucket `caller_access` so CLI and future UI clients never duplicate RBAC logic or probe endpoints with `403`s.
- Compute `caller_access` on paginated `GET /buckets` without introducing N+1 SQLite queries.
- Reuse existing OpenAPI schemas (`User`, `APIToken`) cleanly inside the new `WhoamiResponse` envelope.
- Preserve existing `snowy login` short-circuit behavior and output shape while enriching `snowy whoami`, `snowy bucket get`, and `snowy key create|update --grants` completions.

**Non-Goals:**
- Kubernetes-style `api-resources` or generic `can-i <verb> <resource>` endpoints.
- Relaxing `GET /snowy/api/v1/buckets/{bucket}/grants` visibility for non-owner collaborators.
- Adding browser cookie authentication to `/snowy/api/v1/*` (future Web UI work; `auth.type` simply leaves room for `"session"`).
- Implementing an S3 credential prefix-grant simulator.

## Decisions

### 1. Structured `{user, auth, capabilities, server}` Envelope on `GET /snowy/api/v1/whoami`

- **Choice:** Replace the flat `models.User` JSON response on `GET /snowy/api/v1/whoami` with `actions.WhoamiResponse`:
  ```go
  type WhoamiAuth struct {
      Type  string           `json:"type"`
      Token *models.APIToken `json:"token,omitempty"`
  }

  type WhoamiCapabilities struct {
      BucketsCreate      bool `json:"buckets_create"`
      UsersList          bool `json:"users_list"`
      UsersManage        bool `json:"users_manage"`
      KeysListAll        bool `json:"keys_list_all"`
      KeysManageOwn      bool `json:"keys_manage_own"`
      KeysManageAll      bool `json:"keys_manage_all"`
      TokensManageOwn    bool `json:"tokens_manage_own"`
      TokensManageAll    bool `json:"tokens_manage_all"`
      WebhooksView       bool `json:"webhooks_view"`
      WebhooksManage     bool `json:"webhooks_manage"`
      WebhooksDeliveries bool `json:"webhooks_deliveries"`
      BackupsManage      bool `json:"backups_manage"`
      EncryptionRotate   bool `json:"encryption_rotate"`
      MetricsView        bool `json:"metrics_view"`
  }

  type WhoamiServerInfo struct {
      DefaultBucketType        storage.StorageType `json:"default_bucket_type"`
      DefaultBucketMaxBytes    int64               `json:"default_bucket_max_bytes"`
      DefaultBucketMaxObjects  int64               `json:"default_bucket_max_objects"`
      DefaultBlockPublicAccess bool                `json:"default_block_public_access"`
      EncryptionAvailable      bool                `json:"encryption_available"`
      DevMode                  bool                `json:"dev_mode"`
  }

  type WhoamiResponse struct {
      User         models.User        `json:"user"`
      Auth         WhoamiAuth         `json:"auth"`
      Capabilities WhoamiCapabilities `json:"capabilities"`
      Server       WhoamiServerInfo   `json:"server"`
  }
  ```
- **Auth metadata resolution:** Add `actions.GetWhoami(ctx context.Context, rawBearerToken string) (WhoamiResponse, error)` called by `handlers/sessions.Show(r)` with `r.BearerToken()`. When `rawBearerToken` parses via `ParseBearerToken`, look up the `models.APIToken` row read-only by `token_id` (matching `user_id == currentUser.ID`, no `last_used_at` write) and populate `auth = {type: "bearer", token: &tok}` (`models.APIToken` already omits `ID` and `TokenHash` via `json:"-"`). If `rawBearerToken` is empty (future cookie session or direct unit test), emit `auth = {type: "session"}` with `token` omitted.
- **Authorization vs. feature readiness separation:** `capabilities.encryption_rotate` reflects RBAC (`user.Role == models.RoleAdmin`), while `server.encryption_available` reflects whether a persistent `--master-key` is active (`svc.HasPersistentSecretKey`). `capabilities.buckets_create` evaluates `models.CreateBucket(svc.Security.AllowMemberBucketCreate)`, and `capabilities.metrics_view` is `true` for `admin`, `auditor`, or `svc.Telemetry.MetricsPublic`. All remaining capability booleans derive from the same role rules as `models/policies.go` and `actions/`.
- **Alternative considered:** Flattening `capabilities` and `server` alongside `models.User` fields for backward compatibility. Rejected because SnowyS3 is pre-release and the structured envelope matches `POST /login` / `POST /auth/device/token`, reuses `$ref: "#/components/schemas/User"` cleanly in OpenAPI without `allOf`, and separates database columns from computed session state.

### 2. Single-Query Batched `caller_access` on `actions.Bucket`

- **Choice:** Add `CallerAccess BucketCallerAccess` (`json:"caller_access"`) to `actions.Bucket`:
  ```go
  type BucketCallerAccess struct {
      Role          string                   `json:"role"` // "admin" | "owner" | "collaborator" | "auditor"
      Permissions   []models.GrantPermission `json:"permissions"`
      ViewConfig    bool                     `json:"view_config"`
      ManageConfig  bool                     `json:"manage_config"`
      ManageGrants  bool                     `json:"manage_grants"`
      ManageVectors bool                     `json:"manage_vectors"`
      RaiseQuota    bool                     `json:"raise_quota"`
      TransferOwner bool                     `json:"transfer_owner"`
      Scan          bool                     `json:"scan"`
      Delete        bool                     `json:"delete"`
  }
  ```
- **Derivation rules:**
  - `RoleAdmin`: `role="admin"`, `permissions=models.AllGrantPermissions()`, all booleans `true`.
  - `RoleMember` owning bucket (`b.OwnerID != nil && *b.OwnerID == user.ID`): `role="owner"`, `permissions=models.AllGrantPermissions()`, `raise_quota=false`, `transfer_owner=false`, all other booleans `true`.
  - `RoleMember` non-owner: `role="collaborator"`, `permissions=canonicalPerms(grantMap[b.ID])`, `manage_vectors=has(PermManage)`, all other booleans `false`.
  - `RoleAuditor`: `role="auditor"`, `permissions=canonicalPerms(grantMap[b.ID])`, `view_config=true`, all mutation booleans `false` (matching `models/policies_buckets.go`, where `RoleAuditor` is denied mutations even if listed as `OwnerID`).
  - `canonicalPerms` iterates `models.AllGrantPermissions()` (`read`, `write`, `delete`, `list`, `manage`) and always allocates a non-nil slice (`[]` in JSON, never `null`).
- **Query efficiency:** Replace `filterVisibleBuckets`'s `grantedIDs map[int64]bool` with `loadUserBucketGrantMap(ctx, user)` returning `map[int64]map[models.GrantPermission]bool` in one `SELECT ... FROM bucket_grants WHERE user_id = ?` query for `RoleMember` and `RoleAuditor` (zero queries for `RoleAdmin`). Reuse that map for both visibility filtering and `bucketToView` across `ListBuckets` and `ListBucketsPage`. On single-bucket paths (`GetBucket`, `CreateBucket`, `UpdateBucket`), compute `callerAccess` for that single bucket (zero grant query for `admin` or owning `member`, single indexed `(bucket_id, user_id)` lookup for non-owner `member` or `auditor`).
- **Field naming alternative considered:** Naming the field `access`. Rejected because `actions.Bucket` already has `anonymous_access` and CLI tables already use `ACCESS` for `anonymous_access`; `caller_access` eliminates ambiguity.

### 3. CLI Decoding, Rendering, and Permission-Filtered `--grants` Completions

- **Choice:**
  - Introduce `apiWhoamiResponse` (embedding/referencing `apiUser`, `apiWhoamiAuth`, `apiWhoamiCapabilities`, `apiWhoamiServerInfo`) in `internal/cli/cmd_auth.go`.
  - `snowy whoami` decodes `apiWhoamiResponse`; `-o json|yaml` prints the full envelope; `-q` prints `whoami.User.Username`; default `table` prints existing user detail rows plus `TOKEN` (token name or token ID when unnamed, `-` if absent), `TOKEN_EXPIRES` (`FormatTimestamp`, emitting `-` when non-expiring), `PROFILE`, and `ADDR`.
  - `snowy login` short-circuit (`tryShortCircuitBrowserLogin`) decodes `apiWhoamiResponse` and passes `whoami.User` into `renderAlreadyLoggedIn`, preserving `login`'s existing `already_logged_in` output contract.
  - Add `CallerAccess apiBucketCallerAccess` to `apiBucket` in `internal/cli/cmd_buckets.go`. `renderBucketDetail` appends `YOUR_ROLE` and `YOUR_PERMISSIONS` (comma-joined or `-` when empty) to `snowy bucket get` table output; `-o json|yaml` includes `caller_access`.
  - Update `completeKeyGrants` in `internal/cli/complete.go`: when `--user` is empty (creating/updating keys for the caller's own principal), omit buckets whose `caller_access.permissions` is empty and, after `<bucket>:`, complete only permissions present in that bucket's `caller_access.permissions` (for `*:` complete the union of permissions the caller holds across visible buckets, or all 5 for admins). When `--user` is explicitly specified (admin minting for another principal), keep unrestricted bucket and permission suggestions.

## Risks / Trade-offs

- **[Breaking `/snowy/api/v1/whoami` response shape breaks existing tests and CLI probes]** → Accepted explicitly for pre-release cleanliness; update all feature tests, CLI tests, script tests, and OpenAPI schema in the same change so CI validates end-to-end parity.
- **[Capability booleans drifting from actual policy functions]** → Keep capability derivation in a single shared helper in `actions/` (calling `models.CreateBucket` and matching `models/policies*.go` and `s3auth.EffectiveOwnerPermissions`) and add table-driven feature tests verifying every role/flag/grant matrix cell against live endpoint behavior.
- **[`scan` boolean on non-`filetree` buckets]** → `caller_access.scan` represents authorization (`admin` or `owner`), not backend eligibility; clients already see `storage_type` on the same `Bucket` object to determine whether scanning applies. Keeping `caller_access` purely authorization-focused prevents conflating RBAC with storage backend capabilities.
