# Spec Delta

## ADDED Requirements

### Requirement: Caller-Scoped Global Capability Derivation
The Control Plane SHALL compute each authenticated principal's global capabilities directly from its Control-Plane role (`admin`, `member`, `auditor`) and active server policy settings (`--allow-member-bucket-create`, `--metrics-public`), covering bucket creation, user listing/management, own and global S3 key and API token management, webhook catalog/management/deliveries, backups, encryption rotation, and metrics access.

#### Scenario: Global capabilities reflect admin, member, and auditor boundaries plus server flags
- **WHEN** an `admin`, a `member` (with `--allow-member-bucket-create=true` versus `false`), and an `auditor` (with `--metrics-public=false` versus `true`) query `GET /snowy/api/v1/whoami`
- **THEN** `admin` receives `true` for all capabilities; `member` receives `buckets_create` matching `--allow-member-bucket-create`, `metrics_view` matching `--metrics-public`, `true` for `keys_manage_own`, `tokens_manage_own`, and `webhooks_view`, and `false` for admin/auditor-only actions; and `auditor` receives `true` for `users_list`, `keys_list_all`, `webhooks_view`, `webhooks_deliveries`, and `metrics_view`, and `false` for all mutation capabilities

### Requirement: Per-Bucket Effective Caller Access Visibility
The Control Plane SHALL compute and expose each caller's effective access (`role`, `permissions`, `view_config`, `manage_config`, `manage_grants`, `manage_vectors`, `raise_quota`, `transfer_owner`, `scan`, `delete`) on visible buckets without relaxing `GET /snowy/api/v1/buckets/{bucket}/grants` restrictions or disclosing other principals' grants.

#### Scenario: Collaborator and auditor inspect their own effective bucket permissions without seeing other grants
- **WHEN** an `admin`, a bucket-owning `member`, a collaborator `member` granted `read,list`, a collaborator `member` granted `read,list,manage`, an `auditor` without grants, and an `auditor` granted `read,list` inspect visible buckets via `GET /snowy/api/v1/buckets` and `GET /snowy/api/v1/buckets/{bucket}`
- **THEN** `admin` sees `role="admin"` with all five permissions and every boolean `true`; the owning `member` sees `role="owner"` with all five permissions and `raise_quota=false`, `transfer_owner=false`, and all other booleans `true`; the `read,list` collaborator sees `role="collaborator"`, `permissions=["read","list"]`, and all booleans `false`; the `manage` collaborator additionally sees `manage_vectors=true` while `view_config`, `manage_config`, `manage_grants`, `scan`, and `delete` remain `false`; and `auditor` sees `role="auditor"`, `view_config=true`, all mutation booleans `false`, and `permissions` equal to `[]` or `["read","list"]` respectively, while non-owner collaborators still receive `403 Forbidden` on `GET /snowy/api/v1/buckets/{bucket}/grants`
