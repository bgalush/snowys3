# S3 Credential Access Simulator (Scoped Key Debugging)

Related: [Auth S3 Credentials](../../openspec/specs/auth-s3-credentials/spec.md), [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [CLI and Config](../../openspec/specs/cli-and-config/spec.md)

## Observation

SnowyS3 intentionally avoids Kubernetes-style `api-resources` and generic `can-i <verb> <resource>` endpoints because its Control-Plane RBAC is flat and closed (`admin`, `member`, `auditor` + bucket ownership + 5 bucket grant verbs), better served by inline capabilities on `/whoami` and `/buckets*`. The one place where authorization remains non-trivial to trace mentally is **scoped S3 credentials**, where effective access intersects `owner_role`, `bucket.owner_id`, `bucket_grants`, `credential_grants` (`bucket`, `key_prefix`, `actions`), expiration/disablement, and (for unsigned requests) `anonymous_access` + `PublicAccessBlock`.

## Context

- If operators later struggle to debug `403 AccessDenied` errors on prefix-scoped keys (e.g. `restic`/`kopia` backup keys with separate `locks/` delete rules), a focused diagnostic command/endpoint—such as `snowy key explain <key> <action> s3://<bucket>/<key>` backed directly by `s3auth`—could report allow/deny and which layer denied the request (`owner_disabled`, `key_expired`, `missing_bucket_grant`, `prefix_mismatch`, `governance_requires_owner`, etc.).
- Not worth building speculatively while grant lists remain short and human-readable; revisit only if scoped-key troubleshooting becomes a recurring pain point.
