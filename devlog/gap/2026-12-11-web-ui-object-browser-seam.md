# Web UI Object Browser and Control-Plane Data Seam

Related: [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Auth S3 Credentials](../../openspec/specs/auth-s3-credentials/spec.md), [Top-Level HTTP Boundary](../adr/2026-12-06-top-level-http-boundary-and-proxy-isolation.md)

## Observation

A human signed into `/snowy` holds a Control-Plane identity, not an S3 SigV4 keypair in the browser—and forcing users to paste S3 secret keys into browser JS (or decrypting long-lived secrets client-side for SigV4 signing) would weaken the credential model. A future Web UI object browser (list, upload, download, delete, metadata/versions/lock inspection) will need a server-side data seam under `/snowy/...` rather than calling path-style S3 directly from JavaScript.

## Context

- `handlers/bucketvectors/` already establishes the exact authorization pattern needed: authenticate via Control-Plane identity, resolve effective bucket data permissions via `s3auth.EffectiveOwnerPermissions`, and enforce `read` / `write` / `delete` / `list` / `manage` before hitting storage (denying `auditor` unless explicitly granted via `bucket_grants`).
- Streaming uploads and downloads through `/snowy/...` directly against `svc.Store` avoids minting or exposing SigV4 secrets in the browser, but downloads served from `/snowy/...` MUST force `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: sandbox` so user-uploaded HTML/SVG can never execute in the `/snowy` origin.
- Because `internal/server` intentionally bypasses `laravel.App` body-size and timeout limits for streaming S3 transfers, large browser object uploads/downloads may need route-level streaming limits or dedicated raw/configured handlers rather than default JSON `web.Limits`.
