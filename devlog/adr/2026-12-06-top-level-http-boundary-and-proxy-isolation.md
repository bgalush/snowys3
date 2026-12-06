# Top-Level Raw HTTP Boundary and Dual-Plane Proxy Isolation

Status: Accepted

Related: [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [S3 Protocol](../../openspec/specs/s3-protocol/spec.md), [Auth S3 Credentials](../../openspec/specs/auth-s3-credentials/spec.md), [Laravel Go Constraints](../dig/2026-12-06-laravel-go-sqlite-and-routing-constraints.md)

## Problem Statement

SnowyS3 serves both the `/snowy*` Control Plane (`*laravel.App`) and the `/` raw streaming S3 data plane on a single TCP listener. Using Go's `http.ServeMux` as the outer router introduces path-cleaning `301` redirects on S3 keys, collides on `/snowy` S3 bucket requests, breaks unsigned `GET /` `ListBuckets` and virtual-hosted `GET /` behavior, and leaves `Host` / `X-Forwarded-*` / CORS handling inconsistent between the two planes.

## Context

- `internal/server/server.go` currently mounts `/snowy*` and `/` on `http.ServeMux` and redirects all unauthenticated `GET /` requests without query parameters to `/snowy`.
- `bootstrap/app.go` sets `TrustHosts{Hosts: ["*"]}` by default and omits `m.Proxies`, while S3 requests on `/` bypass `laravel.App` (and thus `web.Kernel` body limits, timeouts, `TrustHosts`, `Proxies`, and `HandleCORS`).
- S3 SigV4 signs the raw `EscapedPath` (`//`, `.`, `..` segments are valid S3 keys) and expects `400 InvalidBucketName` XML when targeting reserved bucket `snowy`.

## Options Considered

1. **Keep outer `http.ServeMux` with middleware workarounds:** Rejected because `http.ServeMux` performs path cleaning and `301` redirects before any wrapped handler executes, breaking S3 key fidelity and SigV4 canonical URI verification.
2. **Route S3 through `*laravel.App`:** Rejected because `web.Kernel` enforces request body size limits, default 30s route timeouts, session/CSRF assumptions, and framework routing semantics unsuitable for raw multi-gigabyte S3 streams.
3. **Replace outer `http.ServeMux` with a raw `http.Handler` boundary and shared proxy/base-URL helper:** Inspects raw `r.URL`, `r.Host`, `r.Method`, and `Authorization`/`Accept` headers before any path normalization, routing non-virtual-hosted `/snowy*` Control-Plane traffic to probes/metrics/`*laravel.App` and dispatching all S3 traffic (including S3-method/SigV4 `/snowy` requests and virtual-hosted `GET /`) to the streaming S3 handler.

## Decision

SnowyS3 will replace the top-level `http.ServeMux` in `internal/server` with a raw `http.Handler` dispatcher that preserves uncleaned request paths for S3:

1. Virtual-hosted requests matching `<bucket>.<s3-domain>` always dispatch to the S3 plane (never `/snowy*` or `/snowy` redirects).
2. Non-virtual-hosted `GET /` redirects (`302 /snowy`) only when unauthenticated (`Authorization == ""`, `RawQuery == ""`) AND the `Accept` header explicitly prefers HTML (`text/html` or `application/xhtml+xml`); non-browser S3 clients receive `403 AccessDenied` XML.
3. Requests targeting `/snowy` with S3 methods (`PUT`, `DELETE`, `POST`) or SigV4 credentials return S3 `400 InvalidBucketName` XML rather than entering `*laravel.App`.
4. A shared `TrustedProxies` + `EffectiveBaseURL` component resolves `--public-url`, `X-Forwarded-*` (restricted to `--trusted-proxies`, defaulting to `127.0.0.1/8,::1/128`), and `Host` identically across both `*laravel.App` (`m.Proxies`, `m.Replace(middleware.TrustHosts{...})`) and the S3 plane (`POST` redirect URLs, S3 CORS, client IP logging).

## Consequences

- S3 keys with repeated slashes or dot segments remain intact for SigV4 canonicalization without `301` redirects.
- Control-Plane `Host` validation (`TrustHosts`) and `r.IP()` login rate limiting work securely behind loopback/trusted reverse proxies without poisoning `X-Forwarded-*` from untrusted peers.
- S3 CORS (`OPTIONS` preflight and `Access-Control-*` headers) must be handled explicitly inside the S3 handler since `/` bypasses `laravel.App` middleware.
