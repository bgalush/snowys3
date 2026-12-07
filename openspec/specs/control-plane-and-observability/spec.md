# Control Plane and Observability Specification

## Purpose

Defines the `/snowy/*` single-port namespace (landing page, health probes, OpenAPI 3.1 document, Prometheus metrics, and REST API), reverse-proxy URL resolution, and optional static TLS termination.

## Requirements

### Requirement: Unified /snowy Landing Page, Probes, and REST Namespace
All non-S3 endpoints MUST live under `/snowy` on non-virtual-hosted requests so `snowy` remains the sole reserved top-level path: `GET /snowy` serves the static HTML status page, `GET /` redirects to `/snowy` ONLY when unauthenticated (`Authorization == ""`, `RawQuery == ""`) and `Accept` prefers `text/html` (else S3 `ListBuckets`), `/snowy/healthz` and `/snowy/readyz` serve probes, and `/snowy/api/v1/*` serves the Bearer JSON API.

#### Scenario: Kubernetes readiness probe under /snowy
- **WHEN** an unauthenticated probe client requests `GET /snowy/healthz` and `GET /snowy/readyz`
- **THEN** `/snowy/healthz` returns `200 OK` immediately and `/snowy/readyz` verifies database responsiveness before returning `200 OK`

#### Scenario: Unsigned non-browser GET / receives 403 AccessDenied instead of redirect
- **WHEN** an S3 client without `Accept: text/html` sends an unsigned `GET /` without query parameters
- **THEN** the server returns `403 AccessDenied` XML rather than `302 Found` to `/snowy`

### Requirement: Self-Documenting OpenAPI 3.1 Specification
`GET /snowy/api/v1/openapi.json` SHALL serve an unauthenticated OpenAPI 3.1 specification (linked from `/snowy`) that automated feature tests validate against all registered `/snowy/api/v1/*` routes.

#### Scenario: OpenAPI document discovery
- **WHEN** an HTTP client or coding agent requests `GET /snowy/api/v1/openapi.json`
- **THEN** the server responds with `200 OK` and a valid OpenAPI 3.1 JSON document covering the Control-Plane API

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET /snowy/metrics` SHALL export `snowy_*` HTTP, S3, bucket gauge, auth, scrubber, and lifecycle (`snowy_lifecycle_runs_total`, `snowy_lifecycle_expired_objects_total`, `snowy_lifecycle_expired_versions_total`, `snowy_lifecycle_aborted_multiparts_total`) metrics using bounded enum/bucket labels (NEVER keys, user IDs, or IPs), pruning deleted bucket series. Unless `--metrics-public` is set, it MUST return `401` unauthenticated, `403` for `member`, and `200` for `auditor`/`admin`.

#### Scenario: Unauthenticated metrics scrape rejected by default
- **WHEN** `--metrics-public` is false and an unauthenticated caller requests `GET /snowy/metrics`
- **THEN** the server responds with `401 Unauthorized`, whereas a request carrying an `auditor` Bearer token receives `200 OK` Prometheus exposition output

#### Scenario: Member metrics scrape returns 403 Forbidden
- **WHEN** `--metrics-public` is false and a `member` Bearer token requests `GET /snowy/metrics`
- **THEN** the server responds with `403 Forbidden`

#### Scenario: Lifecycle execution increments bounded metrics and prunes on bucket delete
- **WHEN** a lifecycle run expires objects, noncurrent versions, and incomplete multipart uploads on a bucket, and the bucket is later deleted
- **THEN** `snowy_lifecycle_runs_total`, `snowy_lifecycle_expired_objects_total`, `snowy_lifecycle_expired_versions_total`, and `snowy_lifecycle_aborted_multiparts_total` increment with bounded labels and bucket-labeled series are pruned upon bucket deletion

### Requirement: Trusted Reverse Proxy URL Resolution and Optional Static TLS
Effective external base URL and client IP resolution MUST follow across `/snowy*` and `/` S3 handlers: (1) `--public-url`, (2) unambiguous `X-Forwarded-*` ONLY from `--trusted-proxies` (default `127.0.0.1/8,::1/128`), (3) `Host` (enforcing explicit `TrustHosts` from `--public-url`/`--allowed-hosts`, never `*` in production). `--tls-cert` and `--tls-key` MUST be paired or startup MUST fail, serving HTTPS with TLS 1.2+.

#### Scenario: Untrusted remote peer cannot spoof X-Forwarded-Host
- **WHEN** `--public-url` is unset and a non-loopback client outside `--trusted-proxies` sends `X-Forwarded-Host: evil.example`
- **THEN** the server ignores `X-Forwarded-Host` and resolves the base URL from the actual `Host` header

#### Scenario: Mismatched TLS cert and key flags fail startup
- **WHEN** `snowy serve` is started with `--tls-cert` without `--tls-key`
- **THEN** the server exits non-zero before binding the listener

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/v1/*` SHALL expose OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status`, `auth/tokens`, `users`, `keys`, `buckets` (including `scan`, `grants`, `POST /buckets/{bucket}/lifecycle/run` with `?dry_run=true`, and `DELETE ?force=true` purging all versions, delete markers, tags, and multipart uploads), and `backups`, using the uniform JSON error envelope and bidirectional route-to-spec parity.

#### Scenario: Bidirectional OpenAPI coverage matches all registered Control-Plane routes
- **WHEN** automated feature tests compare registered `/snowy/api/v1/*` routes against `/snowy/api/v1/openapi.json`
- **THEN** every registered route and HTTP method has a matching OpenAPI operation and schema with zero phantom paths

#### Scenario: Force-deleting a non-empty bucket via Control Plane
- **WHEN** an `admin` or bucket owner sends `DELETE /snowy/api/v1/buckets/{bucket}?force=true` on a bucket containing object versions, delete markers, tags, and active multipart uploads
- **THEN** the server aborts active multipart uploads, removes all versions, delete markers, and tags, deletes the bucket returning `204 No Content`, and prunes bucket Prometheus metrics (while non-force `DELETE` returns `409 Conflict`)

#### Scenario: On-demand lifecycle run honors dry_run and owner/admin RBAC
- **WHEN** a bucket owner or `admin` calls `POST /snowy/api/v1/buckets/{bucket}/lifecycle/run?dry_run=true` versus a non-owner `member`
- **THEN** the owner/`admin` receives `200 OK` with a JSON breakdown of candidate expirations without mutating data, while the non-owner `member` receives `403 Forbidden`
