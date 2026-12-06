# Control Plane and Observability Specification

## Purpose

Defines the `/snowy/*` single-port namespace (landing page, health probes, OpenAPI 3.1 document, Prometheus metrics, and REST API), reverse-proxy URL resolution, and optional static TLS termination.

## Requirements

### Requirement: Unified /snowy Landing Page, Probes, and REST Namespace
All non-S3 endpoints MUST live under `/snowy` on non-virtual-hosted requests so `snowy` remains the sole reserved top-level path: `GET /snowy` serves the static HTML status page, `GET /` redirects to `/snowy` ONLY when unauthenticated (`Authorization == ""`, `RawQuery == ""`) and `Accept` prefers `text/html` (else S3 `ListBuckets`), `/snowy/healthz` and `/snowy/readyz` serve probes, and `/snowy/api/*` serves the Bearer JSON API.

#### Scenario: Kubernetes readiness probe under /snowy
- **WHEN** an unauthenticated probe client requests `GET /snowy/healthz` and `GET /snowy/readyz`
- **THEN** `/snowy/healthz` returns `200 OK` immediately and `/snowy/readyz` verifies database responsiveness before returning `200 OK`

#### Scenario: Unsigned non-browser GET / receives 403 AccessDenied instead of redirect
- **WHEN** an S3 client without `Accept: text/html` sends an unsigned `GET /` without query parameters
- **THEN** the server returns `403 AccessDenied` XML rather than `302 Found` to `/snowy`

### Requirement: Self-Documenting OpenAPI 3.1 Specification
`GET /snowy/openapi.json` SHALL serve an unauthenticated OpenAPI 3.1 specification (linked from `/snowy`) that automated feature tests validate against all registered `/snowy/api/*` routes.

#### Scenario: OpenAPI document discovery
- **WHEN** an HTTP client or coding agent requests `GET /snowy/openapi.json`
- **THEN** the server responds with `200 OK` and a valid OpenAPI 3.1 JSON document covering the Control-Plane API

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET /snowy/metrics` SHALL export `snowy_*` HTTP, S3 operation, bucket byte/object gauge, auth outcome, and integrity scrubber metrics alongside Go runtime metrics using bounded enum/bucket labels (NEVER S3 object keys, user IDs, or client IPs) and pruning deleted bucket series. Unless `--metrics-public` is enabled, `/snowy/metrics` MUST return `401 Unauthorized` when unauthenticated and `403 Forbidden` for `member` tokens, allowing `auditor` and `admin`.

#### Scenario: Unauthenticated metrics scrape rejected by default
- **WHEN** `--metrics-public` is false and an unauthenticated caller requests `GET /snowy/metrics`
- **THEN** the server responds with `401 Unauthorized`, whereas a request carrying an `auditor` Bearer token receives `200 OK` Prometheus exposition output

#### Scenario: Member metrics scrape returns 403 Forbidden
- **WHEN** `--metrics-public` is false and a `member` Bearer token requests `GET /snowy/metrics`
- **THEN** the server responds with `403 Forbidden`

### Requirement: Trusted Reverse Proxy URL Resolution and Optional Static TLS
Effective external base URL and client IP resolution MUST follow across both `/snowy*` and `/` S3 handlers: (1) `--public-url`, (2) `X-Forwarded-*` ONLY when peer IP matches `--trusted-proxies` (defaulting to `127.0.0.1/8,::1/128`), (3) request `Host` header (enforcing explicit `TrustHosts` rather than wildcard `*` in production). When either `--tls-cert` or `--tls-key` is provided, both MUST be set or startup MUST fail, serving HTTPS with TLS 1.2 minimum.

#### Scenario: Untrusted remote peer cannot spoof X-Forwarded-Host
- **WHEN** `--public-url` is unset and a non-loopback client outside `--trusted-proxies` sends `X-Forwarded-Host: evil.example`
- **THEN** the server ignores `X-Forwarded-Host` and resolves the base URL from the actual `Host` header

#### Scenario: Mismatched TLS cert and key flags fail startup
- **WHEN** `snowy serve` is started with `--tls-cert` without `--tls-key`
- **THEN** the server exits non-zero before binding the listener

### Requirement: Control-Plane REST Resource Endpoints and Error Envelope
`/snowy/api/*` SHALL expose documented OpenAPI 3.1 endpoints for `bootstrap`, `login`, `logout`, `whoami`, `status`, `auth/tokens`, `users`, `keys`, `buckets` (including `scan` and `grants`), and `backups`, using the uniform JSON error envelope (`{"message": "...", "errors": {...}}`) and validating bidirectional route-to-spec parity.

#### Scenario: Bidirectional OpenAPI coverage matches all registered Control-Plane routes
- **WHEN** automated feature tests compare registered `/snowy/api/*` routes against `/snowy/openapi.json`
- **THEN** every registered route and HTTP method has a matching OpenAPI operation and schema with zero phantom paths
