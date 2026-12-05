# Control Plane and Observability Specification

## Purpose

Defines the `/snowy/*` single-port namespace (landing page, health probes, OpenAPI 3.1 document, Prometheus metrics, and REST API), reverse-proxy URL resolution, and optional static TLS termination.

## Requirements

### Requirement: Unified /snowy Landing Page, Probes, and REST Namespace
All non-S3 endpoints MUST live under `/snowy` so `snowy` is the sole reserved top-level path on the single port: `GET /snowy` serves the static HTML status page (with browser `GET /` lacking S3 auth/query redirecting to `/snowy`), `GET /snowy/healthz` and `GET /snowy/readyz` serve unauthenticated liveness/readiness probes, and `/snowy/api/*` serves the Bearer-authenticated JSON Control-Plane API.

#### Scenario: Kubernetes readiness probe under /snowy
- **WHEN** an unauthenticated probe client requests `GET /snowy/healthz` and `GET /snowy/readyz`
- **THEN** `/snowy/healthz` returns `200 OK` immediately and `/snowy/readyz` verifies database responsiveness before returning `200 OK`

### Requirement: Self-Documenting OpenAPI 3.1 Specification
`GET /snowy/openapi.json` SHALL serve an unauthenticated OpenAPI 3.1 specification (linked from `/snowy`) that automated feature tests validate against all registered `/snowy/api/*` routes.

#### Scenario: OpenAPI document discovery
- **WHEN** an HTTP client or coding agent requests `GET /snowy/openapi.json`
- **THEN** the server responds with `200 OK` and a valid OpenAPI 3.1 JSON document covering the Control-Plane API

### Requirement: Protected Prometheus Metrics at /snowy/metrics
`GET /snowy/metrics` SHALL export `snowy_*` HTTP, S3 operation, bucket byte/object gauge, auth outcome, and integrity scrubber metrics alongside Go runtime metrics, NEVER placing S3 object keys in metric labels. By default, `/snowy/metrics` MUST require a valid `auditor` or `admin` Bearer token unless `--metrics-public` (`SNOWY_SERVER_METRICS_PUBLIC=true`) is explicitly enabled.

#### Scenario: Unauthenticated metrics scrape rejected by default
- **WHEN** `--metrics-public` is false and an unauthenticated caller requests `GET /snowy/metrics`
- **THEN** the server responds with `401 Unauthorized`, whereas a request carrying an `auditor` Bearer token receives `200 OK` Prometheus exposition output

### Requirement: Trusted Reverse Proxy URL Resolution and Optional Static TLS
Effective external base URL and client IP resolution MUST follow: (1) explicit `--public-url` (`SNOWY_SERVER_PUBLIC_URL`), (2) `X-Forwarded-Proto` / `X-Forwarded-Host` / `X-Forwarded-For` ONLY when the peer IP matches `--trusted-proxies` (defaulting to `127.0.0.1/8,::1/128`), (3) request `Host` header. When `--tls-cert` and `--tls-key` (`SNOWY_SERVER_TLS_CERT`, `SNOWY_SERVER_TLS_KEY`) are provided, `snowy serve` SHALL serve HTTPS directly via Go `net/http`.

#### Scenario: Untrusted remote peer cannot spoof X-Forwarded-Host
- **WHEN** `--public-url` is unset and a non-loopback client outside `--trusted-proxies` sends `X-Forwarded-Host: evil.example`
- **THEN** the server ignores `X-Forwarded-Host` and resolves the base URL from the actual `Host` header
