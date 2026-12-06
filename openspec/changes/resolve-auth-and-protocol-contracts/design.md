# Design

## Context

See `proposal.md` for why these contracts are being frozen. Existing scaffold inspection shows `internal/server/server.go` uses `http.ServeMux` (which cleans `//` and `/../` paths with `301` redirects and captures `/snowy` S3 requests), redirects all unsigned `GET /` calls without query params to `/snowy`, and `bootstrap/app.go` leaves `AllowedHosts` at `["*"]` and `m.Proxies` unset.

## Goals / Non-Goals

**Goals:**
- Enforce a raw top-level HTTP boundary preserving uncleaned S3 URIs and isolating `/snowy*` Control-Plane traffic from `/` S3 traffic.
- Guarantee linearizable `last-human-admin` and single-use `bootstrap` mutations under SQLite `BEGIN IMMEDIATE` (`_txlock=immediate`) without causing read-path write contention.
- Align SigV4 (header, presigned, `aws-chunked`, `POST` policy), capability intersection (`owner_s3_access ∩ credential_grants`), CORS preflight, and Control-Plane OpenAPI contracts prior to implementation.

**Non-Goals:**
- Implementing post-1.0 OIDC federation (`user_identities`) or `encv1:` S3 secret encryption in v1 (seams only).
- Adding a web UI or SPA under `/snowy`.

## Decisions

1. **Raw Top-Level Dispatcher Over `http.ServeMux`:** Replace `http.ServeMux` in `internal/server` with an explicit `http.Handler` that checks virtual-hosted `--s3-domain` first, detects S3 requests on `/snowy` (non-browser methods or SigV4 auth -> `400 InvalidBucketName`), restricts `302 /snowy` redirects on `GET /` to unauthenticated `Accept: text/html` browser requests, and passes all S3 paths uncleaned.
   - *Alternative:* Keep `http.ServeMux` and wrap with middleware. Rejected because `ServeMux` cleans paths and emits `301` before any wrapped handler executes.
2. **Shared Proxy & Base-URL Resolver Across Planes:** Configure `m.Proxies` (`--trusted-proxies`, default `127.0.0.1/8,::1/128`) and explicit `TrustHosts` in `bootstrap/app.go`, and share the same trusted-proxy / `--public-url` logic with the S3 plane for `POST` redirect URLs and client IP logging.
3. **Stateless Bearer Guard (`auth.Via`) & Debounced `last_used_at`:** Authenticate `/snowy/api/v1/*` and `/snowy/metrics` via `auth.Via` reading `snowy_tok_<id>_<secret>` (SHA-256 + `subtle.ConstantTimeCompare`), debouncing `last_used_at` writes so read traffic does not acquire SQLite's write lock.
4. **Constant-Time `POST /login` with Dual-Key Rate Limiting:** Always execute `hasher.CheckLogin` (even for unknown, disabled, or `service` accounts) and enforce `(username+ip)`, `username`, and `ip` rate limits returning `429`.

## Risks / Trade-offs

- **Risk:** S3 `plain:<secret>` stored in SQLite exposes keys if DB or backup files leak → **Mitigation:** `0700`/`0600` file permissions, model/log redaction, `admin`-only backup RBAC, and `DecodeSecret` `encv1:` seam.
- **Risk:** `TrustHosts` restrictions could block local `/snowy/metrics` or `/snowy/healthz` scrapes when `--public-url` is set → **Mitigation:** Ensure probe paths and explicit loopback/configured hosts remain reachable as specified.
