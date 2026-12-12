# Web UI Browser Session Auth and CSRF Boundary

Related: [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [CLI Browser Login Design](../../openspec/changes/archive/2026-12-11-cli-browser-login/design.md)

## Observation

Browser sessions (`snowy_session`, `Path=/snowy`, `HttpOnly`, `SameSite=Lax`, `SecureAuto`, human-only) currently run only on Laravel Go's `m.Web` routes (`/snowy/login*`, `/snowy/logout`), whereas `/snowy/api/v1/*` authenticates exclusively via `Authorization: Bearer` tokens (`middleware.BearerUser`). Adding a `/snowy` Management UI will require deciding how the browser talks to the Control Plane without pushing long-lived Bearer tokens into browser JavaScript storage (`localStorage`).

## Context

- Two clean options fit the existing architecture:
  1. **Server-rendered / HTMX / BFF under `routes.Web`:** UI routes live under `/snowy/*`, use the existing `snowy_session` cookie + Laravel CSRF middleware, and invoke `actions.*` directly (matching `handlers/weblogin/` and keeping the single static binary free of frontend token management).
  2. **Embedded SPA (`embed.FS`) calling `/snowy/api/v1/*`:** Extend `/snowy/api/v1/*` auth to accept either `Authorization: Bearer` or `snowy_session` (Sanctum-style), requiring CSRF or Fetch-Metadata (`Sec-Fetch-Site: same-origin` + custom header/CSRF token) verification whenever authentication comes from a cookie.
- Browser sessions currently use `lcfg.Session.Driver = "memory"` (`120m` idle timeout), which drops active sessions on server restart. That is acceptable for an initial single-node UI as long as `401` responses cleanly bounce back to `/snowy/login?next=<path>`, and can be upgraded to a persistent store later without changing handlers.
