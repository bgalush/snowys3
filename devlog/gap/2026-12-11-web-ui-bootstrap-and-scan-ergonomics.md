# Web UI Control-Plane Onboarding, Scan Tracking, and Listing Ergonomics

Related: [Control Plane and Observability](../../openspec/specs/control-plane-and-observability/spec.md), [Auth Principals and RBAC](../../openspec/specs/auth-principals-and-rbac/spec.md), [Storage Filetree](../../openspec/specs/storage-filetree/spec.md)

## Observation

Several small Control-Plane ergonomics are clean for CLI/API consumers today but will create minor rough edges once a `/snowy` Management UI is added:

1. **First-boot browser setup:** `GET /snowy/login` does not distinguish an uninitialized server (empty `users` table) from a normal login screen; a browser-accessible `/snowy/setup` flow redeeming the logged single-use `setup_token` via `actions.Bootstrap` would avoid forcing first-time self-hosted users through `snowy init` first.
2. **Resumable `filetree` scan progress:** `actions.Bucket` exposes `dirty_scan`, and `POST /buckets/{bucket}/scan` returns a `run_id` polled via `GET /buckets/{bucket}/scan/{run_id}`, but reloading a browser tab loses `run_id`. Exposing an `active_scan_run_id` (or listing recent scan runs per bucket) would let the UI reconnect to in-flight scans.
3. **Optional `404`-when-unset bucket config subresources:** `lifecycle`, `encryption`, `website`, and `public-access-block` return `404` when unset. That is clean REST, so the UI should either lazy-load each Settings sub-tab on demand or consider a lightweight summary block later rather than firing 7 eager `GET`s per bucket view.
4. **Admin token listing asymmetry:** `GET /keys` supports `?all=true` and includes `username` on each item, while `GET /auth/tokens` supports only caller tokens or `?user=<username>` (fine for per-user detail pages, worth noting if a global admin token table is desired).

## Context

- All four items are strictly additive and safe to defer until the Web UI design is underway; none require breaking changes to existing v1 Control-Plane routes or schemas.
- Audit logs intentionally write to external sinks (`stdout`, `file`, `webhook`) rather than SQLite to avoid write amplification on data-plane traffic, so the UI should display audit sink health from `/status` and webhook delivery history from `GET /webhooks/{webhook}/deliveries` rather than assuming an in-DB audit log table.
