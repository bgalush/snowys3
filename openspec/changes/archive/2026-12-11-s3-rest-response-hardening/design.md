# Design: S3 REST Response Hardening

## Context

See [proposal.md](./proposal.md) for motivation and scope.

Single-port dispatch in `internal/server/server.go` separates traffic across four host tiers:
1. `<bucket>.<s3-domain>` → `s.serveS3()` (`internal/s3` `handler.ServeHTTP`).
2. Primary control host → `/snowy*` (`*laravel.App`, where `snowy_session` browser cookies apply) and `/{bucket}/{key}` (`s.serveS3()`).
3. `<bucket>.<website-domain>` → `s.serveWebsite()` (`internal/s3` `WebsiteHandler.ServeBucket`, never exposes `/snowy*`).
4. Exact-FQDN custom website domains → `s.serveWebsite()` (never exposes `/snowy*`).

Crucially, `WebsiteHandler.ServeBucket` (`internal/s3/website_serve.go`) does **not** pass through `handler.ServeHTTP` (`internal/s3/handler.go`) and does **not** call `writeObjectHeaders` (`internal/s3/object_read_handlers.go`). That clean existing separation allows hardening S3 REST responses uniformly without affecting Static Website Hosting.

## Goals / Non-Goals

**Goals:**
- Prevent untrusted S3 object payloads (such as `text/html`, `image/svg+xml`, or sniffable plain text) opened directly in a browser from executing JavaScript in the primary Control-Plane origin (or within a virtual-hosted bucket origin).
- Keep S3 REST protocol compatibility intact (never mutating persisted `Content-Type`, `Content-Disposition`, or CORS behavior).
- Preserve full Static Website Hosting interactivity and ensure future Web UI `fetch()`-based previews (including `pdf.js` and media previews) remain unaffected.

**Non-Goals:**
- Changing Static Website Hosting headers (`WebsiteHandler`).
- Setting `Cross-Origin-Resource-Policy: same-origin` (would break legitimate public/download bucket `<img>`/`<video>` embeds).
- Adding per-MIME-type CSP carve-outs (e.g., skipping `sandbox` for `application/pdf`).
- Modifying Control-Plane `/snowy/login*` headers (already covered by `weblogin.SecurityHeaders`).

## Decisions

### 1. Emit `X-Content-Type-Options: nosniff` at `handler.ServeHTTP` Entry

- **Choice:** Set `w.Header().Set("X-Content-Type-Options", "nosniff")` immediately alongside `x-amz-request-id` at the start of `(*handler).ServeHTTP` in `internal/s3/handler.go`.
- **Rationale:** Guarantees uniform coverage across every S3 REST response—object reads (`200`/`206`), `HeadObject`, `304 Not Modified`, `OPTIONS` preflight, XML listings/metadata, browser `POST`, and XML error responses (`4xx`/`5xx`)—with a single zero-allocation header write, while bypassing `WebsiteHandler.ServeBucket` automatically.
- **Alternative considered:** Setting `nosniff` only inside `writeObjectHeaders`. Rejected because XML error and listing endpoints can also echo user-supplied key/bucket strings and benefit from `nosniff` at zero cost.

### 2. Emit Uniform `Content-Security-Policy: sandbox` in `writeObjectHeaders`

- **Choice:** Set `h.Set("Content-Security-Policy", "sandbox")` inside `writeObjectHeaders` in `internal/s3/object_read_handlers.go`.
- **Rationale:**
  - Applies uniformly to every S3 REST `GetObject` and `HeadObject` response across both path-style and virtual-hosted `<bucket>.<s3-domain>` addressing, regardless of whether the request is authenticated, presigned, or anonymous, and regardless of `Content-Type` or `?response-content-type=` overrides.
  - Forces browsers to treat top-level navigations and iframes of S3 REST objects as an opaque `null` origin with scripts, forms, plugins, and top-level navigation disabled, eliminating same-origin XSS against `/snowy` cookies and cross-object XSS within `<bucket>.<s3-domain>`.
  - Leaves S3 SDKs, CLI tools, conformance suites (`s3-tests`, Tigris), subresource embeds (`<img>`, `<video>`, `<audio>`), CORS `fetch()`, and future Web UI `fetch()` + `pdf.js` previews completely unaffected.
  - Keeps `WebsiteHandler.ServeBucket` untouched because `website_serve.go` only reuses `writePersistedObjectHTTPHeaders`, not `writeObjectHeaders`.
- **Alternatives considered:**
  - *Primary control host only:* Protects `/snowy` cookies while leaving `<bucket>.<s3-domain>` unsandboxed. Rejected in favor of uniform defense-in-depth across the entire S3 REST plane, drawing a clear boundary between S3 REST (data plane, sandboxed) and Static Website Hosting (web serving, unsandboxed).
  - *`application/pdf` carve-out:* Omitting `sandbox` when `Content-Type` is `application/pdf` so direct Chrome navigation to a raw S3 REST PDF URL triggers Chrome's built-in PDF viewer. Rejected because MIME-type branching complicates security invariants and future Web UI bucket-browser PDF previews will use `fetch()` + `pdf.js` (unaffected by `CSP: sandbox`), while direct native PDF rendering remains available via Static Website Hosting.

## Risks / Trade-offs

- **[Direct browser navigation to a raw S3 REST `.pdf` URL in Chromium]** → Chromium's built-in PDF plugin viewer blocks inline rendering under `Content-Security-Policy: sandbox` (Firefox/downloading and `fetch()`-based `pdf.js` previews are unaffected). Documented explicitly in `site/content/docs/guides/static-websites.md` and `site/content/docs/reference/s3-compatibility.md`, directing operators who need direct interactive browser rendering to Static Website Hosting (`--website-domain` / `--website-custom-domains`).
- **[S3 conformance tests asserting exact headers]** → Neither `Content-Security-Policy` nor `X-Content-Type-Options` is a persisted S3 metadata header or an S3 protocol header asserted absent by Tigris or Ceph `s3-tests`; verified during implementation via integration and S3 test suites.
