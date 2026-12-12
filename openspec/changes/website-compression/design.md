# Design

## Context

See [proposal.md](./proposal.md) for motivation and scope.

Today, `internal/server/server.go` isolates Static Website Hosting traffic into `*s3.WebsiteHandler` through a strict 4-tier host router, completely separate from S3 REST (`s3.Handler`) and Control Plane (`/snowy*`). However, four structural details shape how on-the-fly website compression should be built:

1. `s3.NewWebsiteHandler` currently accepts `s3.Config` (which carries S3 REST fields like `S3Domain`, `Resolver`, `Now`, and `DevMode`), coupling website-only options to the S3 API config struct.
2. `internal/s3/website_serve.go` duplicates the `primeObjectBody` (`64 KiB` lookahead) -> header writing -> `streamObjectBodyWithIdleTimeout` flow across `serveGetObject` and `tryServeErrorDocument`.
3. `storage.EvaluatePreconditions` already implements RFC 9110 weak comparison (`etagMatchesWeak` strips `W/`) for `If-None-Match` and strong comparison (`etagMatchesStrong` rejects `W/`) for `If-Match`, so weak ETags (`W/"<etag>"`) already revalidate cleanly. However, `storage.NotModifiedError` only stores `ETag` and `LastModified`, leaving `WebsiteHandler` without the metadata needed to emit matching `Vary`, weak/strong `ETag`, `Cache-Control`, and `Expires` on `304 Not Modified`.
4. `snowy serve` maps CLI flags 1:1 to `SNOWY_SERVER_*` environment variables in `internal/cli/config.go` (no `server.yaml`) and registers flag shell completions in `internal/cli/cli.go`.

## Goals / Non-Goals

**Goals:**
- Deliver RFC 9110-compliant on-the-fly `zstd` and `gzip` response compression exclusively for Static Website Hosting (`GET`/`HEAD` normal objects and custom `ErrorDocument` objects) across `cas`, `filetree`, and `memory` (including transparent `SSE-S3` decryption) with zero SQLite writes.
- Leverage the existing `64 KiB` `primeObjectBody` buffer to emit exact compressed `Content-Length` on small objects (`<= 64 KiB`) while streaming larger objects chunked in bounded `O(1)` memory with pooled encoders.
- Guarantee strict `HEAD`/`GET`/`304` header parity (`Content-Encoding`, weak `ETag`, `Vary: Accept-Encoding`) with zero disk I/O on `HEAD` and `304`.
- Decouple `WebsiteHandlerConfig` from `s3.Config`, enrich `storage.NotModifiedError`, and unify website body streaming.

**Non-Goals:**
- Compressing S3 REST API (`GetObject`, `HeadObject`, XML listings) or Control Plane (`/snowy/*`) responses.
- At-rest CAS/memory/filetree blob compression or any SQLite schema / S3 `?website` XML changes.
- Probing pre-compressed sibling keys (`.zst`, `.gz`, `.br`); literal S3 key lookup remains untouched.
- Configurable compression levels or custom MIME allowlist flags.

## Decisions

### 1. Pure-Go `github.com/klauspost/compress` for Both `zstd` and `gzip`
- **Choice:** Add `github.com/klauspost/compress` (pure Go, `CGO_ENABLED=0` compatible) and use `klauspost/compress/zstd` (`zstd.WithEncoderLevel(zstd.SpeedDefault)`, `zstd.WithEncoderConcurrency(1)`) alongside `klauspost/compress/gzip` at level `5`, both pooled via `sync.Pool`.
- **Rationale:** `klauspost/compress` is the de facto pure-Go zstd implementation (used by Caddy and MinIO) and bundles a faster RFC 1952 drop-in `gzip` encoder in the same module. Setting `zstd.WithEncoderConcurrency(1)` is critical: by default `zstd.NewWriter` spawns `GOMAXPROCS` worker goroutines per writer, which would bloat goroutines and memory under concurrent HTTP traffic; concurrency `1` runs synchronously in the request goroutine with bounded memory.
- **Alternatives considered:** Stdlib `compress/gzip` only (rejected because modern browsers support `zstd` with better speed and ratio); adding Brotli via `andybalholm/brotli` (rejected as slower for dynamic streaming and an extra dependency).
- **Licensing:** Update `THIRD_PARTY_NOTICES.md` with `github.com/klauspost/compress` attribution.

### 2. Server-Level Flags and Zero-Value-Safe Config Representation
- **Choice:** Add two 1:1 `snowy serve` flags / `SNOWY_SERVER_*` env vars under the `HTTP, TLS & Proxy Flags` section:
  - `--website-compression` / `SNOWY_SERVER_WEBSITE_COMPRESSION` (default `"zstd,gzip"`): accepts `"off"` or a comma-separated, case-insensitive, deduplicated ordered subset of `zstd` and `gzip`. Rejects unknown tokens, duplicates, empty values, or mixing `off` with encodings at startup (`exit 2`).
  - `--website-compression-min-bytes` / `SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES` (default `"1KiB"`, parsed via `ParseByteSize`, `>= 0`).
- **Go config representation:** In `internal/config/config.go` (`HTTPConfig`), store:
  - `WebsiteCompression []string`: `nil` means default (`["zstd", "gzip"]`), non-nil empty slice `[]string{}` means explicitly disabled (`off`).
  - `WebsiteCompressionMinBytes *int64`: `nil` means default (`1024`), non-nil pointer carries explicit byte threshold (including `0`).
  This matches existing `TrustedProxies` (`nil` -> default) and `HSTSMaxAge *int64` conventions so callers constructing `server.Config{}` in tests get sensible defaults automatically while still able to disable compression or set `0`.
- **Canonical parser:** Place `ParseWebsiteCompressionEncodings(raw string) ([]string, error)` (or `ValidateWebsiteCompressionConfig`) in `internal/s3` (or `internal/server`, matching `ValidateWebsiteRoutingConfig`) and validate in both `internal/cli/config.go` and `internal/server/server.go` so programmatic `server.New` callers also fail fast on invalid config.
- **Alternatives considered:** Storing per-bucket compression inside `buckets.website_config` (rejected because AWS S3 `PutBucketWebsite` replaces the entire config JSON and has no `<Compression>` XML element, risking silent clobbering and S3 conformance drift).

### 3. Decouple `WebsiteHandlerConfig` from `s3.Config` (**BREAKING** internal API)
- **Choice:** Replace `s3.NewWebsiteHandler(cfg Config)` with `s3.NewWebsiteHandler(cfg WebsiteHandlerConfig)` carrying only website-relevant settings:
  - `IdleTimeout time.Duration`
  - `RequestScheme func(*http.Request) string`
  - `Audit *audit.Dispatcher`
  - `Logger *slog.Logger`
  - `Compression WebsiteCompressionConfig` (`Encodings []string`, `MinBytes int64`)
- **Rationale:** `WebsiteHandler` previously held an embedded `*handler` solely to access `IdleTimeout`, `RequestScheme`, `Audit`, and `Logger` while ignoring `S3Domain`, `BaseURL`, `ClientIP`, `DevMode`, `Now`, and `Resolver`. A dedicated config struct keeps S3 REST and Static Website concerns cleanly separated and prevents website compression settings from leaking into `s3.Config`. Only `internal/server/server.go` constructs `WebsiteHandler`, so the blast radius is minimal.

### 4. Enrich `storage.NotModifiedError` for RFC 9110 `304` Parity (**BREAKING** internal API)
- **Choice:** Extend `storage.NotModifiedError` in `internal/storage/errors.go` with the matched object's representation metadata (`Size int64`, `ContentType string`, `ContentEncoding string`, `CacheControl string`, `Expires string`), populated by `storage.EvaluatePreconditions` in `internal/storage/meta.go`.
- **Rationale:** RFC 9110 §15.4.5 requires `304 Not Modified` to mirror `ETag`, `Vary`, `Cache-Control`, and `Expires` from the equivalent `200 OK`. With these fields on `NotModifiedError`, `WebsiteHandler.handleLookupError` runs the exact same eligibility + `Accept-Encoding` negotiation as `GET`/`HEAD` (with zero additional SQLite queries), emitting `ETag: W/"<etag>"` + `Vary: Accept-Encoding` when compressed, strong `ETag` + `Vary: Accept-Encoding` when eligible-but-uncompressed, and `Cache-Control`/`Expires` when persisted. `internal/s3/errors.go` (S3 REST `304`) continues emitting `ETag` and `Last-Modified` unchanged to preserve strict S3 REST conformance.

### 5. RFC 9110 `Accept-Encoding` Negotiation & Curated Compressible MIME Allowlist
- **Choice:** Implement negotiation and eligibility in a dedicated `internal/s3/website_compression.go`:
  - **Eligibility (`isWebsiteCompressionEligible`):** Requires compression enabled (`len(encodings) > 0`), `byteRange == nil`, `size > 0`, `size >= minBytes`, `persistedContentEncoding == ""`, and compressible MIME type.
  - **MIME allowlist:** Parse normalized media type (lowercased, stripping parameters like `; charset=utf-8`):
    - Any `text/*`
    - `application/javascript`, `application/ecmascript`, `application/x-javascript`
    - `application/json`, `application/manifest+json`, `application/ld+json`, and any `*/*+json`
    - `application/xml`, `application/xhtml+xml`, `application/rss+xml`, `application/atom+xml`, and any `*/*+xml` (includes `image/svg+xml`)
    - `application/wasm`
    - `application/x-ndjson`, `application/yaml`, `application/x-yaml`, `application/toml`
    - `image/x-icon`, `image/vnd.microsoft.icon`
    - `font/ttf`, `font/otf`, `application/vnd.ms-fontobject`
    - Explicitly excludes binary/already-compressed formats (`application/octet-stream`, `image/png|jpeg|gif|webp|avif`, `video/*`, `audio/*`, `font/woff|woff2`, `application/pdf|zip|gzip|zstd`).
  - **Negotiation (`negotiateWebsiteEncoding`):** Scan all `Accept-Encoding` headers without regexes; parse `<token>[;q=<0..1>]` (ignoring malformed entries and unknown parameters); resolve explicit coding `q` falling back to wildcard `*` `q` (explicit `q=0` blocks wildcard match); choose highest `q > 0` among configured server encodings, breaking ties strictly by configured server encoding order.
  - **`Vary` header:** Whenever eligible (non-`Range`), append `Accept-Encoding` token to `Vary` without duplicating existing tokens, even when the client negotiates uncompressed (`identity` or omitted header).

### 6. Unified Website Body Streaming & Abort-Safe Error Semantics
- **Choice:** Consolidate `serveGetObject` and `tryServeErrorDocument` body priming, header writing, and streaming into one helper (`serveWebsiteObjectBody`) in `internal/s3/website_serve.go`:
  - **Small buffered objects (`bodyEOF == true`, `<= 64 KiB`):** When an encoding is negotiated, compress `firstChunk` into an in-memory buffer using a pooled encoder *before* calling `WriteHeader`, set `Content-Encoding`, `ETag: W/"<etag>"`, `Vary: Accept-Encoding`, and exact `Content-Length: len(compressed)`, then write through `idleTimeoutWriter`. Always honor the negotiated encoding (no expand-abort) so `HEAD` and `GET` strictly agree on headers.
  - **Large streamed objects (`!bodyEOF`, `> 64 KiB`):** Omit `Content-Length` (chunked HTTP/1.1 or HTTP/2 DATA), call `WriteHeader`, reset a pooled encoder onto `idleTimeoutWriter`, write `firstChunk`, stream `out.Body` in `32 KiB` chunks separating storage `readErr` from client `writeErr`.
  - **Mid-stream storage corruption safety:** On `readErr != nil`, do **not** close/flush the compressor (which would emit a valid zstd/gzip end-of-frame trailer over truncated plaintext!); immediately reset/discard the compressor back to the pool and `panic(http.ErrAbortHandler)` so clients see an aborted stream instead of silently accepting corrupt truncated output.
  - **Encoder pooling hygiene:** Always `Reset(io.Discard)` encoders before returning them to `sync.Pool` so request `ResponseWriter` pointers are never retained after request completion.

## Risks / Trade-offs

- **[Risk] Go `http.Client` in tests transparently adds `Accept-Encoding: gzip` and strips `Content-Encoding` unless disabled** → **Mitigation:** Compression integration tests will configure `Transport: &http.Transport{DisableCompression: true}` and inspect raw wire headers and payloads directly, while verifying existing `tests/integration/website_test.go` cases remain completely green.
- **[Risk] Double-compression or header mismatch when deployed behind a reverse proxy (Caddy/nginx/Cloudflare)** → **Mitigation:** Standard reverse proxies honor upstream `Content-Encoding` and do not re-compress already-encoded responses; operators who prefer edge-only compression can set `--website-compression=off` in one flag.
- **[Risk] Mid-stream read error producing a valid-looking truncated compressed stream** → **Mitigation:** Explicitly skip `encoder.Close()` on storage `readErr` and trigger `panic(http.ErrAbortHandler)`.
- **[Risk] Binary size increase from `github.com/klauspost/compress`** → **Mitigation:** Pure Go with zero CGO impact (`CGO_ENABLED=0`), single well-audited dependency; `zstd` encoder concurrency pinned to `1` to avoid per-writer goroutine overhead.
- **[Risk] `HEAD` vs `GET` header drift on edge cases** → **Mitigation:** Both `HEAD`, `GET`, and `304` share one deterministic metadata-only decision function (`selectWebsiteCompression`) and `GET` never aborts a negotiated encoding on expansion.
