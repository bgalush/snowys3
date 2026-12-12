# Proposal

## Why

Static websites hosted directly on SnowyS3 (`--website-domain` and `--website-custom-domains`) currently stream every HTML, CSS, JavaScript, JSON, SVG, and WASM object uncompressed unless the uploader manually pre-compressed the object and persisted `Content-Encoding`. Adding transparent, on-the-fly `Accept-Encoding` HTTP compression (`zstd` and `gzip`) strictly to the Static Website Hosting endpoint cuts browser transfer sizes dramatically for direct deployments without touching byte-exact S3 REST API semantics or introducing permanent at-rest storage format complexity.

## What Changes

- Add on-the-fly HTTP response compression (`zstd` and `gzip`, negotiated per RFC 9110 `Accept-Encoding` quality values and server preference order) to Static Website Hosting `GET` and `HEAD` responses for normal objects and custom `ErrorDocument` objects.
- Keep compression strictly scoped to `WebsiteHandler`: S3 REST `GetObject`/`HeadObject` stays completely byte-exact and uncompressed, literal S3 key lookup is preserved (no sibling `.zst`/`.gz` probing), and objects with persisted `Content-Encoding`, `Range` requests, small objects below the threshold, and non-compressible MIME types are never compressed.
- Emit RFC 9110-compliant caching and validator headers on compressed and compression-eligible website responses (`Vary: Accept-Encoding`, weak `ETag` `W/"<etag>"` when compressed, exact `Content-Length` on buffered `<= 64 KiB` `GET`s, chunked streaming on `> 64 KiB` `GET`s, zero-disk-I/O `HEAD` parity, and matching `304 Not Modified` headers).
- Add 1:1 server CLI flags and `SNOWY_SERVER_*` environment variables `--website-compression` (`zstd,gzip` default, ordered subset of `zstd`/`gzip` or `off`) and `--website-compression-min-bytes` (`1KiB` default), keeping S3 `?website` XML and SQLite schemas completely unchanged.
- **BREAKING** (internal Go API): Decouple `s3.NewWebsiteHandler` from `s3.Config` into a dedicated `s3.WebsiteHandlerConfig`, enrich `storage.NotModifiedError` with matched object HTTP header metadata so `304 Not Modified` responses emit accurate `ETag`/`Vary`/`Cache-Control`/`Expires` headers, and unify `serveGetObject` and `tryServeErrorDocument` streaming in `internal/s3/website_serve.go`.
- Add pure-Go `github.com/klauspost/compress` dependency (`CGO_ENABLED=0` compatible) for fast `zstd` and `gzip` streaming with pooled encoders.

## Capabilities

### New Capabilities
<!-- None; static website serving and serve CLI knobs live in existing canonical specs. -->

### Modified Capabilities
- `s3-protocol`: Add Static Website Hosting on-the-fly HTTP response compression requirements (`Accept-Encoding` negotiation, eligibility rules, weak `ETag` / `Vary` / `304` / `HEAD` / `ErrorDocument` parity, and strict S3 REST exclusion).
- `cli-and-config`: Extend `Server HTTP, Proxy, Metrics, and TLS Knobs` with `--website-compression` (`SNOWY_SERVER_WEBSITE_COMPRESSION`) and `--website-compression-min-bytes` (`SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES`), validation rules, and shell completions.

## Impact

- **Dependencies**: Adds `github.com/klauspost/compress` (pure Go, `CGO_ENABLED=0` safe) to `go.mod` / `go.sum` and `THIRD_PARTY_NOTICES.md`.
- **Internal packages**: `internal/config`, `internal/cli`, `internal/server`, `internal/storage` (`NotModifiedError` + `EvaluatePreconditions`), `internal/s3` (`WebsiteHandlerConfig`, compression negotiation/streaming, unified `website_serve.go`).
- **Storage / DB / S3 REST**: Zero SQLite migrations, zero changes to `buckets.website_config` or S3 `?website` XML, and zero changes to S3 REST `GetObject`/`HeadObject` behavior.
- **Tests & Docs**: Unit tests for `Accept-Encoding` parsing, MIME allowlist, `NotModifiedError` metadata, and CLI flag parsing; integration tests in `tests/integration/website_test.go` across `cas`, `filetree`, and `memory` (including `SSE-S3`, `HEAD`, `Range`, `304`, `ErrorDocument`, pre-compressed uploads, and S3 REST non-compression); docs updates in `site/content/docs/guides/static-websites.md` and `site/content/docs/reference/configuration.md`.
