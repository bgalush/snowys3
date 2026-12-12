# Spec Delta

## ADDED Requirements

### Requirement: Static Website On-the-Fly HTTP Compression
When enabled, Static Website Hosting `GET` and `HEAD` responses for normal objects and custom `ErrorDocument` objects SHALL negotiate `zstd` or `gzip` via RFC 9110 `Accept-Encoding` quality values (breaking ties by configured server encoding order) for compressible MIME types at or above the minimum byte threshold without persisted `Content-Encoding` or `Range`, keeping S3 REST endpoints and literal key lookups untouched.

#### Scenario: Negotiating zstd and gzip via Accept-Encoding quality values and tie-break order
- **WHEN** website compression is configured with default `zstd,gzip` and clients send `GET` for a compressible `text/html` object (`>= 1 KiB`) with `Accept-Encoding: gzip, zstd`, `Accept-Encoding: zstd;q=0.5, gzip;q=0.9`, `Accept-Encoding: zstd;q=0, gzip`, and `Accept-Encoding: identity`
- **THEN** the server responds with `Content-Encoding: zstd` on equal quality values, `Content-Encoding: gzip` when `gzip` has higher quality or `zstd` is rejected with `q=0`, and uncompressed bytes with no `Content-Encoding` for `identity`, and every compressed payload decompresses byte-for-byte to the stored object

#### Scenario: Skipping compression for pre-encoded, ranged, small, or non-compressible website objects
- **WHEN** a client sends `GET` with `Accept-Encoding: zstd, gzip` to a website host for (a) a `text/javascript` object uploaded with persisted `Content-Encoding: br`, (b) a `text/html` object with a `Range: bytes=0-63` header, (c) a `text/plain` object smaller than the configured minimum byte threshold or `0` bytes, or (d) an `image/png` or `application/octet-stream` object
- **THEN** the server serves each response uncompressed without re-encoding, preserving persisted `Content-Encoding: br` on (a), serving `206 Partial Content` on (b), and omitting `Content-Encoding` and `Vary: Accept-Encoding` on (b), (c), and (d)

#### Scenario: Custom ErrorDocument inherits website compression while S3 REST GetObject remains uncompressed
- **WHEN** a website bucket has a compressible `404.html` `ErrorDocument` (`>= 1 KiB`) and clients send `Accept-Encoding: zstd, gzip` to a missing website path versus sending `GET /{bucket}/index.html` to the S3 REST endpoint
- **THEN** the missing website path returns `404 Not Found` with compressed `404.html` (`Content-Encoding: zstd`, `Vary: Accept-Encoding`, weak `ETag`), synthetic fallback error HTML without an `ErrorDocument` remains uncompressed, and S3 REST `GetObject` returns uncompressed raw bytes with strong `ETag`, exact `Content-Length`, and no server-added `Content-Encoding`

#### Scenario: SSE-S3 website objects compress transparently across storage backends without sibling probing
- **WHEN** a client requests a compressible `SSE-S3`-encrypted `text/css` object from a `cas` or `memory` website bucket (or a plain object from a `filetree` website bucket) alongside an unrelated sibling key `app.css.gz`
- **THEN** the website endpoint resolves only the literal requested key, transparently decrypts `SSE-S3` bytes in memory before compressing on the fly, and serves a valid compressed response with zero SQLite writes

### Requirement: Static Website Compressed Validator, Caching, and HEAD/304 Parity
Compression-eligible non-`Range` website responses MUST emit `Vary: Accept-Encoding` even when uncompressed. Compressed responses MUST emit `Content-Encoding` and weak `ETag` (`W/"<etag>"`), match `HEAD` and `GET` headers (omitting `Content-Length` on `HEAD` and streamed `GET`s; exact `Content-Length` on buffered `<= 64 KiB` `GET`s), and mirror `ETag`, `Vary`, `Cache-Control`, and `Expires` on `304 Not Modified`.

#### Scenario: Eligible website responses emit Vary and weak ETag with HEAD/GET parity
- **WHEN** clients send `HEAD` and `GET` with `Accept-Encoding: zstd` for both a `4 KiB` and a `128 KiB` compressible `application/json` object, and also send `GET` without `Accept-Encoding`
- **THEN** both compressed `HEAD` and `GET` responses emit `Content-Encoding: zstd`, `ETag: W/"<etag>"`, and `Vary: Accept-Encoding`, the `4 KiB` `GET` emits the exact compressed `Content-Length` (always honoring the negotiated encoding even if incompressible), the `128 KiB` `GET` and both `HEAD` responses omit `Content-Length` (streaming chunked on `GET` with zero disk reads on `HEAD`), and the no-`Accept-Encoding` `GET` serves uncompressed bytes with strong `ETag`, exact `Content-Length`, and `Vary: Accept-Encoding`

#### Scenario: Conditional revalidation with weak ETag returns RFC-compliant 304 Not Modified
- **WHEN** a browser caches a compressed website response (`ETag: W/"<etag>"`, `Cache-Control: max-age=300`) and revalidates with `If-None-Match: W/"<etag>"` and `Accept-Encoding: zstd`, versus sending `If-Match: W/"<etag>"`
- **THEN** `If-None-Match` returns `304 Not Modified` with empty body, `ETag: W/"<etag>"`, `Last-Modified`, `Vary: Accept-Encoding`, `Cache-Control: max-age=300`, and any persisted `Expires`, while strong `If-Match` with a weak ETag fails with `412 Precondition Failed`

#### Scenario: Disabling website compression omits Vary and serves uncompressed responses
- **WHEN** the server starts with `--website-compression=off` and a client sends `GET` with `Accept-Encoding: zstd, gzip` for a `4 KiB` `text/html` object
- **THEN** the server responds with `200 OK`, uncompressed bytes, strong `ETag`, exact `Content-Length`, no `Content-Encoding`, and no `Vary: Accept-Encoding`
