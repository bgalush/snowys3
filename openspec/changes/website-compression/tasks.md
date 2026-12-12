# Tasks

## 1. Dependency and Storage Validator Foundation

- [x] 1.1 Add `github.com/klauspost/compress` to `go.mod` / `go.sum`, document its license in `THIRD_PARTY_NOTICES.md`, and verify `CGO_ENABLED=0 go build ./...` compiles cleanly.
- [x] 1.2 Extend `storage.NotModifiedError` in `internal/storage/errors.go` with `Size`, `ContentType`, `ContentEncoding`, `CacheControl`, and `Expires` fields, populate them in `storage.EvaluatePreconditions` (`internal/storage/meta.go`), and update `internal/storage/meta_test.go` to verify all metadata fields round-trip on `If-None-Match` and `If-Modified-Since` `304` results (`go test -race ./internal/storage/...`).

## 2. Website Compression Engine and Decoupled Handler Config

- [x] 2.1 Implement `internal/s3/website_compression.go` with `WebsiteCompressionConfig`, `ParseWebsiteCompressionEncodings`, RFC 9110 `Accept-Encoding` negotiation (quality values, `*`, explicit `q=0`, tie-break by server encoding order), curated compressible MIME allowlist, `Vary` token helper, and `sync.Pool`-backed `zstd` (`SpeedDefault`, concurrency `1`) and `gzip` (level `5`) encoders; verify comprehensive unit tests in `internal/s3/website_compression_test.go` pass (`go test -race ./internal/s3/...`).
- [x] 2.2 Decouple `s3.NewWebsiteHandler` in `internal/s3/website_serve.go` from `s3.Config` into `s3.WebsiteHandlerConfig`, unify `serveGetObject` and `tryServeErrorDocument` body-priming/streaming into a shared helper with two-path `<= 64 KiB` buffered (`Content-Length`) and `> 64 KiB` streamed compression (abort-safe without closing the compressor on mid-stream read errors), wire `HEAD` and `304 Not Modified` parity (`Vary`, weak `ETag`, `Cache-Control`, `Expires`), and update `internal/server/server.go` to pass `WebsiteHandlerConfig`; verify unit tests in `internal/s3/` and `internal/server/` pass (`go test -race ./internal/s3/... ./internal/server/...`).

## 3. Server Configuration, CLI Flags, Completions, and Documentation

- [x] 3.1 Add `WebsiteCompression []string` (`nil` = default `[zstd, gzip]`, empty slice = `off`) and `WebsiteCompressionMinBytes *int64` (`nil` = default `1024`) to `config.HTTPConfig` (`internal/config/config.go`), validate in `internal/server/server.go`, wire `--website-compression` / `SNOWY_SERVER_WEBSITE_COMPRESSION` and `--website-compression-min-bytes` / `SNOWY_SERVER_WEBSITE_COMPRESSION_MIN_BYTES` with validation and shell completions in `internal/cli/config.go` and `internal/cli/cli.go`, and verify precedence, `off`, ordering, and invalid-input errors in `internal/cli/cli_test.go` and `internal/server/server_test.go` (`go test -race ./internal/cli/... ./internal/server/...`).
- [x] 3.2 Document `--website-compression` and `--website-compression-min-bytes` in `site/content/docs/guides/static-websites.md` and `site/content/docs/reference/configuration.md` following repo prose style, and verify `mise run docs:build` succeeds cleanly.

## 4. End-to-End Integration and Full Verification

- [ ] 4.1 Add Static Website Hosting compression integration tests in `tests/integration/website_test.go` covering `cas`, `filetree`, and `memory` backends (with `DisableCompression: true` HTTP transport): `zstd`/`gzip` `q`-value & tie-break negotiation, buffered `<= 64 KiB` exact `Content-Length` vs streamed `> 64 KiB` chunked transfer, `HEAD`/`GET`/`304` weak `ETag` + `Vary` + `Cache-Control`/`Expires` parity, strong `If-Match` `412` on weak ETag, `SSE-S3` transparent decrypt+compress, custom `ErrorDocument` compression vs synthetic HTML non-compression, skipping pre-encoded/`Range`/small/binary objects, literal key lookup without sibling `.gz` probing, `--website-compression=off`, and S3 REST `GetObject` remaining uncompressed (`go test -race ./tests/integration -run TestWebsite`).
- [ ] 4.2 Run the full quality gate (`mise run check`) to verify formatting, `go vet`, `golangci-lint`, strict OpenSpec validation, race tests, and `CGO_ENABLED=0` binary build all pass.

## Workflow follow-up

- Archive the change (`openspec archive`) and sync delta specs into `openspec/specs/` once implementation is reviewed and complete.
