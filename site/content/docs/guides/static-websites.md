---
title: Static Websites
weight: 6
---

SnowyS3 can serve static websites directly from any CAS, filetree, or memory bucket on the same HTTP port as the S3 API, without exposing Control-Plane routes.

## Quick setup

1. Start `snowy serve` with a website base domain for `<bucket>.<domain>` routing, custom domains, or both:
   ```sh
   snowy serve \
     --data-dir /var/lib/snowy \
     --website-domain sites.example.com \
     --website-custom-domains www.acme.com,docs.acme.com
   ```
2. Remove the default Public Access Block, allow anonymous reads, and configure an index and error document:
   ```sh
   snowy bucket create docs --type cas
   snowy bucket public-access-block delete docs -y
   snowy bucket update docs --access download
   snowy bucket website set docs --index index.html --error 404.html
   ```
3. Upload your site files:
   ```sh
   snowy s3 cp ./dist/ s3://docs/ --recursive
   ```

Your site is now served at `http://docs.sites.example.com/`, or over HTTPS behind a reverse proxy or native TLS.

---

## Single-port host routing

Because the S3 API, Control Plane, and static websites share one port, SnowyS3 evaluates the `Host` header in strict four-tier precedence:

1. **Virtual-hosted S3** (`<bucket>.<s3-domain>`): Always serves the S3 REST API.
2. **Primary server hosts**: The `--public-url` host, bare `--s3-domain`, loopback, and bare IPs always serve `/snowy*` Control-Plane endpoints and path-style S3.
3. **Bucket website subdomains** (`<bucket>.<website-domain>`): Routes exclusively to the static website handler for that bucket.
4. **Custom domains**: Entries in `--website-custom-domains`, or an `--allowed-hosts` entry matching a bucket of the same name with website hosting configured, route exclusively to the matching bucket's website handler.

{{< callout type="warning" >}}
Website hosts **never** expose `/snowy*` Control-Plane or probe endpoints, and only accept unauthenticated `GET` and `HEAD` requests. Other methods fail with 405 Method Not Allowed.
{{< /callout >}}

`--website-domain` cannot collide with `--s3-domain` or your `--public-url` host.

---

## Redirects and routing rules

### Per-object redirects

Set `x-amz-website-redirect-location` on any object to issue a 301 redirect when fetched through the website handler:

```sh
snowy s3 cp ./moved.html s3://docs/old-page.html --website-redirect /new-page.html
```

Redirect targets must begin with `/`, `http://`, or `https://` and stay within 2 KiB with no control characters.

### Whole-bucket redirects and routing rules

Redirect every request to another host:

```sh
snowy bucket website set legacy-site \
  --redirect-all-host new.example.com \
  --redirect-all-protocol https
```

For conditional prefix or error-code redirects—up to 50 S3 routing rules—pass a JSON configuration file via `-f`:

```sh
snowy bucket website set docs -f ./website.json
```

Standard S3 `?website` XML endpoints are also supported for admin and bucket-owner callers.

---

## Serving behavior

- **Access enforcement:** Requests are checked against the bucket's anonymous access mode and `RestrictPublicBuckets` *before* evaluating redirects or custom error pages. Blocked buckets return a plain 403 Forbidden page with zero metadata leakage.
- **Directory index handling:** Requests to `/` or a prefix ending in `/` resolve the configured index document. Requests to a prefix without a trailing slash redirect with 302 to the trailing-slash path when an index document exists.
- **Error documents:** Missing keys return the configured error document body while preserving the original 404 status code.
- **HTTP features:** Conditional `ETag` and `If-None-Match` 304 responses, byte `Range` 206 requests, persisted HTTP headers such as `Cache-Control` and `Content-Type`, and dynamic `x-amz-expiration` headers all work with zero SQLite writes on reads.
- **Unsandboxed browser rendering:** Because website hosts run on isolated origins that never expose `/snowy`, static website responses omit `Content-Security-Policy: sandbox`. Direct S3 REST object reads always send `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` so untrusted HTML or SVG cannot run scripts against the control-plane origin (which also prevents Chromium's built-in viewer from rendering raw S3 PDF URLs inline). Use static website hosting whenever browsers need interactive HTML, JavaScript, or direct native PDF rendering.
- **Encryption:** SSE-S3 objects are decrypted transparently. SSE-C objects cannot be served anonymously and return 400 Bad Request.

### Response compression

Static website responses are compressed on the fly with zstd or gzip by default for compressible web assets—such as HTML, CSS, JavaScript, JSON, XML, SVG, WebAssembly, and uncompressed fonts—that are at least 1 KiB in size. SnowyS3 picks the encoding from the client's `Accept-Encoding` header (preferring zstd when quality weights are equal) and emits `Vary` and weak `ETag` headers so browsers and caches revalidate cleanly.

- **Scope:** Compression applies to normal website objects and custom error documents across all storage backends, including transparently decrypted SSE-S3 objects. S3 API reads are never compressed and always return stored bytes verbatim.
- **When compression is skipped:** Pre-compressed uploads that already have a `Content-Encoding` header, byte-range requests, files smaller than the minimum threshold, and binary or already-compressed formats (such as PNG, JPEG, WebP, video, audio, archives, and WOFF2 fonts) are served as stored without on-the-fly compression. SnowyS3 always looks up the exact requested key and never probes sibling `.zst` or `.gz` objects.
- **Disabling or tuning:** If an edge reverse proxy or CDN already handles compression, pass `--website-compression=off` to `snowy serve` to disable built-in compression. You can also adjust the encoding preference order with `--website-compression` or change the size threshold with `--website-compression-min-bytes`; see [Configuration](../../reference/configuration/#networking-and-tls) for defaults and environment variables.
