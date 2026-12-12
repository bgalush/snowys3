---
title: Static Websites
weight: 4
---

SnowyS3 can serve static websites directly from any `cas`, `filetree`, or `memory` bucket on the same HTTP port as the S3 API, without exposing Control-Plane routes.

## Quick setup

1. Start `snowy serve` with a website base domain (for `<bucket>.<domain>` routing), custom domains, or both:
   ```sh
   snowy serve \
     --data-dir /var/lib/snowy \
     --website-domain sites.example.com \
     --website-custom-domains www.acme.com,docs.acme.com
   ```
2. Allow anonymous reads on the bucket (removing the default Public Access Block first) and configure an index and error document:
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

Your site is now served at `http://docs.sites.example.com/` (or `https://` behind a reverse proxy or native TLS).

---

## Single-port host routing

Because the S3 API, Control Plane, and static websites share one port, SnowyS3 evaluates the `Host` header in strict four-tier precedence:

1. **`<bucket>.<s3-domain>`** — Always serves the S3 REST API (virtual-hosted style).
2. **Primary server hosts** (`--public-url` host, bare `--s3-domain`, loopback, and bare IPs) — Always serve `/snowy*` Control-Plane endpoints and path-style S3.
3. **`<bucket>.<website-domain>`** — Routes exclusively to the static website handler for `<bucket>`.
4. **Custom domains** (`--website-custom-domains`, or an `--allowed-hosts` entry matching a bucket with website hosting configured) — Routes exclusively to the website handler for the bucket matching the exact hostname.

{{< callout type="warning" >}}
Website hosts **never** expose `/snowy*` Control-Plane or probe endpoints, and only accept unauthenticated `GET` and `HEAD` requests (other methods return `405 Method Not Allowed`).
{{< /callout >}}

`--website-domain` cannot collide with `--s3-domain` or your `--public-url` host.

---

## Redirects and routing rules

### Per-object redirects

Set `x-amz-website-redirect-location` on any object to issue a `301` redirect when fetched through the website handler:

```sh
snowy s3 cp ./moved.html s3://docs/old-page.html --website-redirect /new-page.html
```

Redirect targets must begin with `/`, `http://`, or `https://` (up to 2 KiB, with no control characters).

### Whole-bucket redirects and routing rules

Redirect every request to another host:

```sh
snowy bucket website set legacy-site \
  --redirect-all-host new.example.com \
  --redirect-all-protocol https
```

For conditional prefix or error-code redirects (up to 50 S3 `RoutingRules`), pass a JSON configuration file via `-f`:

```sh
snowy bucket website set docs -f ./website.json
```

Standard S3 `?website` XML (`GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`) is also supported for admin and bucket-owner callers.

---

## Serving behavior

- **Access enforcement:** Requests are checked against the bucket's anonymous access (`download` or `public`) and `RestrictPublicBuckets` *before* evaluating redirects or custom error pages. Blocked buckets return a plain `403 Forbidden` page with zero metadata leakage.
- **Directory index handling:** Requests to `/` or a prefix ending in `/` resolve `<prefix><IndexDocument>`. Requests to a prefix without a trailing slash redirect (`302`) to `<prefix>/` when an index document exists.
- **Error documents:** Missing keys return the configured `ErrorDocument` body while preserving the original `404` status code.
- **HTTP features:** Conditional `ETag`/`If-None-Match` (`304`), byte `Range` requests (`206`), persisted HTTP headers (`Cache-Control`, `Content-Type`, `Content-Encoding`, etc.), and dynamic `x-amz-expiration` headers all work with zero SQLite writes on reads.
- **Unsandboxed browser rendering:** Because website hosts run on isolated origins that never expose `/snowy`, static website responses omit `Content-Security-Policy: sandbox`. Direct S3 REST object reads always send `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` so untrusted HTML or SVG cannot run scripts against the control-plane origin (which also prevents Chromium's built-in viewer from rendering raw S3 PDF URLs inline). Use static website hosting whenever browsers need interactive HTML, JavaScript, or direct native PDF rendering.
- **Encryption:** `SSE-S3` objects are decrypted transparently; `SSE-C` objects cannot be served anonymously and return `400 Bad Request`.
