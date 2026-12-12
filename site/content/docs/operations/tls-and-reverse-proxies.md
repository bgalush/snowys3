---
title: TLS & Reverse Proxies
weight: 2
---

SnowyS3 can terminate HTTPS natively with zero-downtime certificate reloads, or run behind a reverse proxy such as Caddy, Nginx, or Traefik.

## Native TLS

Serve HTTPS directly with TLS 1.2 or newer by passing both `--tls-cert` and `--tls-key`:

```sh
snowy serve \
  --listen :443 \
  --data-dir /var/lib/snowy \
  --tls-cert /etc/snowy/fullchain.pem \
  --tls-key /etc/snowy/privkey.pem
```

- **Zero-downtime certificate reload:** Send `SIGHUP` or run `systemctl reload snowy.service` after renewing certificates on disk. If the new files fail to load, SnowyS3 logs an error and keeps serving the previous certificate.
- **HSTS:** Native TLS emits `Strict-Transport-Security: max-age=31536000` by default; adjust or disable it with `--hsts-max-age=0`. It is never emitted over plain HTTP.

---

## Reverse proxies

When terminating TLS at a reverse proxy, pass the external host and proxy settings to `snowy serve`:

```sh
snowy serve \
  --data-dir /var/lib/snowy \
  --public-url https://s3.example.com \
  --s3-domain s3.example.com \
  --trusted-proxies 127.0.0.1/8,::1/128
```

- **`--public-url`**: Tells SnowyS3 its external base URL, including links shown during browser device login.
- **`--s3-domain`**: Enables virtual-hosted-style S3 URLs such as `photos.s3.example.com`.
- **`--website-domain` and `--website-custom-domains`**: Enables [Static Websites](../../guides/static-websites/) on the same port.
- **`--trusted-proxies`**: Limits which proxy IPs or CIDRs may supply `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` so browser login URLs and secure session cookies work safely behind TLS termination.
- **`--allowed-hosts`**: Allows extra Control-Plane hostnames or LAN IPs such as `nas.local` or `192.168.1.50`. Virtual-hosted S3 and website hosts never expose `/snowy*` routes.

{{< callout type="warning" >}}
Configure your reverse proxy to **preserve the raw `Host` header** and **disable URL path normalization**. Rewriting `Host` or collapsing `//` in object keys will break S3 SigV4 signature verification.
{{< /callout >}}

### Caddy

Caddy preserves the incoming `Host` header, forwards `X-Forwarded-*` headers, and streams uploads and downloads without buffering by default:

```caddyfile
s3.example.com, *.s3.example.com {
    reverse_proxy 127.0.0.1:9000
}
```

Wildcard hosts such as `*.s3.example.com` require a DNS-01 ACME plugin in Caddy for automatic TLS certificates.

### Nginx

In Nginx, disable slash collapsing with `merge_slashes off`, omit any trailing URI path on `proxy_pass` so Nginx forwards the un-normalized request URI verbatim, preserve `$http_host`, and disable body size limits and request buffering for large S3 streams:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name s3.example.com *.s3.example.com;

    ssl_certificate     /etc/ssl/certs/s3.example.com.pem;
    ssl_certificate_key /etc/ssl/private/s3.example.com.key;

    merge_slashes off;
    client_max_body_size 0;

    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_request_buffering off;
        proxy_buffering off;
    }
}
```

### Traefik

When routing through Traefik, keep `passHostHeader: true` (the default) and ensure no `PathPrefix` stripping or `ReplacePath` middleware rewrites the incoming S3 path before forwarding to SnowyS3.
