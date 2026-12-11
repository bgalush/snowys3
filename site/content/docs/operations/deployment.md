---
title: Deployment
weight: 1
---

SnowyS3 runs cleanly in containers, under systemd on bare metal or VMs, and behind standard reverse proxies.

## Docker and containers

The official distroless container image (`ghcr.io/bgalush/snowys3`) declares `VOLUME /data` and includes a built-in `HEALTHCHECK` running `snowy healthcheck` against `/snowy/readyz`—no shell or `curl` required.

By default, SnowyS3 writes structured JSON diagnostic logs to standard error and append-only JSONL audit records to standard output, making it straightforward to route streams separately in container log shippers (Fluent Bit, Vector, Promtail, or OpenTelemetry Collector):

```sh
# Standard production container: JSON diagnostics on stderr, mutation audit JSONL on stdout
docker run --rm -p 9000:9000 \
  -v snowy-data:/data \
  -e SNOWY_SERVER_LOG_LEVEL=info \
  -e SNOWY_SERVER_AUDIT_LEVEL=mutations \
  ghcr.io/bgalush/snowys3:latest
```

For high-assurance deployments requiring local audit durability alongside container stdout, pair a rotating file sink with stdout quorum in strict mode:

```sh
docker run --rm -p 9000:9000 \
  -v snowy-data:/data \
  -v snowy-audit:/var/log/snowy \
  -e SNOWY_SERVER_AUDIT_LEVEL=all \
  -e SNOWY_SERVER_AUDIT_MODE=strict \
  -e SNOWY_SERVER_AUDIT_LOG_PATH=/var/log/snowy/audit.jsonl \
  -e SNOWY_SERVER_AUDIT_STDOUT=true \
  ghcr.io/bgalush/snowys3:latest
```

---

## Linux systemd

The native `.deb`, `.rpm`, `.apk`, and Arch packages install `/etc/systemd/system/snowy.service` and `/etc/snowy/snowy.env` (mode `0640` to protect secrets). The unit ships hardened by default (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `ReadWritePaths=/var/lib/snowy`, `LimitNOFILE=65536`, `TimeoutStopSec=45s`) and wires `ExecReload` to `SIGHUP` for zero-downtime TLS and audit log reloads.

```sh
# Configure environment variables
sudoedit /etc/snowy/snowy.env

# Enable and start the service
sudo systemctl enable --now snowy.service
sudo journalctl -u snowy.service -f
```

If you store split volumes or file-backed audit logs outside `/var/lib/snowy`, grant the service write access with a systemd drop-in:

```sh
sudo systemctl edit snowy.service
```

```ini
[Service]
ReadWritePaths=/mnt/nvme/snowy-db /mnt/nas/snowy-cas /mnt/nas/snowy-buckets /mnt/backup/snowy-backups /var/log/snowy
```

---

## TLS and reverse proxies

### Native TLS

Serve HTTPS directly (TLS 1.2+) by passing both `--tls-cert` and `--tls-key`:

```sh
snowy serve \
  --listen :443 \
  --data-dir /var/lib/snowy \
  --tls-cert /etc/snowy/fullchain.pem \
  --tls-key /etc/snowy/privkey.pem
```

- **Zero-downtime certificate reload:** Send `SIGHUP` (or run `systemctl reload snowy.service`) after renewing certificates on disk. If the new files fail to load, SnowyS3 logs an error and keeps serving the previous certificate.
- **HSTS:** Native TLS emits `Strict-Transport-Security: max-age=31536000` by default (adjust or disable with `--hsts-max-age=0`). It is never emitted over plain HTTP.

### Behind Caddy, Nginx, or Traefik

When terminating TLS at a reverse proxy:

- Set `--public-url https://s3.example.com` so SnowyS3 knows its external base URL (also used to build browser device login `verification_uri` links).
- Set `--s3-domain s3.example.com` if you want virtual-hosted-style S3 URLs (`photos.s3.example.com`).
- Set `--website-domain` or `--website-custom-domains` if serving [Static Websites](../../guides/static-websites/) on the same port.
- Set `--trusted-proxies` to your proxy's IP or CIDR (defaults to `127.0.0.1/8,::1/128`) so `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` are accepted only from your proxy (ensuring browser login URLs and `Secure` session cookies work safely behind TLS termination).
- Set `--allowed-hosts` if accessing the Control Plane over extra hostnames or LAN IPs (for example, `nas.local,192.168.1.50`). Virtual-hosted S3 and website hosts never expose `/snowy*` routes.

{{< callout type="warning" >}}
Configure your reverse proxy to **preserve the raw `Host` header** and **disable URL path normalization**. Rewriting `Host` or collapsing `//` in object keys will break S3 SigV4 signature verification.
{{< /callout >}}
