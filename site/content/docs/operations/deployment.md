---
title: Deployment
weight: 1
---

SnowyS3 runs cleanly in containers and under systemd on bare metal or VMs. See [Installation](../../installation/) to install the binary or Linux packages, [TLS & Reverse Proxies](../tls-and-reverse-proxies/) to configure HTTPS and virtual-hosted domains, and [Storage Tiering](../storage-tiering/) for split-volume SSD/HDD layouts.

## Docker and containers

The official distroless container image at `ghcr.io/bgalush/snowys3` declares a `/data` volume and includes a built-in health check running `snowy healthcheck` against `/snowy/readyz`—no shell or `curl` required.

By default, SnowyS3 writes structured JSON diagnostic logs to standard error and append-only JSONL audit records to standard output, making it straightforward to route streams separately in log shippers like Fluent Bit, Vector, Promtail, or OpenTelemetry Collector:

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

The native `.deb`, `.rpm`, `.apk`, and Arch packages install `/etc/systemd/system/snowy.service` and a mode-0640 `/etc/snowy/snowy.env` file to protect secrets. The unit ships hardened by default—with privilege restriction, read-only system protection, isolated home access, write access limited to `/var/lib/snowy`, a 65,536 file-descriptor limit, and a 45-second stop timeout—and wires reload to `SIGHUP` for zero-downtime TLS and audit log reloads.

```sh
# Configure environment variables
sudoedit /etc/snowy/snowy.env

# Enable and start the service
sudo systemctl enable --now snowy.service
sudo journalctl -u snowy.service -f
```

If you store split volumes or file-backed audit logs outside `/var/lib/snowy`, grant the service write access with a systemd drop-in—see [Storage Tiering](../storage-tiering/) for the full split-volume `ReadWritePaths` example:

```sh
sudo systemctl edit snowy.service
```

```ini
[Service]
ReadWritePaths=/var/log/snowy
```
