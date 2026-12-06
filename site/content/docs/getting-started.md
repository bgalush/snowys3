---
title: Getting Started
weight: 1
---

## Quick Start

Start an ephemeral development server on `http://127.0.0.1:9000`:

```sh
snowy serve --dev
```

- **Control Plane & Status:** `http://127.0.0.1:9000/snowy`
- **OpenAPI 3.1 Spec:** `http://127.0.0.1:9000/snowy/api/v1/openapi.json`
- **Health & Readiness Probes:** `/snowy/healthz` and `/snowy/readyz`

## Container Image

Multi-architecture (`linux/amd64`, `linux/arm64`) distroless images are published to GitHub Container Registry.

Persistent startup with a mounted data volume:

```sh
docker run --rm -p 9000:9000 -v snowy-data:/data ghcr.io/bgalush/snowys3:latest
```

Ephemeral development mode (clearing `SNOWY_SERVER_DATA_DIR` so `--dev` uses a temporary directory):

```sh
docker run --rm -p 9000:9000 -e SNOWY_SERVER_DATA_DIR= ghcr.io/bgalush/snowys3:latest serve --dev
```
