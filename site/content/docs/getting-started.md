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
- **OpenAPI 3.1 Spec:** `http://127.0.0.1:9000/snowy/openapi.json`
- **Health & Readiness Probes:** `/snowy/healthz` and `/snowy/readyz`

## Container Image

Multi-architecture (`linux/amd64`, `linux/arm64`) distroless images are published to GitHub Container Registry:

```sh
docker run --rm -p 9000:9000 ghcr.io/bgalush/snowys3:latest serve --dev
```
