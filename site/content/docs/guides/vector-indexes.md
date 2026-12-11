---
title: Vector Indexes
weight: 6
aliases:
  - /docs/vector-indexes/
---

SnowyS3 includes pure-Go, per-bucket vector indexes powered by `sqlite-vec` with no external services. Store `float32` embeddings alongside your S3 objects, run metadata pre-filtered similarity queries, and automatically clean up linked vectors when objects are permanently deleted.

{{< callout type="info" >}}
SnowyS3 stores and searches precomputed `float32` embeddings supplied by your app or an external sidecar—it does not bundle ML models or tokenizers.
{{< /callout >}}

## Quickstart with the CLI

Every `snowy bucket vector` (alias `vectors`) command targets `--index default` unless specified otherwise:

```sh
# Create a 3-dimension cosine index on bucket "docs" (match your embedding model's dimension in production, e.g. 768)
snowy bucket vector index create docs \
  --dimension 3 \
  --metric cosine \
  --non-filterable-key excerpt

# Upsert a single vector linked to an S3 object
snowy bucket vector put docs \
  --key "2026/report.pdf#0" \
  --vector '[0.1, 0.2, 0.3]' \
  --object-key "2026/report.pdf" \
  --metadata '{"category":"tax","year":2026,"excerpt":"Schedule C summary..."}'

# Run a pre-filtered similarity search (or pass --vector-file query.json)
snowy bucket vector query docs \
  --vector '[0.12, 0.19, 0.31]' \
  --top-k 5 \
  --max-distance 0.35 \
  --filter '{"category":"tax"}'

# Bulk-upsert from JSONL or stdin (auto-chunks into 500-item batches)
snowy bucket vector put docs -f embeddings.jsonl
```

---

## How storage is isolated

Vector indexes work across `cas`, `filetree`, and `memory` buckets without slowing down S3 object operations:

- **Lazy persistent database (`cas` and `filetree`):** Indexes live in `<data-dir>/vectors/vectors.sqlite` (override with `--vectors-dir` for fast SSD/NVMe storage). Neither the directory nor the file is created until you create your first persistent index—servers that don't use vectors pay zero overhead.
- **In-RAM storage (`memory`):** Memory buckets run the same engine in an ephemeral `:memory:` database that shares the global `--memory-max-bytes` cap and resets on restart.
- **Per-index isolation:** Each named index has its own metadata and vector tables, so multiple indexes on the same bucket can use different dimensions and distance metrics independently. Dropping an index or bucket frees its tables immediately.

---

## Schema rules and limits

| Property | Rules |
| :--- | :--- |
| **Index name** | Lowercase slug `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$` (`default` in CLI). |
| **Vector type & dimension** | `float32` (`4 × dimension` bytes), immutable dimension `1..4096`. |
| **Distance metric** | Immutable `cosine` (`[0, 2]`, rejects zero-norm vectors) or `euclidean` (`[0, +Inf)`). |
| **Non-filterable keys** | Up to `100` immutable metadata keys stored and returned on reads, but rejected (`422`) if referenced in a query `filter`. |
| **Batch upsert (`/put`)** | `1..500` items per call (`32 MiB` body limit). Keys `1..1024` UTF-8 bytes, JSON metadata `<= 40 KiB`, optional `object_key`, `version_id`, and `content_hash`. Re-upserting an existing key replaces it atomically. |
| **Batch get / delete** | `1..100` keys per call. |
| **Query (`/query`)** | `top_k` in `1..1000` (default `10`), optional inclusive `max_distance`, `return_distance` (default `true`), `return_metadata` (default `true`), `return_vector` (default `false`). |

---

## Metadata pre-filtering

Query filters are evaluated **before** top-K similarity selection (true pre-filtering, so you never lose results to post-filter truncation):

| Operator | Example | Behavior |
| :--- | :--- | :--- |
| Implicit equality | `{"category": "tax"}` | Shorthand for `$eq`. |
| `$eq`, `$ne` | `{"approved": {"$eq": true}}` | Strict JSON type equality (`true` never matches `1`). |
| `$gt`, `$gte`, `$lt`, `$lte` | `{"year": {"$gte": 2025}}` | Numeric or lexicographical string comparison with strict type matching. |
| `$in`, `$nin` | `{"status": {"$in": ["open", "review"]}}` | Membership in a non-empty scalar array. |
| `$startsWith` | `{"path": {"$startsWith": "2026/"}}` | Exact case-sensitive literal prefix match (`%` and `_` are literal). |
| `$and`, `$or` | `{"$and": [{...}, {...}]}` | Logical conjunction or disjunction over non-empty arrays. |

Filters allow up to `100` predicate nodes and nesting depth `8`. Unknown `$` operators, bad types, or references to `non_filterable_metadata_keys` fail with `422 Unprocessable Entity`.

---

## REST API and permissions

All vector routes live under `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` and authenticate with Control-Plane Bearer tokens. Authorization is checked before body validation, and raw floats and metadata are never logged.

| Endpoint | Purpose | Allowed roles / grants |
| :--- | :--- | :--- |
| `GET .../indexes`, `GET .../indexes/{index}` | List or inspect indexes | `admin`, owner, `auditor`, or any bucket grant |
| `POST .../indexes`, `DELETE .../indexes/{index}` | Create or drop an index | `admin`, owner, or `manage` |
| `POST .../indexes/{index}/put` | Batch upsert (`1..500`) | `admin`, owner, or `write` |
| `POST .../indexes/{index}/get`, `.../query` | Fetch by key or run top-K search | `admin`, owner, or `read` |
| `GET .../indexes/{index}/items` | Paginated key listing | `admin`, owner, or `list` |
| `POST .../indexes/{index}/delete` | Batch delete (`1..100`) | `admin`, owner, or `delete` |

Mutating vector endpoints participate in `--audit-mode=strict` pre-mutation checks.

---

## Lifecycle, quotas, and scale

### Automatic cleanup on S3 delete

When vectors include `object_key` (and optionally `version_id`), SnowyS3 automatically removes them through a bounded background worker (`4096`-item queue, drained on shutdown) whenever the backing S3 object is **permanently deleted** (unversioned delete, `?versionId=` delete, or permanent lifecycle expiration).

`PutObject` overwrites, versioned delete markers, and `RenameObject` leave existing vectors intact so embedding sidecars can replace chunks cleanly.

### Bucket deletion, disk floors, and backups

- **Bucket deletion:** Non-force bucket deletion fails with `409` if any vector index still holds vectors (empty indexes drop automatically). Force delete drops all indexes after Object Lock checks succeed.
- **Quotas:** Persistent vectors do not count against S3 bucket byte/object quotas, but `/put` enforces `--disk-min-free-bytes` on `--vectors-dir` (`507 InsufficientStorage` when low).
- **Backups and restore:** `snowy backup` snapshots `snowy.sqlite` only so large embeddings don't bloat metadata backups—back up `--vectors-dir` separately, replicate `vectors.sqlite` continuously with [Litestream](../../operations/backups-and-restore/#continuous-sqlite-replication-with-litestream), or re-embed from S3 objects. Both startup and `snowy restore` reconcile `vectors.sqlite` against surviving buckets and drop orphaned indexes.

### Homelab scale expectations

`sqlite-vec` runs exact brute-force scans with **100% recall**, no index build time, and low memory overhead. Expect roughly single-digit to low-double-digit millisecond queries at typical per-bucket sizes (around 10k–100k `768d` vectors, e.g., ~9 ms at 10k and ~22 ms at 25k on modern CPUs). Keep searches fast by splitting unrelated collections into separate indexes, placing `--vectors-dir` on SSD/NVMe, and using selective metadata pre-filters.

---

## External embedding sidecar pattern

Pair bucket event notifications with the vector API to run a lightweight stateless embedder alongside SnowyS3 and Ollama (or any OpenAI-compatible `/v1/embeddings` API):

```text
S3 PutObject ──► SnowyS3 ──(webhook: s3:ObjectCreated:*)──► embedder sidecar
                   ▲                                              │
                   │                                              ├── 1. GET object via S3
                   │                                              ├── 2. POST /api/embed (Ollama / OpenAI)
                   └─── 3. POST /vectors/indexes/default/put ─────┘
```

### 1. Docker Compose stack

```yaml
services:
  snowy:
    image: ghcr.io/bgalush/snowys3:latest
    ports:
      - "9000:9000"
    environment:
      SNOWY_SERVER_LISTEN: ":9000"
      SNOWY_SERVER_DATA_DIR: "/data"
      SNOWY_SERVER_MASTER_KEY_FILE: "/run/secrets/snowy_master_key"
      SNOWY_SERVER_WEBHOOK_ALLOW_HTTP: "true"
      SNOWY_SERVER_WEBHOOK_ALLOWED_CIDRS: "172.16.0.0/12,10.0.0.0/8"
    volumes:
      - snowy-data:/data
      - ./secrets/master.key:/run/secrets/snowy_master_key:ro

  ollama:
    image: ollama/ollama:latest
    volumes:
      - ollama-models:/root/.ollama

  embedder:
    build: ./embedder
    depends_on: [snowy, ollama]
    environment:
      SNOWY_ADDR: "http://snowy:9000"
      SNOWY_TOKEN: "${EMBEDDER_BEARER_TOKEN}"
      SNOWY_ACCESS_KEY_ID: "${EMBEDDER_S3_ACCESS_KEY}"
      SNOWY_SECRET_ACCESS_KEY: "${EMBEDDER_S3_SECRET_KEY}"
      OLLAMA_URL: "http://ollama:11434"
      EMBED_MODEL: "embeddinggemma"
      VECTOR_INDEX: "default"

volumes:
  snowy-data:
  ollama-models:
```

### 2. Provision the bucket, service account, and webhook

```sh
snowy bucket create docs --type cas
snowy bucket vector index create docs --dimension 768 --metric cosine

snowy user create embedder-bot --kind service --role member
snowy bucket grant set docs embedder-bot --permissions read,write
snowy token create embedder-api --user embedder-bot
snowy key create embedder-s3 --user embedder-bot --grants docs:read

snowy webhook create embedder-hook --url http://embedder:8080/events
snowy bucket notification set docs --target embedder-hook --event 's3:ObjectCreated:*' --suffix .md
```

### 3. Minimal sidecar handler (`embedder/app.py`)

```python
import os, urllib.parse
import boto3, requests
from fastapi import FastAPI, Request

app = FastAPI()

SNOWY_ADDR = os.environ["SNOWY_ADDR"]
SNOWY_TOKEN = os.environ["SNOWY_TOKEN"]
OLLAMA_URL = os.environ["OLLAMA_URL"]
EMBED_MODEL = os.environ.get("EMBED_MODEL", "embeddinggemma")
VECTOR_INDEX = os.environ.get("VECTOR_INDEX", "default")

s3 = boto3.client(
    "s3",
    endpoint_url=SNOWY_ADDR,
    aws_access_key_id=os.environ["SNOWY_ACCESS_KEY_ID"],
    aws_secret_access_key=os.environ["SNOWY_SECRET_ACCESS_KEY"],
    region_name="us-east-1",
)

@app.post("/events")
async def on_s3_event(req: Request):
    payload = await req.json()
    for record in payload.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        obj = record["s3"]["object"]
        key = urllib.parse.unquote_plus(obj["key"])
        version_id = obj.get("versionId", "")

        text = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8", errors="replace")

        emb = requests.post(
            f"{OLLAMA_URL}/api/embed",
            json={"model": EMBED_MODEL, "input": text[:8000]},
            timeout=30,
        )
        emb.raise_for_status()

        put = requests.post(
            f"{SNOWY_ADDR}/snowy/api/v1/buckets/{bucket}/vectors/indexes/{VECTOR_INDEX}/put",
            headers={"Authorization": f"Bearer {SNOWY_TOKEN}"},
            json={
                "items": [{
                    "key": f"{key}#0",
                    "vector": emb.json()["embeddings"][0],
                    "object_key": key,
                    "version_id": version_id,
                    "metadata": {"path": key, "bytes": len(text)},
                }]
            },
            timeout=30,
        )
        put.raise_for_status()
    return {"ok": True}
```
