---
title: Vector Indexes
weight: 8
---

SnowyS3 includes pure-Go (`CGO_ENABLED=0`), per-bucket named vector indexes powered by `modernc.org/sqlite/vec` (`sqlite-vec`) with zero external runtime dependencies. Store `float32` embeddings alongside your S3 objects, run AWS S3 Vectors-aligned metadata pre-filtered similarity queries, and clean up linked vectors automatically when S3 objects are permanently deleted.

## Architecture & Isolation

Vector indexes work uniformly across `cas`, `filetree`, and `memory` buckets while isolating vector storage from S3 hot-path metadata:

- **Lazy Persistent Storage (`cas` and `filetree`):** Persistent vector indexes live in a dedicated `<data-dir>/vectors/vectors.sqlite` database (override with `--vectors-dir` / `SNOWY_SERVER_VECTORS_DIR`), configured with `PRAGMA page_size=16384`, WAL mode, `PRAGMA synchronous=NORMAL`, and its own serialized write gate. Neither `vectors/` nor `vectors.sqlite` is created until a persistent bucket creates its first vector index—existing deployments that do not use vectors incur zero disk files, zero `db/snowy.sqlite` migrations, and zero S3 write overhead. Once initialized, SnowyS3 stamps `vectors/.snowy-layout-version` (`{"version":1}`, mode `0600`).
- **Ephemeral In-RAM Storage (`memory`):** `memory` buckets execute the identical SQLite/`vec0` engine against a private in-process `:memory:` database. Vector operations on `memory` buckets perform zero disk writes, reset cleanly on server restart, and reserve estimated RAM bytes against the global `--memory-max-bytes` pool (returning `403 QuotaExceeded` without eviction when exhausted).
- **Per-Index Table Isolation:** Each named index owns a dedicated `idx_<id>_items` metadata table and `idx_<id>_vec` (`vec0`) virtual table inside `vectors.sqlite`. Multiple indexes on the same bucket can independently choose different dimensions, distance metrics, and non-filterable metadata keys, and deleting an index or bucket drops its tables immediately inside one transaction.

{{< callout type="info" >}}
SnowyS3 stores and queries precomputed `float32` embeddings supplied by your applications or an external embedding sidecar. It does not bundle ML inference, tokenizers, or model weights inside the `snowy` binary.
{{< /callout >}}

---

## Index Schema, Validation & Distance Semantics

| Property | Rules & Bounds |
| :--- | :--- |
| **Index name** | Resource slug `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$` (`2`–`63` characters). The CLI defaults `--index` to `default`. |
| **Data type** | `float32` (stored as compact little-endian IEEE-754 BLOBs, `4 × dimension` bytes). |
| **Dimension** | Immutable integer in `1..4096`. |
| **Distance metric** | Immutable `cosine` (`1 - cos(a, b)`, range `[0, 2]`; zero-norm vectors rejected) or `euclidean` (standard L2 `sqrt(sum((a_i - b_i)^2))`, range `[0, +Inf)`). |
| **Index mode** | `standard` (vector-only v1 mode). |
| **`non_filterable_metadata_keys`** | Immutable list of up to `100` metadata keys that are stored and returned on reads/queries (`return_metadata: true`) but rejected with `422` if referenced inside a query `filter`. |
| **Batch upsert (`/put`)** | `1..500` items per request (`32 MiB` HTTP body cap). Validated atomically upfront before mutating storage: non-empty `key` (`1..1024` UTF-8 bytes, no NUL, no duplicate keys within a batch), `len(vector) == dimension`, finite floats, non-zero L2 norm for `cosine`, JSON object `metadata` `<= 40 KiB`, and optional `object_key` (`<= 1024` B), `version_id` (`<= 256` B), and `content_hash` (`<= 128` B). Re-upserting an existing `key` atomically replaces its vector and metadata. |
| **Batch get / delete (`/get`, `/delete`)** | `1..100` keys per request. |
| **Similarity query (`/query`)** | `top_k` in `1..1000` (default `10`), optional inclusive `max_distance` (`>= 0`; `<= 2` on `cosine`), `return_distance` (default `true`), `return_metadata` (default `true`), and `return_vector` (default `false`). |

---

## Metadata Pre-Filtering

Queries accept an optional AWS S3 Vectors-aligned JSON `filter` object evaluated **before** top-K similarity selection (true pre-filtering—never post-filtering that silently returns fewer than `top_k` matches):

| Operator | Syntax | Behavior |
| :--- | :--- | :--- |
| Implicit equality | `{"category": "tax"}` | Equivalent to `{"category": {"$eq": "tax"}}`. |
| `$eq`, `$ne` | `{"approved": {"$eq": true}}` | Strict JSON type equality (`true` never matches integer `1`). |
| `$gt`, `$gte`, `$lt`, `$lte` | `{"year": {"$gte": 2025}}` | Numeric or lexicographical string comparison with strict type matching. |
| `$in`, `$nin` | `{"status": {"$in": ["open", "review"]}}` | Membership against a non-empty JSON array of scalars. |
| `$startsWith` | `{"path": {"$startsWith": "2026/"}}` | Exact case-sensitive literal prefix match on JSON strings (`%` and `_` are treated literally, not as SQL wildcards). |
| `$and`, `$or` | `{"$and": [ {...}, {...} ]}` | Logical conjunction/disjunction over non-empty filter arrays. |

### Safety Bounds

- Maximum `100` predicate nodes and maximum nesting depth `8`.
- Unknown `$` operators, malformed types, and references to keys listed in `non_filterable_metadata_keys` fail with `422 Unprocessable Entity`.
- All JSON paths (`$."key"`) and values are bound as SQL parameters; raw metadata keys are never interpolated into SQL statements.

```json
{
  "$and": [
    { "category": "tax" },
    { "approved": true },
    { "year": { "$gte": 2024 } },
    { "path": { "$startsWith": "2026/" } }
  ]
}
```

---

## Control-Plane API & RBAC

All vector routes are mounted under `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` and authenticate exclusively with Control-Plane Bearer tokens (`Authorization: Bearer snowy_tok_...`). Authorization is always enforced before request body validation (`403` before `422`), and raw vector floats and metadata bodies are never written to audit or diagnostic logs.

| Method & Path | Purpose | Allowed Principals | Audit Category |
| :--- | :--- | :--- | :--- |
| `GET /snowy/api/v1/buckets/{bucket}/vectors/indexes` | Paginated list of indexes (`?limit=`, `?cursor=`) | `admin`, bucket owner, `auditor`, or any `bucket_grants` collaborator | `control` |
| `POST /snowy/api/v1/buckets/{bucket}/vectors/indexes` | Create a named vector index (`201 Created`, `409` on duplicate) | `admin`, bucket owner, or `manage` grant | `control` |
| `GET /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}` | Inspect index schema and `vector_count` | `admin`, bucket owner, `auditor`, or any `bucket_grants` collaborator | `control` |
| `DELETE /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}` | Drop index and all stored vectors (`204 No Content`) | `admin`, bucket owner, or `manage` grant | `control` |
| `POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/put` | Atomic batch upsert of `1..500` vectors (`32 MiB` cap) | `admin`, bucket owner, or `write` grant | `data_mutation` |
| `POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/get` | Batch fetch up to `100` vectors by key | `admin`, bucket owner, or `read` grant | `data_read` |
| `GET /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/items` | Paginated key list (`?limit=`, `?cursor=`, `?prefix=`, `?return_metadata=`) | `admin`, bucket owner, or `list` grant | `data_read` |
| `POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/delete` | Batch delete up to `100` vectors by key | `admin`, bucket owner, or `delete` grant | `data_mutation` |
| `POST /snowy/api/v1/buckets/{bucket}/vectors/indexes/{index}/query` | Top-K nearest-neighbor search with optional `filter` and `max_distance` | `admin`, bucket owner, or `read` grant | `data_read` |

All mutating vector routes participate in `--audit-mode=strict` pre-mutation `intent` quorum checks (`503 Service Unavailable` if all audit sinks fail).

### REST API Example

```sh
# 1. Create the default 3-dimensional cosine index on bucket "docs"
curl -sS -X POST "$SNOWY_ADDR/snowy/api/v1/buckets/docs/vectors/indexes" \
  -H "Authorization: Bearer $SNOWY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "default",
    "dimension": 3,
    "distance_metric": "cosine",
    "non_filterable_metadata_keys": ["excerpt"]
  }'

# 2. Upsert vectors linked to S3 objects
curl -sS -X POST "$SNOWY_ADDR/snowy/api/v1/buckets/docs/vectors/indexes/default/put" \
  -H "Authorization: Bearer $SNOWY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "items": [
      {
        "key": "2026/tax-return.pdf#0",
        "vector": [0.92, 0.31, 0.24],
        "object_key": "2026/tax-return.pdf",
        "metadata": {
          "category": "tax",
          "year": 2026,
          "excerpt": "Schedule C summary..."
        }
      }
    ]
  }'

# 3. Run a pre-filtered cosine similarity query with a distance cutoff
curl -sS -X POST "$SNOWY_ADDR/snowy/api/v1/buckets/docs/vectors/indexes/default/query" \
  -H "Authorization: Bearer $SNOWY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "vector": [0.90, 0.35, 0.25],
    "top_k": 5,
    "max_distance": 0.25,
    "filter": { "$and": [ { "category": "tax" }, { "year": { "$gte": 2025 } } ] }
  }'
```

---

## CLI Workflow (`snowy bucket vectors`)

Every `snowy bucket vectors` command targets `--index default` unless overridden, supports `-o table|json|yaml` and `-q/--quiet`, and maps errors to SnowyS3's structured exit codes (`0`–`5`):

```sh
# Create an index (defaults to --index default --metric cosine)
snowy bucket vectors index create docs --dimension 768 --metric cosine --non-filterable-key excerpt

# List and inspect indexes
snowy bucket vectors index list docs
snowy bucket vectors index get docs default -o json

# Upsert a single vector inline
snowy bucket vectors put docs \
  --key "2026/report.pdf#0" \
  --vector '[0.1, 0.2, 0.3]' \
  --object-key "2026/report.pdf" \
  --metadata '{"category":"tax","year":2026}'

# Bulk-upsert from JSONL (or stdin via "-f -"); files >500 lines auto-chunk in 500-item batches
snowy bucket vectors put docs -f embeddings.jsonl
cat embeddings.jsonl | snowy bucket vectors put docs -f -

# Fetch, list, and similarity-query vectors
snowy bucket vectors get docs --key "2026/report.pdf#0" --return-vector
snowy bucket vectors list docs --prefix "2026/" -q
snowy bucket vectors query docs \
  --vector-file query.json \
  --top-k 5 \
  --max-distance 0.35 \
  --filter '{"category":"tax"}'

# Delete specific vector keys or drop an entire index (-y required in non-interactive runs)
snowy bucket vectors delete docs --key "2026/report.pdf#0"
snowy bucket vectors index delete docs default -y
```

See the [CLI Reference](../cli-reference/) for the complete flag table and shell completion support.

---

## Lifecycle, Bucket Deletion, Quotas & Restore

### Async Cleanup on Permanent S3 Object Deletion

When vectors are stored with `object_key` (and optionally `version_id` on versioned buckets), SnowyS3 removes linked vectors automatically whenever the backing S3 object or version is **permanently deleted**:

- **Triggers cleanup:** Unversioned `DeleteObject` / `DeleteObjects`, permanent version deletion (`?versionId=...`), and permanent bucket lifecycle expiration.
- **Preserves vectors:** `PutObject` overwrites (allowing sidecars to re-embed and replace chunks atomically), versioned delete marker insertion (the underlying version still exists), and `RenameObject`.
- **Non-blocking worker:** Permanent deletions enqueue into a bounded `4096`-capacity in-memory channel drained during graceful shutdown. Buckets without any vector indexes are skipped in `O(1)` with zero SQLite work. Queue overflows increment `snowy_vector_cleanup_dropped_total` and log a warning.

### Bucket Deletion Guard

- **Non-force delete** (S3 `DELETE /{bucket}` and Control-Plane `DELETE /snowy/api/v1/buckets/{bucket}`): Fails with `409 BucketNotEmpty` / `409 Conflict` if any vector index on the bucket contains `> 0` vectors. Empty indexes (`0` vectors) are dropped automatically when the bucket is deleted.
- **Force delete** (`snowy bucket delete <bucket> --force`): After Object Lock checks and object deletion succeed, drops all vector indexes on the bucket and releases any `memory` bucket vector reservations.

### Quotas, Disk Floors & Backups

- **Per-bucket quotas:** Persistent vector storage does **not** count against S3 `bucket.max_bytes` or `bucket.max_objects`, keeping S3 object accounting exact.
- **Persistent disk floor:** Persistent `/put` writes check `--disk-min-free-bytes` against `--vectors-dir` (walking to the nearest existing ancestor before `vectors/` is lazily created) and fail with `507 InsufficientStorage` when free space is below the floor; reads, queries, and deletes continue working.
- **Memory cap:** `memory` bucket vector indexes share `--memory-max-bytes` with in-RAM S3 objects and fail with `403 QuotaExceeded` without evicting data.
- **Backups & `snowy restore`:** Default `snowy backup` snapshots back up `db/snowy.sqlite` only so multi-hundred-MiB embeddings do not bloat metadata snapshots (back up `--vectors-dir` separately or re-embed from S3 objects). On `snowy serve` startup and at the end of `snowy restore`, SnowyS3 validates `vectors/.snowy-layout-version` and reconciles `(bucket_id, bucket_name)` against surviving buckets in `db/snowy.sqlite`, dropping orphaned indexes automatically.
- **Shutdown & probes:** Graceful shutdown drains the async vector cleanup worker and executes `PRAGMA wal_checkpoint(TRUNCATE)` on `vectors.sqlite` (when opened) within `--shutdown-timeout`. `/snowy/readyz` pings `vectors.sqlite` only when opened, and `/snowy/metrics` exports five strictly bounded vector metrics (`snowy_vector_indexes_total`, `snowy_vector_items_total`, `snowy_vector_queries_total`, `snowy_vector_mutations_total`, and `snowy_vector_cleanup_dropped_total`).

---

## Homelab Scale Expectations

Pure-Go `sqlite-vec` executes exact brute-force SIMD/scalar vector scans per index:

- **100% exact recall** with zero ANN graph build time, zero tuning parameters, and minimal RAM footprint.
- **Expected latency:** Single-digit to low-double-digit milliseconds per query at typical homelab per-bucket index sizes (roughly **10k–100k `768d` vectors** per index—for example, ~9 ms at 10k vectors and ~22 ms at 25k vectors on modern ARM64/x86_64 CPUs).
- **Keeping queries fast:** Split unrelated collections into separate buckets or named indexes (each index scans only its own `idx_<id>_vec` table), place `--vectors-dir` on SSD/NVMe storage, and pass selective metadata pre-filters (`--filter`) when querying subsets.

---

## External Embedding Sidecar Pattern

Because SnowyS3 pairs S3 bucket event notifications (`?notification` webhooks) with the Control-Plane vector API, you can run a small stateless embedding sidecar alongside SnowyS3 and Ollama (or any OpenAI-compatible `/v1/embeddings` provider):

```text
S3 PutObject ──► SnowyS3 ──(webhook: s3:ObjectCreated:*)──► embedder sidecar
                   ▲                                              │
                   │                                              ├── 1. GET object via S3
                   │                                              ├── 2. POST /api/embed (Ollama / OpenAI)
                   └─── 3. POST /vectors/indexes/default/put ─────┘
```

### 1. Docker Compose Stack (`compose.yaml`)

```yaml
services:
  snowy:
    image: ghcr.io/bgalush/snowys3:latest
    ports:
      - "9000:9000"
    environment:
      SNOWY_SERVER_LISTEN: ":9000"
      SNOWY_SERVER_DATA_DIR: "/data"
      SNOWY_SERVER_VECTORS_DIR: "/data/vectors"
      SNOWY_SERVER_MASTER_KEY_FILE: "/run/secrets/snowy_master_key"
      # Allow webhooks to reach the local embedder sidecar over the Compose network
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
    depends_on:
      - snowy
      - ollama
    environment:
      SNOWY_ADDR: "http://snowy:9000"
      SNOWY_TOKEN: "${EMBEDDER_BEARER_TOKEN}"
      SNOWY_ACCESS_KEY_ID: "${EMBEDDER_S3_ACCESS_KEY}"
      SNOWY_SECRET_ACCESS_KEY: "${EMBEDDER_S3_SECRET_KEY}"
      OLLAMA_URL: "http://ollama:11434"
      EMBED_MODEL: "embeddinggemma" # or nomic-embed-text / OpenAI text-embedding-3-small
      VECTOR_INDEX: "default"

volumes:
  snowy-data:
  ollama-models:
```

### 2. Provision SnowyS3 Bucket, Vector Index, Service Principal & Webhook

```sh
# 1. Create the bucket and its vector index (match your embedding model's dimension, e.g. 768)
snowy bucket create docs --type cas
snowy bucket vectors index create docs --index default --dimension 768 --metric cosine

# 2. Create a least-privilege service principal with read (S3) + write (vectors) on docs
snowy user create embedder-bot --kind service --role member
snowy bucket grant set docs embedder-bot --permissions read,write
snowy token create embedder-api --user embedder-bot
snowy key create embedder-s3 --user embedder-bot --grants docs:read

# 3. Register the sidecar webhook target and subscribe to text/markdown uploads
snowy webhook create embedder-hook --url http://embedder:8080/events
snowy bucket notification set docs \
  --target embedder-hook \
  --event s3:ObjectCreated:* \
  --suffix .md
```

### 3. Minimal Sidecar Handler (`embedder/app.py`)

```python
import os
import urllib.parse
import boto3
import requests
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

        # 1. Download the uploaded object from SnowyS3
        text = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8", errors="replace")

        # 2. Generate a float32 embedding via Ollama (or swap for OpenAI /v1/embeddings)
        emb_resp = requests.post(
            f"{OLLAMA_URL}/api/embed",
            json={"model": EMBED_MODEL, "input": text[:8000]},
            timeout=30,
        )
        emb_resp.raise_for_status()
        vector = emb_resp.json()["embeddings"][0]

        # 3. Upsert into SnowyS3's Control-Plane vector index linked to object_key
        put_resp = requests.post(
            f"{SNOWY_ADDR}/snowy/api/v1/buckets/{bucket}/vectors/indexes/{VECTOR_INDEX}/put",
            headers={"Authorization": f"Bearer {SNOWY_TOKEN}"},
            json={
                "items": [{
                    "key": f"{key}#0",
                    "vector": vector,
                    "object_key": key,
                    "version_id": version_id,
                    "metadata": {"path": key, "bytes": len(text)},
                }]
            },
            timeout=30,
        )
        put_resp.raise_for_status()
    return {"ok": True}
```

Once running, uploading any `.md` file via `snowy s3 cp` or any S3 SDK triggers automatic embedding and upsert, and permanently deleting the object via S3 automatically removes its linked vectors from `default`.
