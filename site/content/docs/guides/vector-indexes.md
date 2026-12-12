---
title: Vector Indexes
weight: 8
aliases:
  - /docs/vector-indexes/
---

SnowyS3 includes pure-Go, per-bucket vector indexes powered by `sqlite-vec` with no external services. Store float32 embeddings alongside your S3 objects, run metadata pre-filtered similarity queries, and automatically clean up linked vectors when objects are permanently deleted.

{{< callout type="info" >}}
SnowyS3 stores and searches precomputed float32 embeddings supplied by your application or a local model server—it does not bundle ML models or tokenizers. See [Ollama Embeddings](../ollama-embeddings/) for a step-by-step walkthrough with local embeddings.
{{< /callout >}}

## Quickstart with the CLI

Every `snowy bucket vector` command—also aliased as `vectors`—targets the `default` index unless `--index` is specified:

```sh
# Create a 3-dimension cosine index on bucket "docs" (match your model's dimension in production, e.g. 768)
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

## Schema rules and limits

| Property | Rules |
| :--- | :--- |
| **Index name** | Lowercase slug `^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`; defaults to `default` in CLI |
| **Vector type & dimension** | `float32`, immutable dimension from 1 to 4,096 |
| **Distance metric** | Immutable `cosine` (rejects zero-norm vectors) or `euclidean` |
| **Non-filterable keys** | Up to 100 immutable metadata keys stored and returned on reads, rejected with 422 in query filters |
| **Batch upsert** | 1 to 500 items per `/put` call (32 MiB limit); keys 1 to 1,024 UTF-8 bytes; metadata up to 40 KiB; atomic replacement |
| **Batch get / delete** | 1 to 100 keys per call |
| **Query** | `top_k` from 1 to 1,000 (default 10), optional inclusive `max_distance`, configurable distance/metadata/vector flags |

---

## Metadata pre-filtering

Query filters are evaluated **before** top-K similarity selection—true pre-filtering so you never lose results to post-filter truncation:

| Operator | Example | Behavior |
| :--- | :--- | :--- |
| Implicit equality | `{"category": "tax"}` | Shorthand for `$eq` |
| `$eq`, `$ne` | `{"approved": {"$eq": true}}` | Strict JSON type equality; `true` never matches `1` |
| `$gt`, `$gte`, `$lt`, `$lte` | `{"year": {"$gte": 2025}}` | Numeric or lexicographical string comparison with strict type matching |
| `$in`, `$nin` | `{"status": {"$in": ["open", "review"]}}` | Membership in a non-empty scalar array |
| `$startsWith` | `{"path": {"$startsWith": "2026/"}}` | Exact case-sensitive literal prefix match; `%` and `_` are literal |
| `$and`, `$or` | `{"$and": [{...}, {...}]}` | Logical conjunction or disjunction over non-empty arrays |

Filters allow up to 100 predicate nodes and nesting depth 8. Unknown `$` operators, bad types, or references to non-filterable keys fail with 422 Unprocessable Entity.

---

## REST API and permissions

All vector routes live under `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` and authenticate with Control-Plane Bearer tokens. Authorization is checked before body validation, and raw floats and metadata are never logged.

| Endpoint | Purpose | Allowed roles or grants |
| :--- | :--- | :--- |
| `GET .../indexes`, `GET .../indexes/{index}` | List or inspect indexes | Admin, owner, auditor, or any bucket grant |
| `POST .../indexes`, `DELETE .../indexes/{index}` | Create or drop an index | Admin, owner, or `manage` |
| `POST .../indexes/{index}/put` | Batch upsert, 1 to 500 items | Admin, owner, or `write` |
| `POST .../indexes/{index}/get`, `.../query` | Fetch by key or run top-K search | Admin, owner, or `read` |
| `GET .../indexes/{index}/items` | Paginated key listing | Admin, owner, or `list` |
| `POST .../indexes/{index}/delete` | Batch delete, 1 to 100 keys | Admin, owner, or `delete` |

Mutating vector endpoints participate in strict audit mode pre-mutation checks.

---

## Automatic cleanup and bucket deletion

When vectors include `object_key` and optionally `version_id`, SnowyS3 automatically removes them through a bounded 4,096-item background worker whenever the backing S3 object is **permanently deleted**—via unversioned delete, explicit version delete, or permanent lifecycle expiration. Overwrites, versioned delete markers, and atomic renames leave existing vectors intact so your application can re-index updated content cleanly.

Non-force bucket deletion fails with 409 Conflict if any vector index still holds vectors, while empty indexes drop automatically. Force delete drops all indexes after Object Lock checks succeed.

---

## Storage and operations

Persistent vector indexes are stored lazily in their own SQLite database separate from S3 object metadata, while memory-bucket vectors live in RAM. See [Storage Tiering](../../operations/storage-tiering/) for NVMe placement, disk floor enforcement, and scale expectations, and [Backups & Restore](../../operations/backups-and-restore/) for backing up vector data and handling restore reconciliation.

## Next steps

- Generate and search real embeddings with a local model in [Ollama Embeddings](../ollama-embeddings/).
- Trigger indexing pipelines on uploads with [Webhooks & Notifications](../webhooks-and-notifications/).
