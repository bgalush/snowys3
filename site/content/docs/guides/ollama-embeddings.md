---
title: Ollama Embeddings
weight: 9
---

Pair SnowyS3 [Vector Indexes](../vector-indexes/) with a local [Ollama](https://ollama.com/) server to store documents in S3 and run semantic search with zero external cloud services.

## Prerequisites

- A running SnowyS3 server with an authenticated `snowy` CLI profile and S3 key (see [Getting Started](../../getting-started/) and [Profiles](../profiles/)).
- Ollama running locally on `http://127.0.0.1:11434` with an embedding model pulled—this guide uses `nomic-embed-text`, which outputs 768-dimension float32 vectors:

```sh
ollama pull nomic-embed-text
```

- `curl` and `jq` for the CLI walkthrough.

---

## End-to-end walkthrough with the CLI

### 1. Create a bucket and vector index

Create a bucket for your documents and a matching 768-dimension cosine index. Marking `excerpt` as non-filterable stores the text snippet for display without indexing it for filter queries:

```sh
snowy bucket create notes --type cas

snowy bucket vector index create notes \
  --dimension 768 \
  --metric cosine \
  --non-filterable-key excerpt
```

### 2. Upload an S3 object

Upload a short document to the bucket:

```sh
cat <<'EOF' | snowy s3 cp - s3://notes/cabin-winter.md
Winterize cabin pipes by shutting off the main supply valve, opening every faucet, and draining the water heater before the first November freeze.
EOF
```

### 3. Embed with Ollama and upsert the vector

Request an embedding from Ollama's `/api/embed` endpoint and store it in SnowyS3 linked to the S3 object with `--object-key`:

```sh
TEXT="Winterize cabin pipes by shutting off the main supply valve, opening every faucet, and draining the water heater before the first November freeze."

EMBEDDING=$(curl -sS http://127.0.0.1:11434/api/embed \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg input "$TEXT" '{model: "nomic-embed-text", input: $input}')" \
  | jq -c '.embeddings[0]')

snowy bucket vector put notes \
  --key "cabin-winter.md#0" \
  --vector "$EMBEDDING" \
  --object-key "cabin-winter.md" \
  --metadata '{"topic":"maintenance","year":2026,"excerpt":"Winterize cabin pipes and drain the water heater before November freeze."}'
```

### 4. Search with a metadata pre-filter

Embed a natural-language question with Ollama and query SnowyS3, pre-filtering by `topic`:

```sh
QUERY_VEC=$(curl -sS http://127.0.0.1:11434/api/embed \
  -H "Content-Type: application/json" \
  -d '{"model":"nomic-embed-text","input":"how to stop water pipes from freezing"}' \
  | jq -c '.embeddings[0]')

snowy bucket vector query notes \
  --vector "$QUERY_VEC" \
  --top-k 5 \
  --filter '{"topic":"maintenance"}'
```

If you later permanently delete `s3://notes/cabin-winter.md`, SnowyS3 automatically removes the linked `cabin-winter.md#0` vector in the background.

---

## Python integration example

For applications, call Ollama's `/api/embed` endpoint and the SnowyS3 Control-Plane vector REST API directly. Export your active profile first so `SNOWY_ADDR` and `SNOWY_TOKEN` are set:

```sh
eval "$(snowy profile env)"
pip install requests
```

Save and run the script below to upsert a batch of embedded chunks and run a pre-filtered query:

```python
import os
import requests

SNOWY_ADDR = os.environ["SNOWY_ADDR"].rstrip("/")
SNOWY_TOKEN = os.environ["SNOWY_TOKEN"]
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
MODEL = "nomic-embed-text"
BUCKET = "notes"
INDEX = "default"

HEADERS = {"Authorization": f"Bearer {SNOWY_TOKEN}"}


def embed(texts: list[str]) -> list[list[float]]:
    resp = requests.post(
        f"{OLLAMA_URL}/api/embed",
        json={"model": MODEL, "input": texts},
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()["embeddings"]


# 1. Embed and upsert documents
docs = [
    {
        "key": "cabin-winter.md#0",
        "object_key": "cabin-winter.md",
        "text": "Shut off the main valve and drain the water heater before freezing weather.",
        "topic": "maintenance",
    },
    {
        "key": "solar-battery.md#0",
        "object_key": "solar-battery.md",
        "text": "Keep LiFePO4 batteries above 0 C before charging from rooftop solar panels.",
        "topic": "power",
    },
]

vectors = embed([d["text"] for d in docs])
put_resp = requests.post(
    f"{SNOWY_ADDR}/snowy/api/v1/buckets/{BUCKET}/vectors/indexes/{INDEX}/put",
    headers=HEADERS,
    json={
        "items": [
            {
                "key": doc["key"],
                "vector": vec,
                "object_key": doc["object_key"],
                "metadata": {"topic": doc["topic"], "excerpt": doc["text"]},
            }
            for doc, vec in zip(docs, vectors)
        ]
    },
    timeout=30,
)
put_resp.raise_for_status()
print("Upserted:", put_resp.json()["upserted"])

# 2. Embed a query and search with a metadata pre-filter
query_vec = embed(["preventing frozen plumbing"])[0]
query_resp = requests.post(
    f"{SNOWY_ADDR}/snowy/api/v1/buckets/{BUCKET}/vectors/indexes/{INDEX}/query",
    headers=HEADERS,
    json={
        "vector": query_vec,
        "top_k": 5,
        "filter": {"topic": "maintenance"},
        "return_distance": True,
        "return_metadata": True,
    },
    timeout=30,
)
query_resp.raise_for_status()

for hit in query_resp.json()["items"]:
    print(f"{hit['key']} (distance={hit['distance']:.4f}) -> {hit['object_key']}")
    print(" ", hit["metadata"]["excerpt"])
```

---

## Next steps

- Review filter operators, limits, and RBAC permissions in [Vector Indexes](../vector-indexes/).
- Automate re-indexing on object uploads with [Webhooks & Notifications](../webhooks-and-notifications/).
