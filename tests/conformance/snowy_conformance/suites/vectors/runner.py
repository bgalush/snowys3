"""Local end-to-end verification of SnowyS3 vector indexes with real embeddings."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from snowy_conformance.embeddings import EmbeddingClient
from snowy_conformance.env import (
    DEFAULT_SNOWY_BIN,
    ConformanceError,
    load_dotenv,
    pick_free_port,
    require_executable,
)
from snowy_conformance.http_client import assert_eq
from snowy_conformance.snowy import S3Credentials, SnowyServer, SnowyServerSpec
from snowy_conformance.suites.vectors.corpus import (
    MULTI_CHUNK_OBJECT_KEY,
    SEMANTIC_QUERIES,
    CorpusChunk,
    load_chunks,
    load_objects,
)

DEFAULT_BASE_URL = "http://127.0.0.1:8000/v1"
MASTER_KEY = "hex:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
ADMIN_USER = "vectors-admin"
ADMIN_PASS = "vectors-e2e-password-12345"
BUCKET_NAME = "knowledge-base"
INDEX_NAME = "default"
INDEX_BASE = f"/snowy/api/v1/buckets/{BUCKET_NAME}/vectors/indexes/{INDEX_NAME}"


@dataclasses.dataclass(frozen=True)
class VectorsConfig:
    base_url: str
    api_key: str
    model: str | None
    snowy_bin: Path
    storage_type: str
    timeout: float
    keep_workdir: bool
    list_models: bool


@dataclasses.dataclass(frozen=True)
class RunState:
    snowy: SnowyServer
    token: str
    creds: S3Credentials
    dimension: int
    chunks: list[CorpusChunk]
    chunk_vectors: list[list[float]]


def _format_hits(items: list[dict[str, Any]], limit: int = 3) -> str:
    parts: list[str] = []
    for item in items[:limit]:
        key = item.get("key", "?")
        dist = item.get("distance")
        suffix = f" (dist={dist:.4f})" if isinstance(dist, (int, float)) else ""
        parts.append(f"{key}{suffix}")
    return ", ".join(parts)


def _wait_vector_count(
    snowy: SnowyServer, token: str, expected: int, timeout: float = 10.0
) -> None:
    deadline = time.monotonic() + timeout
    last_count: Any = None
    while time.monotonic() < deadline:
        last_count = snowy.api("GET", INDEX_BASE, token).get("vector_count")
        if last_count == expected:
            return
        time.sleep(0.05)
    raise ConformanceError(
        f"Timed out waiting for vector_count={expected} (last observed: {last_count!r})"
    )


def _probe_embedder(embedder: EmbeddingClient, requested_model: str | None) -> tuple[str, int]:
    print("=== Step 1: Probe embedding provider ===")
    model = embedder.resolve_model(requested_model)
    started = time.monotonic()
    probe_vec = embedder.embed_texts(model, ["SnowyS3 vector index connectivity probe"])[0]
    elapsed_ms = (time.monotonic() - started) * 1000.0
    dimension = len(probe_vec)
    print(
        f"Provider={embedder.base_url} model={model} dimension={dimension} probe={elapsed_ms:.0f}ms"
    )
    return model, dimension


def _seed_bucket_and_index(
    snowy: SnowyServer,
    storage_type: str,
    dimension: int,
) -> tuple[str, S3Credentials]:
    print(f"\n=== Step 2: Start snowy serve ({storage_type}) on {snowy.base_url} ===")
    snowy.start()
    token = snowy.login()
    creds = snowy.create_key(token, "vectors-e2e-s3")
    snowy.cli(["bucket", "create", BUCKET_NAME, "--type", storage_type], token=token)

    assert snowy.spec.data_dir is not None
    vectors_db = snowy.spec.data_dir / "vectors" / "vectors.sqlite"
    if vectors_db.exists():
        raise ConformanceError(f"Expected lazy vectors.sqlite creation, found {vectors_db}")

    print("\n=== Step 3: Create vector index & populate S3 bucket ===")
    created = snowy.api(
        "POST",
        f"/snowy/api/v1/buckets/{BUCKET_NAME}/vectors/indexes",
        token,
        payload={
            "name": INDEX_NAME,
            "dimension": dimension,
            "distance_metric": "cosine",
            "non_filterable_metadata_keys": ["excerpt"],
        },
        expected_status=201,
    )
    assert_eq(created["dimension"], dimension, "created index dimension")
    assert_eq(created["distance_metric"], "cosine", "created index distance_metric")
    _check_vectors_db_presence(vectors_db, storage_type)
    _upload_corpus_objects(snowy, creds)
    return token, creds


def _check_vectors_db_presence(vectors_db: Path, storage_type: str) -> None:
    if storage_type in ("cas", "filetree"):
        if not vectors_db.is_file():
            raise ConformanceError(f"Expected persistent {vectors_db} to be created")
    elif vectors_db.exists():
        raise ConformanceError(f"Memory bucket must not create {vectors_db}")


def _upload_corpus_objects(snowy: SnowyServer, creds: S3Credentials) -> None:
    objects = load_objects()
    for object_key, body in objects:
        snowy.s3(creds, ["cp", "-", f"s3://{BUCKET_NAME}/{object_key}"], stdin_text=body)
    ls_out = snowy.s3(creds, ["ls", f"s3://{BUCKET_NAME}/", "--recursive"])
    for object_key, _ in objects:
        if object_key not in ls_out:
            raise ConformanceError(f"Uploaded object {object_key} missing from s3 ls")
    print(f"Uploaded {len(objects)} S3 objects to s3://{BUCKET_NAME}/")


def _embed_and_upsert(
    embedder: EmbeddingClient,
    model: str,
    snowy: SnowyServer,
    token: str,
    dimension: int,
) -> tuple[list[CorpusChunk], list[list[float]]]:
    print("\n=== Step 4: Compute real embeddings & upsert via REST API + CLI ===")
    chunks = load_chunks()
    started = time.monotonic()
    chunk_vectors = embedder.embed_texts(model, [chunk.text for chunk in chunks])
    elapsed_ms = (time.monotonic() - started) * 1000.0
    print(f"Computed {len(chunk_vectors)} real {dimension}d embeddings in {elapsed_ms:.0f}ms")

    api_items = [
        {
            "key": chunk.vector_key,
            "vector": vec,
            "object_key": chunk.object_key,
            "metadata": chunk.metadata,
        }
        for chunk, vec in zip(chunks, chunk_vectors, strict=True)
        if not chunk.upsert_via_cli
    ]
    cli_lines = [
        json.dumps(
            {
                "key": chunk.vector_key,
                "vector": vec,
                "object_key": chunk.object_key,
                "metadata": chunk.metadata,
            }
        )
        for chunk, vec in zip(chunks, chunk_vectors, strict=True)
        if chunk.upsert_via_cli
    ]

    put_res = snowy.api("POST", f"{INDEX_BASE}/put", token, payload={"items": api_items})
    assert_eq(put_res["upserted"], len(api_items), "REST put upserted count")
    snowy.cli(
        ["bucket", "vectors", "put", BUCKET_NAME, "--index", INDEX_NAME, "-f", "-"],
        token=token,
        stdin_text="\n".join(cli_lines) + "\n",
    )
    assert_eq(
        snowy.api("GET", INDEX_BASE, token)["vector_count"],
        len(chunks),
        "vector_count after REST + CLI upsert",
    )
    _verify_batch_get(snowy, token, dimension)
    return chunks, chunk_vectors


def _verify_batch_get(snowy: SnowyServer, token: str, dimension: int) -> None:
    items = snowy.api(
        "POST",
        f"{INDEX_BASE}/get",
        token,
        payload={
            "keys": ["recipes/sourdough-boule.md#0"],
            "return_vector": True,
            "return_metadata": True,
        },
    )["items"]
    assert_eq(len(items), 1, "batch get item count")
    assert_eq(items[0]["object_key"], "recipes/sourdough-boule.md", "batch get object_key")
    assert_eq(len(items[0]["vector"]), dimension, "batch get returned vector dim")
    if "excerpt" not in items[0]["metadata"]:
        raise ConformanceError("Expected non-filterable 'excerpt' to still be returned on get")


def _verify_semantic_queries(
    embedder: EmbeddingClient,
    model: str,
    state: RunState,
) -> tuple[list[list[float]], list[dict[str, Any]]]:
    print("\n=== Step 5: Semantic similarity search (REST API + CLI) ===")
    query_vectors = embedder.embed_texts(model, [case.prompt for case in SEMANTIC_QUERIES])
    first_hits: list[dict[str, Any]] = []

    for idx, (case, qvec) in enumerate(zip(SEMANTIC_QUERIES, query_vectors, strict=True)):
        items = state.snowy.api(
            "POST", f"{INDEX_BASE}/query", state.token, payload={"vector": qvec, "top_k": 5}
        )["items"]
        if not items:
            raise ConformanceError(f"Query {case.label!r} returned zero hits")
        print(f"  [{case.label}] top-3: {_format_hits(items, limit=3)}")
        assert_eq(items[0]["key"], case.expected_top_key, f"semantic top-1 for {case.label!r}")
        if idx == 0:
            first_hits = items

    _verify_cli_query_parity(state.snowy, state.token, query_vectors[0])
    return query_vectors, first_hits


def _verify_cli_query_parity(snowy: SnowyServer, token: str, qvec: list[float]) -> None:
    qvec_file = snowy.spec.work_dir / "query-0.json"
    qvec_file.write_text(json.dumps(qvec), encoding="utf-8")
    raw = snowy.cli_json(
        [
            "bucket",
            "vectors",
            "query",
            BUCKET_NAME,
            "--index",
            INDEX_NAME,
            "--vector-file",
            str(qvec_file),
            "--top-k",
            "3",
        ],
        token=token,
    )
    items = raw["items"] if isinstance(raw, dict) and "items" in raw else raw
    assert_eq(items[0]["key"], SEMANTIC_QUERIES[0].expected_top_key, "CLI query top-1 parity")


def _verify_filters_and_cutoffs(
    state: RunState,
    query_vectors: list[list[float]],
    first_hits: list[dict[str, Any]],
) -> None:
    print("\n=== Step 6: Metadata pre-filtering, max_distance & non-filterable guard ===")
    compound_hits = state.snowy.api(
        "POST",
        f"{INDEX_BASE}/query",
        state.token,
        payload={
            "vector": query_vectors[1],
            "top_k": 10,
            "filter": {
                "$and": [
                    {"category": "finance"},
                    {"published": True},
                    {"year": {"$gte": 2025}},
                    {"path": {"$startsWith": "finance/"}},
                ]
            },
        },
    )["items"]
    assert_eq(
        [hit["key"] for hit in compound_hits],
        ["finance/2026-quarterly-estimated-tax.md#0"],
        "compound metadata pre-filter",
    )

    bool_hits = state.snowy.api(
        "POST",
        f"{INDEX_BASE}/query",
        state.token,
        payload={"vector": query_vectors[1], "top_k": 10, "filter": {"reviewed": True}},
    )["items"]
    assert_eq(
        [hit["key"] for hit in bool_hits],
        ["finance/2026-quarterly-estimated-tax.md#0"],
        "strict JSON boolean vs integer pre-filter",
    )

    d1, d2 = float(first_hits[0]["distance"]), float(first_hits[1]["distance"])
    if not (d1 < d2):
        raise ConformanceError(
            f"Expected strictly ascending distances between top-1 and #2 hits, "
            f"got d1={d1:.4f}, d2={d2:.4f}"
        )
    cutoff = (d1 + d2) / 2.0
    cutoff_hits = state.snowy.api(
        "POST",
        f"{INDEX_BASE}/query",
        state.token,
        payload={"vector": query_vectors[0], "top_k": 10, "max_distance": cutoff},
    )["items"]
    assert_eq(
        [hit["key"] for hit in cutoff_hits],
        [SEMANTIC_QUERIES[0].expected_top_key],
        f"max_distance={cutoff:.4f} cutoff",
    )
    print(f"  Verified max_distance={cutoff:.4f} (d1={d1:.4f} < cutoff < d2={d2:.4f})")

    state.snowy.api(
        "POST",
        f"{INDEX_BASE}/query",
        state.token,
        payload={"vector": query_vectors[0], "top_k": 5, "filter": {"excerpt": "sourdough"}},
        expected_status=422,
    )
    print("  Verified 422 rejection for non-filterable metadata key 'excerpt'")


def _verify_update_and_delete_cleanup(state: RunState) -> int:
    print("\n=== Step 7: Re-upsert update & S3 permanent delete async cleanup ===")
    updated_meta = dict(state.chunks[0].metadata)
    updated_meta["revision"] = 2
    state.snowy.api(
        "POST",
        f"{INDEX_BASE}/put",
        state.token,
        payload={
            "items": [
                {
                    "key": state.chunks[0].vector_key,
                    "vector": state.chunk_vectors[0],
                    "object_key": state.chunks[0].object_key,
                    "metadata": updated_meta,
                }
            ]
        },
    )
    refetched = state.snowy.api(
        "POST", f"{INDEX_BASE}/get", state.token, payload={"keys": [state.chunks[0].vector_key]}
    )["items"][0]
    assert_eq(refetched["metadata"].get("revision"), 2, "re-upsert metadata update")

    state.snowy.s3(state.creds, ["rm", f"s3://{BUCKET_NAME}/{MULTI_CHUNK_OBJECT_KEY}"])
    remaining = len(state.chunks) - 2
    _wait_vector_count(state.snowy, state.token, remaining)
    deleted_items = state.snowy.api(
        "POST",
        f"{INDEX_BASE}/get",
        state.token,
        payload={"keys": [f"{MULTI_CHUNK_OBJECT_KEY}#0", f"{MULTI_CHUNK_OBJECT_KEY}#1"]},
    )["items"]
    assert_eq(deleted_items, [], "linked multi-chunk vectors removed after S3 DeleteObject")
    print(
        f"  Deleted s3://{BUCKET_NAME}/{MULTI_CHUNK_OBJECT_KEY} -> "
        f"async cleanup dropped both linked chunks (remaining={remaining})"
    )
    return remaining


def _verify_restart(
    snowy: SnowyServer,
    storage_type: str,
    expected_remaining: int,
    first_query_vector: list[float],
) -> None:
    print("\n=== Step 8: Clean shutdown & restart persistence ===")
    snowy.stop(expect_clean=True)
    snowy.start()
    token = snowy.login()
    if storage_type in ("cas", "filetree"):
        post_idx = snowy.api("GET", INDEX_BASE, token)
        assert_eq(post_idx["vector_count"], expected_remaining, "vector_count after restart")
        post_hits = snowy.api(
            "POST", f"{INDEX_BASE}/query", token, payload={"vector": first_query_vector, "top_k": 3}
        )["items"]
        assert_eq(
            post_hits[0]["key"],
            SEMANTIC_QUERIES[0].expected_top_key,
            "top-1 semantic search after restart",
        )
        print(
            f"  Restart verified: vector_count={expected_remaining}, "
            f"top-1={_format_hits(post_hits, limit=1)}"
        )
    else:
        snowy.api("GET", INDEX_BASE, token, expected_status=404)
        print("  Restart verified: ephemeral memory bucket vector index reset cleanly")
    snowy.stop(expect_clean=True)


def run(cfg: VectorsConfig) -> None:
    embedder = EmbeddingClient(cfg.base_url, cfg.api_key, cfg.timeout)
    if cfg.list_models:
        models = embedder.list_models()
        print(f"Models at {cfg.base_url}/models ({len(models)}):")
        for model_id in models:
            print(f"  - {model_id}")
        return

    require_executable(cfg.snowy_bin, "build with: mise run build")
    model, dimension = _probe_embedder(embedder, cfg.model)

    work_dir = Path(tempfile.mkdtemp(prefix="snowy-vec-e2e."))
    snowy = SnowyServer(
        SnowyServerSpec(
            snowy_bin=cfg.snowy_bin,
            work_dir=work_dir,
            listen_addr=f"127.0.0.1:{pick_free_port()}",
            admin_username=ADMIN_USER,
            admin_password=ADMIN_PASS,
            data_dir=work_dir / "snowy-data",
            master_key=MASTER_KEY,
        )
    )
    failed = False
    try:
        token, creds = _seed_bucket_and_index(snowy, cfg.storage_type, dimension)
        chunks, chunk_vectors = _embed_and_upsert(embedder, model, snowy, token, dimension)
        state = RunState(snowy, token, creds, dimension, chunks, chunk_vectors)
        query_vectors, first_hits = _verify_semantic_queries(embedder, model, state)
        _verify_filters_and_cutoffs(state, query_vectors, first_hits)
        remaining = _verify_update_and_delete_cleanup(state)
        _verify_restart(snowy, cfg.storage_type, remaining, query_vectors[0])
        print("\nPASS: SnowyS3 real vector embeddings E2E suite completed successfully.")
    except BaseException:
        failed = True
        raise
    finally:
        snowy.stop(expect_clean=False)
        if failed:
            snowy.dump_logs()
        if cfg.keep_workdir:
            print(f"Preserved workspace at {work_dir}", file=sys.stderr)
        else:
            shutil.rmtree(work_dir, ignore_errors=True)


def parse_args(argv: list[str]) -> VectorsConfig:
    load_dotenv()
    parser = argparse.ArgumentParser(
        prog="snowy_conformance vectors",
        description="Run local SnowyS3 real-embeddings vector E2E verification.",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("EMBED_BASE_URL", DEFAULT_BASE_URL),
        help=f"OpenAI-compatible base URL including /v1 (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--api-key",
        default=(
            os.environ.get("EMBED_API_KEY")
            or os.environ.get("OMLX_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or ""
        ),
        help="Bearer API key (env: EMBED_API_KEY / OMLX_API_KEY / OPENAI_API_KEY)",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("EMBED_MODEL") or None,
        help="Embedding model ID (env: EMBED_MODEL; auto-detected when omitted)",
    )
    parser.add_argument(
        "--snowy-bin",
        type=Path,
        default=Path(os.environ.get("SNOWY_BIN", str(DEFAULT_SNOWY_BIN))),
        help=f"Path to snowy binary (default: {DEFAULT_SNOWY_BIN})",
    )
    parser.add_argument(
        "--storage-type",
        choices=("cas", "filetree", "memory"),
        default=os.environ.get("STORAGE_TYPE", "cas"),
        help="SnowyS3 bucket storage backend (default: cas)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(os.environ.get("EMBED_TIMEOUT", "60")),
        help="HTTP timeout per embedding call in seconds (default: 60)",
    )
    parser.add_argument("--keep-workdir", action="store_true", help="Keep temp workspace on exit")
    parser.add_argument("--list-models", action="store_true", help="List provider models and exit")
    ns = parser.parse_args(argv)
    return VectorsConfig(
        base_url=str(ns.base_url),
        api_key=str(ns.api_key),
        model=str(ns.model) if ns.model is not None else None,
        snowy_bin=Path(ns.snowy_bin),
        storage_type=str(ns.storage_type),
        timeout=float(ns.timeout),
        keep_workdir=bool(ns.keep_workdir),
        list_models=bool(ns.list_models),
    )


def main(argv: list[str]) -> int:
    run(parse_args(argv))
    return 0
