"""OpenAI-compatible `/v1/models` and `/v1/embeddings` client."""

from __future__ import annotations

import math
from typing import Any

from snowy_conformance.env import ConformanceError
from snowy_conformance.http_client import http_json


class EmbeddingClient:
    """Minimal stdlib client for OpenAI-compatible embedding providers."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        if not self.api_key:
            return {}
        return {"Authorization": f"Bearer {self.api_key}"}

    def list_models(self) -> list[str]:
        url = f"{self.base_url}/models"
        res = http_json("GET", url, headers=self._headers(), timeout=self.timeout)
        self._check_http_error(url, "GET", res.status, res.body)
        if not isinstance(res.body, dict) or not isinstance(res.body.get("data"), list):
            raise ConformanceError(f"Unexpected /models payload from {url}: {res.body}")
        return [
            entry["id"]
            for entry in res.body["data"]
            if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        ]

    def resolve_model(self, requested: str | None) -> str:
        if requested:
            return requested
        models = self.list_models()
        if not models:
            raise ConformanceError(
                f"No models reported by {self.base_url}/models. Pass --model / EMBED_MODEL."
            )
        embed_matches = [m for m in models if "embed" in m.lower()]
        if embed_matches:
            gemma = [m for m in embed_matches if "gemma" in m.lower()]
            return gemma[0] if len(gemma) == 1 else embed_matches[0]
        if len(models) == 1:
            return models[0]
        raise ConformanceError(
            "Multiple models available and none matched 'embed': "
            + ", ".join(models)
            + ". Pass --model / EMBED_MODEL explicitly."
        )

    def embed_texts(self, model: str, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        url = f"{self.base_url}/embeddings"
        input_payload: str | list[str] = texts[0] if len(texts) == 1 else texts
        res = http_json(
            "POST",
            url,
            payload={"model": model, "input": input_payload},
            headers=self._headers(),
            timeout=self.timeout,
        )
        if res.status in (400, 422) and len(texts) > 1:
            return [self.embed_texts(model, [text])[0] for text in texts]
        self._check_http_error(url, "POST", res.status, res.body)
        return _parse_embeddings_response(url, res.body, expected_count=len(texts))

    def _check_http_error(self, url: str, method: str, status: int, body: Any) -> None:
        if status == 401:
            raise ConformanceError(
                f"Embedding server at {url} returned HTTP 401 ({body}). "
                "Set EMBED_API_KEY (or pass --api-key)."
            )
        if status == 404 and not self.base_url.endswith("/v1"):
            raise ConformanceError(
                f"{method} {url} returned HTTP 404 ({body}). "
                f"Did you mean --base-url {self.base_url}/v1?"
            )
        if status != 200:
            raise ConformanceError(f"{method} {url} returned HTTP {status}: {body}")


def _parse_embeddings_response(url: str, body: Any, *, expected_count: int) -> list[list[float]]:
    if not isinstance(body, dict):
        raise ConformanceError(f"Expected JSON object from {url}, got {body!r}")
    data = body.get("data")
    if not isinstance(data, list) or len(data) != expected_count:
        raise ConformanceError(f"Expected {expected_count} embeddings from {url}, got {body}")

    indexed: list[tuple[int, list[float]]] = []
    for fallback_idx, item in enumerate(data):
        vec = _extract_vector(item)
        raw_idx = item.get("index", fallback_idx) if isinstance(item, dict) else fallback_idx
        idx = raw_idx if isinstance(raw_idx, int) else fallback_idx
        indexed.append((idx, vec))
    indexed.sort(key=lambda pair: pair[0])
    return [vec for _, vec in indexed]


def _extract_vector(item: Any) -> list[float]:
    if not isinstance(item, dict):
        raise ConformanceError(f"Invalid embedding entry in response: {item!r}")
    raw_vec = item.get("embedding")
    if not isinstance(raw_vec, list) or not raw_vec:
        raise ConformanceError(f"Empty or non-list embedding in response: {item!r}")
    vec: list[float] = []
    for component in raw_vec:
        if not isinstance(component, (int, float)) or not math.isfinite(float(component)):
            raise ConformanceError(f"Non-finite embedding value: {component!r}")
        vec.append(float(component))
    return vec
