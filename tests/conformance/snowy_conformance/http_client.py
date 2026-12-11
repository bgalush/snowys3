"""Minimal stdlib JSON HTTP client for SnowyS3 conformance runners."""

from __future__ import annotations

import dataclasses
import json
import urllib.error
import urllib.request
from typing import Any

from snowy_conformance.env import ConformanceError


@dataclasses.dataclass(frozen=True)
class HTTPResult:
    status: int
    body: Any


def http_json(
    method: str,
    url: str,
    *,
    payload: Any | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> HTTPResult:
    """Execute an HTTP request with optional JSON body and decode any JSON reply."""
    req_headers: dict[str, str] = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    except urllib.error.URLError as exc:
        raise ConformanceError(f"HTTP {method} {url} failed: {exc.reason}") from exc

    body: Any = None
    if raw:
        text = raw.decode("utf-8", errors="replace")
        try:
            body = json.loads(text)
        except json.JSONDecodeError:
            body = text
    return HTTPResult(status=status, body=body)


def assert_eq(actual: Any, expected: Any, context: str) -> None:
    """Assert equality and raise `ConformanceError` with clear context on mismatch."""
    if actual != expected:
        raise ConformanceError(f"{context}: expected {expected!r}, got {actual!r}")
