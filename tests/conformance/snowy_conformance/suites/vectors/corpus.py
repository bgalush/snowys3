"""Corpus definitions and semantic query cases for the vector E2E suite."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
MULTI_CHUNK_OBJECT_KEY = "engineering/snowys3-storage-guide.md"


@dataclasses.dataclass(frozen=True)
class CorpusChunk:
    vector_key: str
    object_key: str
    text: str
    metadata: dict[str, Any]
    upsert_via_cli: bool = False


@dataclasses.dataclass(frozen=True)
class SemanticQueryCase:
    label: str
    prompt: str
    expected_top_key: str


@dataclasses.dataclass(frozen=True)
class DocumentSpec:
    object_key: str
    metadata: dict[str, Any]


SINGLE_CHUNK_DOCS: tuple[DocumentSpec, ...] = (
    DocumentSpec(
        object_key="recipes/sourdough-boule.md",
        metadata={
            "category": "cooking",
            "year": 2025,
            "published": True,
            "path": "recipes/sourdough-boule.md",
            "excerpt": "Country sourdough boule with natural levain and cast-iron Dutch oven.",
        },
    ),
    DocumentSpec(
        object_key="recipes/tonkotsu-ramen.md",
        metadata={
            "category": "cooking",
            "year": 2026,
            "published": True,
            "path": "recipes/tonkotsu-ramen.md",
            "excerpt": "Twelve-hour rolling boil pork bone broth with shio tare and noodles.",
        },
    ),
    DocumentSpec(
        object_key="finance/2026-quarterly-estimated-tax.md",
        metadata={
            "category": "finance",
            "year": 2026,
            "published": True,
            "reviewed": True,
            "path": "finance/2026-quarterly-estimated-tax.md",
            "excerpt": "Quarterly IRS Form 1040-ES estimated tax schedule for freelancers.",
        },
    ),
    DocumentSpec(
        object_key="finance/2024-draft-expense-policy.md",
        metadata={
            "category": "finance",
            "year": 2024,
            "published": False,
            # Deliberately integer 1 (not bool True) to verify strict JSON typing.
            "reviewed": 1,
            "path": "finance/2024-draft-expense-policy.md",
            "excerpt": "Draft corporate airfare, hotel receipt, and meal per-diem travel rules.",
        },
    ),
    DocumentSpec(
        object_key="astronomy/exoplanet-transit-photometry.md",
        metadata={
            "category": "science",
            "year": 2025,
            "published": True,
            "path": "astronomy/exoplanet-transit-photometry.md",
            "excerpt": "Detecting planets around distant stars via periodic transit dips.",
        },
    ),
    DocumentSpec(
        object_key="astronomy/neutron-star-pulsars.md",
        metadata={
            "category": "science",
            "year": 2026,
            "published": True,
            "path": "astronomy/neutron-star-pulsars.md",
            "excerpt": "Rapidly rotating magnetized supernova remnants sweeping radio beams.",
        },
    ),
    DocumentSpec(
        object_key="engineering/sqlite-wal-concurrency.md",
        metadata={
            "category": "engineering",
            "year": 2026,
            "published": True,
            "path": "engineering/sqlite-wal-concurrency.md",
            "excerpt": "SQLite WAL allows concurrent readers alongside one serialized writer.",
        },
    ),
    DocumentSpec(
        object_key="engineering/kubernetes-pod-disruption.md",
        metadata={
            "category": "engineering",
            "year": 2025,
            "published": True,
            "path": "engineering/kubernetes-pod-disruption.md",
            "excerpt": "PodDisruptionBudgets protect replica availability during node drains.",
        },
    ),
)

SEMANTIC_QUERIES: tuple[SemanticQueryCase, ...] = (
    SemanticQueryCase(
        label="wild-yeast bread crust",
        prompt="How do I bake an artisanal wild-yeast loaf at home with a crunchy crust?",
        expected_top_key="recipes/sourdough-boule.md#0",
    ),
    SemanticQueryCase(
        label="independent contractor IRS schedule",
        prompt="When are independent contractors supposed to send quarterly IRS tax payments?",
        expected_top_key="finance/2026-quarterly-estimated-tax.md#0",
    ),
    SemanticQueryCase(
        label="planets orbiting other stars",
        prompt=(
            "Discovering distant worlds around other suns by watching starlight dim periodically"
        ),
        expected_top_key="astronomy/exoplanet-transit-photometry.md#0",
    ),
    SemanticQueryCase(
        label="embedded SQL reader/writer concurrency",
        prompt=(
            "How does an embedded SQL database let concurrent readers run while a writer commits?"
        ),
        expected_top_key="engineering/sqlite-wal-concurrency.md#0",
    ),
)


def load_objects() -> list[tuple[str, str]]:
    """Load `(object_key, markdown_body)` pairs from the fixtures directory."""
    keys = [doc.object_key for doc in SINGLE_CHUNK_DOCS] + [MULTI_CHUNK_OBJECT_KEY]
    return [(key, (FIXTURES_DIR / key).read_text(encoding="utf-8")) for key in keys]


def load_chunks() -> list[CorpusChunk]:
    """Build single-chunk and multi-chunk vector entries backed by fixture files."""
    chunks: list[CorpusChunk] = []
    for doc in SINGLE_CHUNK_DOCS:
        body = (FIXTURES_DIR / doc.object_key).read_text(encoding="utf-8")
        chunks.append(
            CorpusChunk(
                vector_key=f"{doc.object_key}#0",
                object_key=doc.object_key,
                text=body,
                metadata=dict(doc.metadata),
            )
        )

    guide_text = (FIXTURES_DIR / MULTI_CHUNK_OBJECT_KEY).read_text(encoding="utf-8")
    sections = [part.strip() for part in guide_text.split("## ")[1:]]
    excerpts = (
        "Content-addressed SHA-256 deduplication and integrity scrubbing.",
        "Lifecycle expiration and asynchronous linked vector cleanup.",
    )
    for idx, (section, excerpt) in enumerate(zip(sections, excerpts, strict=True)):
        chunks.append(
            CorpusChunk(
                vector_key=f"{MULTI_CHUNK_OBJECT_KEY}#{idx}",
                object_key=MULTI_CHUNK_OBJECT_KEY,
                text=section,
                metadata={
                    "category": "engineering",
                    "year": 2026,
                    "published": True,
                    "chunk": idx,
                    "path": MULTI_CHUNK_OBJECT_KEY,
                    "excerpt": excerpt,
                },
                upsert_via_cli=True,
            )
        )
    return chunks
