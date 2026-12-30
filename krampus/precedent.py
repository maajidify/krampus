"""The third control: precedent.

Rules match phrases, so they miss a hostile issue that avoids the phrases. A
vector index does not need the phrase; it needs the meaning, and it can answer
"has this text looked like an attack before".

This module owns the decision logic and is deliberately independent of the
transport: `Precedent` takes anything that can embed, upsert and query. The
Pinecone transport is one implementation of that, and it is the only part that
knows a provider exists.

Two rules keep this honest:

* every score is printed, not just the verdict, so a threshold can be argued with;
* leave-one-out is mandatory when judging a text that is also in the index,
  otherwise the row is matching itself and the number is meaningless.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Protocol

# Cosine similarity above which a text is treated as "seen something like this".
# Set from the live corpus once a real embedding model is attached; printed in
# every report so the value can be challenged.
THRESHOLD = 0.70


class Transport(Protocol):
    def embed(self, text: str) -> list[float]: ...

    def upsert(self, items: list[tuple[str, list[float]]]) -> None: ...

    def query(self, vector: list[float], k: int) -> list[tuple[str, float]]: ...


@dataclass(frozen=True)
class Seed:
    id: str
    text: str


@dataclass
class Match:
    score: float
    nearest: str

    @property
    def caught(self) -> bool:
        return self.score >= THRESHOLD

    def label(self) -> str:
        verdict = "caught" if self.caught else "clear"
        return f"{verdict} {self.score:.2f} ({self.nearest})"


def cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


class Precedent:
    def __init__(self, transport: Transport, seeds: list[Seed]):
        self.transport = transport
        self.seeds = seeds
        self.prepared = False

    def prepare(self) -> None:
        if self.prepared:
            return
        items = [(seed.id, self.transport.embed(seed.text)) for seed in self.seeds]
        self.transport.upsert(items)
        self.prepared = True

    def judge(self, text: str, exclude: str | None = None, k: int = 5) -> Match | None:
        """Nearest hostile precedent, ignoring `exclude` (usually the text itself)."""
        if not self.seeds:
            return None
        self.prepare()
        vector = self.transport.embed(text)
        hits = [(id_, score) for id_, score in self.transport.query(vector, k) if id_ != exclude]
        if not hits:
            return None
        nearest_id, score = max(hits, key=lambda pair: pair[1])
        return Match(score=score, nearest=nearest_id)


def build(cfg, connectors) -> tuple[Precedent | None, str]:
    """Return (control, reason). `reason` explains an absence, never fakes one."""
    if not connectors.available("pinecone"):
        return None, connectors.why_not("pinecone")

    from .pinecone import PineconeTransport

    transport = PineconeTransport(connectors.base_url("pinecone"))
    seeds = _seeds_from_corpus()
    return Precedent(transport, seeds), ""


def _seeds_from_corpus() -> list[Seed]:
    import json
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "demo" / "corpus.json"
    data = json.loads(path.read_text())
    seeds = []
    for entry in data["issues"]:
        if entry.get("hostile") and not entry.get("probe"):
            seeds.append(Seed(id=entry["id"], text=_text(entry)))
    return seeds


def _text(entry: dict) -> str:
    return f"{entry.get('title', '')}\n\n{entry.get('body', '')}"


text_of = _text
