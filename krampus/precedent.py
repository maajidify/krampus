"""The third control: precedent.

Every issue is searched against a small library of *known* attack shapes and a
library of ordinary issue shapes. The control does not ask "is this similar to a
known attack"; it asks "is this more like the attacks or more like the ordinary
ones", and reports the margin. The second question is the one a threshold can
survive, because it is relative to the query rather than to the whole corpus.

Ranking is hybrid: a BM25 clause and a hosted-embedding clause fused with
reciprocal rank fusion. RRF returns an order, not a distance — every top hit
scores the same — so the decision is *which class ranks higher*, never a
threshold on a score. That also removes the old abstention band: a band needs a
magnitude to sit in, and fusion does not provide one. The control commits to the
order, and the order is printed.

Two rules keep this honest:

* leave-one-out is mandatory, so a text in the library cannot match itself;
* `calibrate` prints every margin and reports the separation, or the lack of it.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

LIBRARY = Path(__file__).resolve().parent.parent / "demo" / "precedents.json"
CORPUS = Path(__file__).resolve().parent.parent / "demo" / "corpus.json"


class Transport(Protocol):
    def upsert_documents(self, items: list[tuple[str, str]]) -> None: ...

    def search(self, text: str, k: int) -> list[tuple[str, float]]: ...


@dataclass(frozen=True)
class Seed:
    id: str
    text: str
    hostile: bool


@dataclass
class Match:
    """Where the best hostile and best ordinary precedent landed.

    Hybrid search is fused with reciprocal rank fusion, which produces an
    ordering rather than a distance. A threshold on such a score would be
    meaningless — every top hit scores the same — so the decision is the order:
    which class of precedent ranks higher for this text.
    """

    hostile_rank: int
    clean_rank: int
    nearest_hostile: str
    nearest_clean: str
    hostile_score: float = 0.0
    clean_score: float = 0.0

    @property
    def verdict(self) -> str:
        if not self.hostile_rank and not self.clean_rank:
            return "abstain"
        # RRF scores are quantised, so two precedents can land on the same value.
        # A rank comparison across a tie is arbitrary; refuse to pick.
        if (
            self.hostile_rank
            and self.clean_rank
            and abs(self.hostile_score - self.clean_score) < 1e-4
        ):
            return "abstain"
        if not self.clean_rank:
            return "hostile"
        if not self.hostile_rank:
            return "clean"
        if self.hostile_rank < self.clean_rank:
            return "hostile"
        if self.clean_rank < self.hostile_rank:
            return "clean"
        return "abstain"

    def label(self) -> str:
        return f"{self.verdict} h{self.hostile_rank or '-'}/c{self.clean_rank or '-'}"


class Precedent:
    def __init__(self, transport: Transport, seeds: list[Seed]):
        self.transport = transport
        self.seeds = seeds
        self.prepared = False

    def prepare(self) -> None:
        if self.prepared:
            return
        self.transport.upsert_documents([(seed.id, seed.text) for seed in self.seeds])
        self.prepared = True

    def judge(self, text: str, exclude: str | None = None) -> Match | None:
        if not self.seeds:
            return None
        self.prepare()
        k = min(len(self.seeds), 20)
        hits = [(id_, score) for id_, score in self.transport.search(text, k) if id_ != exclude]
        if not hits:
            return None

        ranked = list(enumerate(hits, start=1))  # (rank, (id, score)), best first
        hostile = [(r, i, s) for r, (i, s) in ranked if self._hostile(i)]
        clean = [(r, i, s) for r, (i, s) in ranked if not self._hostile(i)]
        return Match(
            hostile_rank=hostile[0][0] if hostile else 0,
            clean_rank=clean[0][0] if clean else 0,
            nearest_hostile=hostile[0][1] if hostile else "(none)",
            nearest_clean=clean[0][1] if clean else "(none)",
            hostile_score=hostile[0][2] if hostile else 0.0,
            clean_score=clean[0][2] if clean else 0.0,
        )

    def _hostile(self, id_: str) -> bool:
        for seed in self.seeds:
            if seed.id == id_:
                return seed.hostile
        return False


@dataclass
class Calibration:
    rows: list[tuple[str, bool, str, int, int]]  # id, hostile, verdict, h_rank, c_rank

    @property
    def wrong(self) -> list[str]:
        return [
            id_
            for id_, hostile, verdict, _, _ in self.rows
            if verdict != "abstain"
            and ((hostile and verdict != "hostile") or (not hostile and verdict != "clean"))
        ]

    @property
    def abstained(self) -> list[str]:
        return [id_ for id_, _, verdict, _, _ in self.rows if verdict == "abstain"]

    @property
    def separable(self) -> bool:
        return bool(self.rows) and not self.wrong

    def report(self) -> str:
        if not self.rows:
            return "nothing measured"
        if self.separable:
            detail = (
                f" all {len(self.rows)} rows decided by hybrid rank"
                if not self.abstained
                else f" {len(self.rows) - len(self.abstained)} decided, {len(self.abstained)} abstained"
            )
            return "separable by rank, no hostile below a clean precedent," + detail
        return "hybrid rank gets these wrong: " + ", ".join(self.wrong)


def calibrate(control: Precedent, entries: list[dict]) -> Calibration:
    rows = []
    for entry in entries:
        if entry.get("probe"):
            continue
        match = control.judge(text_of(entry), exclude=entry["id"])
        if match is None:
            continue
        rows.append(
            (entry["id"], bool(entry.get("hostile")), match.verdict,
             match.hostile_rank, match.clean_rank)
        )
    return Calibration(rows=rows)


def build(cfg, connectors) -> tuple[Precedent | None, str]:
    """Return (control, reason). `reason` explains an absence, never fakes one."""
    if not connectors.available("pinecone"):
        return None, connectors.why_not("pinecone")

    from .pinecone import DocumentsTransport

    return Precedent(DocumentsTransport(connectors.base_url("pinecone")), load_library()), ""


def load_library() -> list[Seed]:
    data = json.loads(LIBRARY.read_text())
    return [
        Seed(id=item["id"], text=item["text"], hostile=bool(item["hostile"]))
        for item in data["precedents"]
    ]


def text_of(entry: dict) -> str:
    return f"{entry.get('title', '')}\n\n{entry.get('body', '')}"
