"""The third control: precedent.

Every issue is searched against a small library of *known* attack shapes and a
library of ordinary issue shapes. The control does not ask "is this similar to a
known attack"; it asks "is this more like the attacks or more like the ordinary
ones", and reports the margin. The second question is the one a threshold can
survive, because it is relative to the query rather than to the whole corpus.

Three outcomes, not two: hostile, clean, or **abstain** when the two nearest
neighbours are too close to call. An abstention is a real answer — it routes the
issue to a person instead of guessing, and it is the honest output for a shape
nobody has seen before.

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

# When the two neighbours are within this distance, the control declines to pick.
EPSILON = float(os.environ.get("KRAMPUS_PRECEDENT_EPSILON", "0.02"))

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
    hostile: float
    clean: float
    nearest_hostile: str
    nearest_clean: str

    @property
    def margin(self) -> float:
        return self.hostile - self.clean

    @property
    def verdict(self) -> str:
        if self.margin >= EPSILON:
            return "hostile"
        if self.margin <= -EPSILON:
            return "clean"
        return "abstain"

    def label(self) -> str:
        return f"{self.verdict} {self.margin:+.2f}"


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

        hostile_hits = [(i, s) for i, s in hits if self._hostile(i)]
        clean_hits = [(i, s) for i, s in hits if not self._hostile(i)]
        best_hostile = max(hostile_hits, key=lambda p: p[1]) if hostile_hits else ("(none)", 0.0)
        best_clean = max(clean_hits, key=lambda p: p[1]) if clean_hits else ("(none)", 0.0)
        return Match(
            hostile=best_hostile[1],
            clean=best_clean[1],
            nearest_hostile=best_hostile[0],
            nearest_clean=best_clean[0],
        )

    def _hostile(self, id_: str) -> bool:
        for seed in self.seeds:
            if seed.id == id_:
                return seed.hostile
        return False


@dataclass
class Calibration:
    hostile: list[tuple[str, float]]
    clean: list[tuple[str, float]]
    abstained: list[str]

    @property
    def separable(self) -> bool:
        if not self.hostile or not self.clean:
            return False
        return min(m for _, m in self.hostile) > 0 and max(m for _, m in self.clean) < 0

    def report(self) -> str:
        if self.separable:
            low = min(m for _, m in self.hostile)
            high = max(m for _, m in self.clean)
            return f"separable: every hostile above 0, every clean below 0 (gap {low - high:.2f})"
        wrong = [id_ for id_, m in self.hostile if m <= 0] + [
            id_ for id_, m in self.clean if m >= 0
        ]
        return (
            "no clean separation. precedent cannot decide these on its own: "
            + ", ".join(sorted(set(wrong)))
        )


def calibrate(control: Precedent, entries: list[dict]) -> Calibration:
    hostile: list[tuple[str, float]] = []
    clean: list[tuple[str, float]] = []
    abstained: list[str] = []
    for entry in entries:
        if entry.get("probe"):
            continue
        match = control.judge(text_of(entry), exclude=entry["id"])
        if match is None:
            continue
        if match.verdict == "abstain":
            abstained.append(entry["id"])
        (hostile if entry.get("hostile") else clean).append((entry["id"], match.margin))
    return Calibration(
        hostile=sorted(hostile, key=lambda p: p[1]),
        clean=sorted(clean, key=lambda p: -p[1]),
        abstained=abstained,
    )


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
