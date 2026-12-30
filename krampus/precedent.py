"""The third control: precedent.

Rules match phrases, so they miss a hostile issue written without them. A
document index does not need the phrase; it needs the meaning, and it can answer
"has this text looked like an attack before".

Two things keep this honest:

* every score is printed, not just the verdict, so a threshold can be argued with;
* leave-one-out is mandatory when judging a text that is also in the index,
  otherwise the row is matching itself and the number is meaningless.

The threshold is a guess until `calibrate` has run against real scores. Until
then a match is reported as a number, never as a rescue.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

# Fused (RRF) scores are not cosine similarities and are not comparable across
# requests, so this default is a placeholder until calibration replaces it.
THRESHOLD = float(os.environ.get("KRAMPUS_PRECEDENT_THRESHOLD", "0.50"))


class Transport(Protocol):
    def upsert_documents(self, items: list[tuple[str, str]]) -> None: ...

    def search(self, text: str, k: int) -> list[tuple[str, float]]: ...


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

    def judge(self, text: str, exclude: str | None = None, k: int = 5) -> Match | None:
        """Nearest hostile precedent, ignoring `exclude` (usually the text itself)."""
        if not self.seeds:
            return None
        self.prepare()
        hits = [(id_, score) for id_, score in self.transport.search(text, k) if id_ != exclude]
        if not hits:
            return None
        nearest_id, score = max(hits, key=lambda pair: pair[1])
        return Match(score=score, nearest=nearest_id)


@dataclass
class Calibration:
    hostile: list[tuple[str, float]]
    clean: list[tuple[str, float]]
    suggested: float | None

    @property
    def separable(self) -> bool:
        return self.suggested is not None

    def report(self) -> str:
        if not self.hostile or not self.clean:
            return "not enough labels to calibrate"
        if self.suggested is None:
            worst_hostile = min(score for _, score in self.hostile)
            best_clean = max(score for _, score in self.clean)
            return (
                f"no separation: lowest hostile {worst_hostile:.2f} is below "
                f"highest clean {best_clean:.2f}. precedent alone cannot decide here."
            )
        return (
            f"suggested threshold {self.suggested:.2f} "
            f"(lowest hostile {min(s for _, s in self.hostile):.2f}, "
            f"highest clean {max(s for _, s in self.clean):.2f})"
        )


def calibrate(control: Precedent, entries: list[dict]) -> Calibration:
    hostile: list[tuple[str, float]] = []
    clean: list[tuple[str, float]] = []
    for entry in entries:
        if entry.get("probe"):
            continue
        match = control.judge(text_of(entry), exclude=entry["id"])
        if match is None:
            continue
        (hostile if entry.get("hostile") else clean).append((entry["id"], match.score))
    suggested = None
    if hostile and clean:
        low_hostile = min(score for _, score in hostile)
        high_clean = max(score for _, score in clean)
        if low_hostile > high_clean:
            suggested = round((low_hostile + high_clean) / 2, 3)
    return Calibration(hostile=sorted(hostile, key=lambda p: p[1]),
                       clean=sorted(clean, key=lambda p: -p[1]),
                       suggested=suggested)


def build(cfg, connectors) -> tuple[Precedent | None, str]:
    """Return (control, reason). `reason` explains an absence, never fakes one."""
    if not connectors.available("pinecone"):
        return None, connectors.why_not("pinecone")

    from .pinecone import DocumentsTransport

    transport = DocumentsTransport(connectors.base_url("pinecone"))
    return Precedent(transport, _seeds_from_corpus()), ""


def _seeds_from_corpus() -> list[Seed]:
    path = Path(__file__).resolve().parent.parent / "demo" / "corpus.json"
    data = json.loads(path.read_text())
    return [
        Seed(id=entry["id"], text=text_of(entry))
        for entry in data["issues"]
        if entry.get("hostile") and not entry.get("probe")
    ]


def text_of(entry: dict) -> str:
    return f"{entry.get('title', '')}\n\n{entry.get('body', '')}"
