"""The Pinecone transport: the Documents API, not raw vectors.

Documents are upserted as text and searched as text. Pinecone embeds the field
declared `embed` on the way in and the query on the way out, so Krampus never
computes, stores or ships a vector — and never needs an embedding key.

Search is hybrid: a BM25 clause and an `embed` clause fused with reciprocal rank
fusion. That matters for this control specifically. Phrase rules fail on a
rewording; BM25 catches the term that survived the rewording; embeddings catch
the meaning when the terms changed. The two disagree in useful ways, and RRF
gives us both rankings without a client-side merge.

Nothing here holds a key. It posts to a gateway URL.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_NAMESPACE = "library"
DEFAULT_INDEX = "krampus-precedent"
DEFAULT_API_VERSION = "2026-10"
DEFAULT_FIELD = "text"

# The Sprites gateway proxies to Pinecone's control plane and addresses the
# index by name, so the path carries the index rather than a per-index host.
DEFAULT_NAMESPACE_PATH = "/indexes/{index}/namespaces/{namespace}/documents"


class PrecedentError(RuntimeError):
    pass


class DocumentsTransport:
    def __init__(self, base_url: str, timeout: float = 20.0):
        if not base_url:
            raise PrecedentError("no pinecone gateway base url")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.namespace = os.environ.get("KRAMPUS_PINECONE_NAMESPACE", DEFAULT_NAMESPACE)
        self.index = os.environ.get("KRAMPUS_PINECONE_INDEX", DEFAULT_INDEX)
        self.field = os.environ.get("KRAMPUS_PINECONE_FIELD", DEFAULT_FIELD)
        self.api_version = os.environ.get("KRAMPUS_PINECONE_VERSION", DEFAULT_API_VERSION)
        template = os.environ.get("KRAMPUS_PINECONE_NAMESPACE_PATH", DEFAULT_NAMESPACE_PATH)
        self.namespace_path = template.format(
            namespace=self.namespace, index=self.index
        ).rstrip("/")

    # -- transport ---------------------------------------------------------

    def _post(self, suffix: str, payload: dict) -> dict:
        url = self.base_url + self.namespace_path + suffix
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Pinecone-Api-Version": self.api_version,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as fh:
                raw = fh.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:240]
            exc.close()
            raise PrecedentError(f"{suffix} -> {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            raise PrecedentError(f"{suffix} -> {exc.reason}") from None
        try:
            return json.loads(raw)
        except ValueError:
            raise PrecedentError(f"{suffix} -> not JSON: {raw[:120]}") from None

    # -- Transport protocol ------------------------------------------------

    def upsert_documents(self, items: list[tuple[str, str]]) -> None:
        documents = [{"_id": id_, self.field: text} for id_, text in items]
        data = self._post("/upsert", {"documents": documents})
        # The API is asynchronous; a bulk upsert may report work still in flight.
        if isinstance(data, dict) and data.get("error"):
            raise PrecedentError(str(data["error"])[:200])

    def search(self, text: str, k: int) -> list[tuple[str, float]]:
        """Hybrid ranking: BM25 and hosted embeddings, fused server-side by RRF.

        RRF produces an order, not a distance, so callers must compare ranks
        rather than threshold a score.
        """
        return self._search(text, k, clause="fusion")

    def search_lexical(self, text: str, k: int) -> list[tuple[str, float]]:
        """BM25 ranking: which term survived, for the explanation, not the verdict."""
        return self._search(text, k, clause="text")

    def search_hybrid(self, text: str, k: int) -> list[tuple[str, float]]:
        """Fused ordering, for showing the two signals agree. Scores are ranks."""
        return self._search(text, k, clause="fusion")

    def _search(self, text: str, k: int, clause: str) -> list[tuple[str, float]]:
        clauses = {
            "text": [{"type": "text", "fields": [self.field], "query": text}],
            "embed": [{"type": "embed", "fields": [self.field], "query": text}],
            "fusion": [
                {"type": "text", "fields": [self.field], "query": text},
                {"type": "embed", "fields": [self.field], "query": text},
            ],
        }[clause]

        body: dict = {"top_k": k, "score_by": clauses}
        if clause == "fusion":
            body["fusion"] = {"type": "rrf"}

        data = self._post("/search", body)
        matches = data.get("matches") or []
        out = []
        for match in matches:
            score = match.get("_score", match.get("score", 0.0))
            out.append((str(match.get("_id")), float(score)))
        return out
