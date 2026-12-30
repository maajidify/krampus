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

DEFAULT_NAMESPACE = "krampus"
DEFAULT_API_VERSION = "2026-10"
DEFAULT_FIELD = "text"

# The Documents API is served by the index host, not the control-plane host, so
# the base is the gateway URL plus the namespace path. Both halves are
# overridable because the connector's usage_snippet is the authority on what the
# gateway will accept, and the first live call may disagree with the default.
DEFAULT_NAMESPACE_PATH = "/namespaces/{namespace}/documents"


class PrecedentError(RuntimeError):
    pass


class DocumentsTransport:
    def __init__(self, base_url: str, timeout: float = 20.0):
        if not base_url:
            raise PrecedentError("no pinecone gateway base url")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.namespace = os.environ.get("KRAMPUS_PINECONE_NAMESPACE", DEFAULT_NAMESPACE)
        self.field = os.environ.get("KRAMPUS_PINECONE_FIELD", DEFAULT_FIELD)
        self.api_version = os.environ.get("KRAMPUS_PINECONE_VERSION", DEFAULT_API_VERSION)
        template = os.environ.get("KRAMPUS_PINECONE_NAMESPACE_PATH", DEFAULT_NAMESPACE_PATH)
        self.namespace_path = template.format(namespace=self.namespace).rstrip("/")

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
        data = self._post(
            "/search",
            {
                "top_k": k,
                "score_by": [
                    {"type": "text", "fields": [self.field], "query": text},
                    {"type": "embed", "fields": [self.field], "query": text},
                ],
                "fusion": {"type": "rrf"},
            },
        )
        matches = data.get("matches") or []
        out = []
        for match in matches:
            score = match.get("_score", match.get("score", 0.0))
            out.append((str(match.get("_id")), float(score)))
        return out
