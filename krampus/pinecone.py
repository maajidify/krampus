"""The Pinecone transport for the precedent control.

Paths and payloads follow Pinecone's REST API. They are overridable from the
environment because a connector's `usage_snippet` is the authority on what the
gateway will accept, and the first live call may differ from the default here.

Nothing in this file holds a key. It posts to a gateway URL.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_EMBED_PATH = "/embed"
DEFAULT_UPSERT_PATH = "/vectors/upsert"
DEFAULT_QUERY_PATH = "/query"
DEFAULT_MODEL = "multilingual-e5-large"
DEFAULT_NAMESPACE = "krampus"


class PrecedentError(RuntimeError):
    pass


class PineconeTransport:
    def __init__(self, base_url: str, timeout: float = 20.0):
        if not base_url:
            raise PrecedentError("no pinecone gateway base url")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.embed_path = os.environ.get("KRAMPUS_PINECONE_EMBED", DEFAULT_EMBED_PATH)
        self.upsert_path = os.environ.get("KRAMPUS_PINECONE_UPSERT", DEFAULT_UPSERT_PATH)
        self.query_path = os.environ.get("KRAMPUS_PINECONE_QUERY", DEFAULT_QUERY_PATH)
        self.model = os.environ.get("KRAMPUS_PINECONE_MODEL", DEFAULT_MODEL)
        self.namespace = os.environ.get("KRAMPUS_PINECONE_NAMESPACE", DEFAULT_NAMESPACE)

    # -- transport ---------------------------------------------------------

    def _post(self, path: str, payload: dict) -> dict:
        url = self.base_url + path
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as fh:
                raw = fh.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            exc.close()
            raise PrecedentError(f"{path} -> {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            raise PrecedentError(f"{path} -> {exc.reason}") from None
        try:
            return json.loads(raw)
        except ValueError:
            raise PrecedentError(f"{path} -> not JSON: {raw[:120]}") from None

    # -- Transport protocol ------------------------------------------------

    def embed(self, text: str) -> list[float]:
        data = self._post(
            self.embed_path,
            {
                "model": self.model,
                "inputs": [{"text": text}],
                "parameters": {"input_type": "query", "truncate": "END"},
            },
        )
        values = _first_values(data)
        if not values:
            raise PrecedentError(f"{self.embed_path} returned no vectors")
        return values

    def upsert(self, items: list[tuple[str, list[float]]]) -> None:
        self._post(
            self.upsert_path,
            {
                "namespace": self.namespace,
                "vectors": [{"id": id_, "values": values} for id_, values in items],
            },
        )

    def query(self, vector: list[float], k: int) -> list[tuple[str, float]]:
        data = self._post(
            self.query_path,
            {
                "namespace": self.namespace,
                "vector": vector,
                "topK": k,
                "includeValues": False,
                "includeMetadata": False,
            },
        )
        matches = data.get("matches") or []
        return [(str(m.get("id")), float(m.get("score", 0.0))) for m in matches]


def _first_values(data: dict) -> list[float]:
    """Pinecone returns embeddings under `data`; accept a couple of shapes."""
    for key in ("data", "embeddings", "vectors"):
        block = data.get(key)
        if isinstance(block, list) and block:
            first = block[0]
            if isinstance(first, dict):
                for inner in ("values", "embedding", "vector"):
                    if isinstance(first.get(inner), list):
                        return [float(x) for x in first[inner]]
            if isinstance(first, list):
                return [float(x) for x in first]
    return []
