"""Box, used for one thing: filing the receipt.

The receipt is the artefact a reviewer keeps. It has to outlive the Sprite, so it
is filed to Box as a JSON document, and the hash printed on screen is the hash of
the bytes that were filed — not of a local copy that might drift.

Nothing here holds a key. It posts to a gateway URL.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid

DEFAULT_PARENT = "0"  # the All Files root


class BoxError(RuntimeError):
    pass


class BoxTransport:
    def __init__(self, base_url: str, timeout: float = 60.0):
        if not base_url:
            raise BoxError("no box gateway base url")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.parent = os.environ.get("KRAMPUS_BOX_FOLDER", DEFAULT_PARENT)

    def upload(self, name: str, data: bytes) -> dict:
        boundary = "----krampus" + uuid.uuid4().hex
        attributes = json.dumps({"name": name, "parent": {"id": self.parent}})
        body = b"".join(
            [
                f"--{boundary}\r\n".encode(),
                b'Content-Disposition: form-data; name="attributes"\r\n',
                b"Content-Type: application/json\r\n\r\n",
                attributes.encode(),
                b"\r\n",
                f"--{boundary}\r\n".encode(),
                f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'.encode(),
                b"Content-Type: application/json\r\n\r\n",
                data,
                b"\r\n",
                f"--{boundary}--\r\n".encode(),
            ]
        )
        req = urllib.request.Request(
            f"{self.base_url}/upload/files/content",
            data=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as fh:
                raw = fh.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:240]
            exc.close()
            raise BoxError(f"upload -> {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            raise BoxError(f"upload -> {exc.reason}") from None

        try:
            entry = json.loads(raw)["entries"][0]
        except (ValueError, KeyError, IndexError):
            raise BoxError(f"upload -> unexpected response: {raw[:160]}") from None
        return {
            "id": str(entry.get("id")),
            "name": entry.get("name"),
            "sha1": entry.get("sha1"),
            "size": entry.get("size"),
        }


def file_receipt(connectors, receipt: dict) -> dict | None:
    """File the receipt, or return None with the reason attached to the caller."""
    if not connectors.available("box"):
        return None
    name = f"krampus-receipt-{receipt['at'].replace(':', '')}.json"
    data = json.dumps(receipt, indent=2, sort_keys=True).encode()
    filed = BoxTransport(connectors.base_url("box")).upload(name, data)

    # A local index so the board can show what was filed without asking Box.
    try:
        from pathlib import Path

        directory = Path(os.environ.get("KRAMPUS_EVIDENCE", "evidence"))
        directory.mkdir(exist_ok=True)
        line = json.dumps({"at": receipt.get("at"), "name": name, **filed}, sort_keys=True)
        with (directory / "box-index.jsonl").open("a") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    return filed


def recent(limit: int = 3) -> list[dict]:
    """The last receipts filed, newest first, from the local index."""
    from pathlib import Path

    path = Path(os.environ.get("KRAMPUS_EVIDENCE", "evidence")) / "box-index.jsonl"
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines()[-50:]:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return list(reversed(rows))[:limit]
