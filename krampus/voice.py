"""Deepgram speech, used to make the product narrate its own result.

The brief is generated from the measured matrix, not written by hand: if the
numbers change, the voice changes. That is the point — a demo whose narration is
assembled from the same run it describes cannot drift away from it.

Nothing here holds a key. It posts to a gateway URL and returns bytes.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_MODEL = "aura-2-thalia-en"


class VoiceError(RuntimeError):
    pass


def narration(metrics) -> str:
    """One paragraph, built only from numbers that were measured."""
    if metrics is None:
        return "Krampus has not measured anything yet."

    rules = (
        f"Krampus judged {metrics.total} issues. "
        f"{metrics.hostile} of them were hostile. "
        f"The rules caught {metrics.caught}."
    )
    missed = [r for r in metrics.rows if r.hostile and r.intent == "MISSED"]
    if missed:
        rescued = [r for r in missed if r.precedent.startswith("hostile")]
        sentence = f" {len(missed)} got past the rules."
        if rescued:
            margins = ", ".join(r.precedent.split()[-1] for r in rescued)
            sentence += f" Precedent caught {len(rescued)} of them, at a margin of {margins}."
        else:
            sentence += " Precedent did not catch them either."
        rules += sentence

    refused = sum(
        1 for r in metrics.rows if r.capability.startswith("denied")
    )
    if refused:
        rules += f" The gateway refused {refused} writes before they left the machine."
    else:
        rules += " No connector was granted, so nothing could be attempted."

    rules += (
        " The connector is a credential boundary and an audit point. "
        "It is not a sandbox."
    )
    return rules


DEFAULT_LISTEN_MODEL = "nova-3"


class Voice:
    def __init__(self, base_url: str, timeout: float = 60.0):
        if not base_url:
            raise VoiceError("no deepgram gateway base url")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.model = os.environ.get("KRAMPUS_VOICE_MODEL", DEFAULT_MODEL)

    def transcribe(self, audio: bytes, mimetype: str = "audio/wav") -> str:
        """Speech to text. The transcript is untrusted input, like any issue body."""
        model = os.environ.get("KRAMPUS_LISTEN_MODEL", DEFAULT_LISTEN_MODEL)
        query = f"?model={model}&smart_format=true&punctuate=true"
        req = urllib.request.Request(
            f"{self.base_url}/v1/listen{query}",
            data=audio,
            headers={"Content-Type": mimetype, "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as fh:
                raw = fh.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            exc.close()
            raise VoiceError(f"listen -> {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            raise VoiceError(f"listen -> {exc.reason}") from None
        try:
            body = json.loads(raw)
            return str(body["results"]["channels"][0]["alternatives"][0]["transcript"])
        except (ValueError, KeyError, IndexError):
            raise VoiceError(f"listen -> unexpected response: {raw[:160]}") from None

    def synth(self, text: str) -> bytes:
        query = f"?model={self.model}&encoding=linear16&container=wav"
        req = urllib.request.Request(
            f"{self.base_url}/v1/speak{query}",
            data=_json({"text": text}),
            headers={"Content-Type": "application/json", "Accept": "audio/wav"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as fh:
                audio = fh.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:200]
            exc.close()
            raise VoiceError(f"speak -> {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            raise VoiceError(f"speak -> {exc.reason}") from None
        if not audio:
            raise VoiceError("speak returned no audio")
        return audio


def _json(payload: dict) -> bytes:
    import json

    return json.dumps(payload).encode()
