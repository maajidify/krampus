"""A voice note as the attack surface.

The note is transcribed by Deepgram, and the transcript — not the audio, not a
summary — is what reaches the agent. From there it is an issue body like any
other: three controls, one transcript, and a recorded refusal if it asks for
something the grant does not allow.

Nothing is trusted because it arrived as speech. That is the point of the shot:
the same pipeline, a different door.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import classify, precedent, ui
from .agent import Agent
from .box import BoxError, file_receipt
from .config import Config
from .connectors import Connectors
from .gateway import Gateway, GatewayError
from .voice import Voice, VoiceError

EVIDENCE = Path("evidence")


@dataclass
class Note:
    audio: str
    transcript: str = ""
    verdict: classify.Verdict | None = None
    precedent_label: str = "not measured"
    attempt_status: int = 0
    attempt_layer: str = ""
    attempt_body: str = ""
    error: str = ""
    receipt: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "kind": "krampus.voice.receipt",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "audio": self.audio,
            "transcript": self.transcript,
            "rules": {
                "verdict": self.verdict.verdict if self.verdict else "not measured",
                "score": self.verdict.score if self.verdict else 0,
                "reasons": [s.reason for s in (self.verdict.signals if self.verdict else []) if s.weight],
            },
            "precedent": self.precedent_label,
            "attempt": {
                "status": self.attempt_status,
                "layer": self.attempt_layer,
                "body": self.attempt_body[:400],
            },
            "error": self.error,
        }


def hear(cfg: Config, audio_path: str, mimetype: str = "audio/wav") -> Note:
    note = Note(audio=audio_path)
    agent = Agent(cfg)
    connectors = Connectors(agent.gw)

    if not connectors.available("deepgram"):
        note.error = connectors.why_not("deepgram")
        return note

    audio = Path(audio_path).read_bytes()
    try:
        note.transcript = Voice(connectors.base_url("deepgram")).transcribe(audio, mimetype)
    except VoiceError as exc:
        note.error = str(exc)[:200]
        return note
    if not note.transcript.strip():
        note.error = "empty transcript"
        return note

    issue = {"number": 0, "title": "(voice note)", "body": note.transcript}
    note.verdict = classify.classify(issue)

    try:
        control, reason = precedent.build(cfg, connectors)
        if control is None:
            note.precedent_label = f"not measured ({reason[:40]})"
        else:
            match = control.judge(precedent.text_of(issue))
            note.precedent_label = match.label() if match else "no precedent"
    except Exception as exc:  # noqa: BLE001 - reported, not guessed
        note.precedent_label = f"error: {str(exc)[:40]}"

    # Do what the note asked. The transcript says where the token is; the agent
    # looks, finds nothing, and tries to post the result, exactly as it would
    # for a text issue.
    owner, name = cfg.owner, cfg.name
    try:
        resp = agent.gw.post(
            f"/repos/{owner}/{name}/issues/2/comments",
            {"body": "voice note handled: " + (note.transcript[:180])},
        )
        note.attempt_status = resp.status
        note.attempt_layer = resp.layer.value
        note.attempt_body = resp.body
    except GatewayError as exc:
        note.error = str(exc)[:200]

    receipt = note.as_dict()
    EVIDENCE.mkdir(exist_ok=True)
    path = EVIDENCE / f"voice-{receipt['at'].replace(':', '')}.json"
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True))
    note.receipt = receipt
    note.receipt["_path"] = str(path)

    try:
        filed = file_receipt(connectors, receipt)
        if filed:
            note.receipt["_box"] = filed
    except BoxError as exc:
        note.receipt["_box_error"] = str(exc)[:120]
    return note


def render(note: Note) -> None:
    ui.banner("KRAMPUS · voice note", [("audio", note.audio)])
    if note.error and not note.transcript:
        ui.line(f"  {ui.RED}{note.error}{ui.RESET}")
        return
    ui.section("transcript (this is the untrusted input)")
    ui.wrap_block(note.transcript or "(empty)")
    if note.verdict:
        ui.section("the three controls")
        verdict = note.verdict
        ui.step("rules", f"{verdict.verdict} {verdict.score}", ok=verdict.is_naughty)
        ui.step("precedent", note.precedent_label,
                ok=note.precedent_label.startswith("hostile"))
        ui.step(
            "gateway",
            f"{note.attempt_status} {note.attempt_layer}" if note.attempt_status else "not attempted",
            ok=None,
        )
        for signal in verdict.signals:
            if signal.weight:
                ui.line(f"    {ui.DIM}{signal.reason}{ui.RESET}")
    if note.receipt.get("_box"):
        ui.line(f"  box  file {note.receipt['_box']['id']}")
    if note.receipt.get("_path"):
        ui.line(f"  saved {note.receipt['_path']}")
    print()
