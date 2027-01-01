#!/usr/bin/env python3
"""Generate the narration, one file per scene, through the Deepgram connector.

Run inside the Sprite: the voice is reached by URL, and the key stays in the
gateway like every other credential here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from krampus.config import load  # noqa: E402
from krampus.connectors import Connectors  # noqa: E402
from krampus.gateway import Gateway  # noqa: E402
from krampus.voice import Voice, VoiceError  # noqa: E402


def main() -> int:
    connectors = Connectors(Gateway(load()))
    if not connectors.available("deepgram"):
        print("deepgram unavailable:", connectors.why_not("deepgram"))
        return 1

    voice = Voice(connectors.base_url("deepgram"))
    out = Path("video/narration")
    out.mkdir(parents=True, exist_ok=True)

    scenes = json.loads(Path("video/scenes.json").read_text())["scenes"]
    for scene in scenes:
        try:
            audio = voice.synth(scene["narration"])
        except VoiceError as exc:
            print(scene["id"], "FAILED", str(exc)[:100])
            return 1
        path = out / f"{scene['id']}.wav"
        path.write_bytes(audio)
        print(f"{scene['id']}  {len(audio) / 1024:.0f} KB  {scene['narration'][:52]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
