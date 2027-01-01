#!/usr/bin/env python3
"""Render the video frames from the captured output.

Each frame is an MVG drawing: the palette of the board, the same mono face, the
scene label in small caps, and the machine's own lines underneath. Prompt lines
are gold, 2xx green, 4xx red, comments dim — the same grammar as the terminal.
"""

from __future__ import annotations

import json
import re
import subprocess
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIDEO = ROOT / "video"
FONT = "/usr/share/fonts/TTF/JetBrainsMonoNerdFontMono-Bold.ttf"
SANS = "/usr/share/fonts/TTF/JetBrainsMonoNLNerdFontPropo-Bold.ttf"

W, H = 1280, 720
LEFT = 72
TOP = 150
SIZE = 23
STEP = 36
WRAP = 84

COLOURS = {
    "bg": "#0d0b0e",
    "rule": "#241f27",
    "label": "#9a8f86",
    "prompt": "#d9b45a",
    "ok": "#5aa578",
    "bad": "#cf4a3f",
    "dim": "#6f747c",
    "text": "#dfe2e5",
}


def colour_for(line: str) -> str:
    stripped = line.strip()
    if stripped.startswith("$") or stripped.startswith("#"):
        return COLOURS["prompt"] if stripped.startswith("$") else COLOURS["dim"]
    if re.search(r"\b(200|201|202)\b", stripped) and "403" not in stripped:
        return COLOURS["ok"]
    if re.search(r"\b(400|401|403|404|422)\b", stripped):
        return COLOURS["bad"]
    if stripped.startswith("-") or stripped.startswith("·"):
        return COLOURS["dim"]
    return COLOURS["text"]


def escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("'", "’")


def build_mvg(label: str, lines: list[str]) -> str:
    out = [
        "push graphic-context",
        f"viewbox 0 0 {W} {H}",
        f"fill '{COLOURS['bg']}'",
        f"rectangle 0,0 {W},{H}",
        f"fill '{COLOURS['rule']}'",
        f"rectangle {LEFT},96 {W - LEFT},97",
        "font-size 13",
        f"fill '{COLOURS['label']}'",
        f"text {LEFT},78 'KRAMPUS / {escape(label.upper())}'",
        f"font-size {SIZE}",
    ]
    y = TOP
    for line in lines:
        for chunk in textwrap.wrap(line, width=WRAP) or [""]:
            out.append(f"fill '{colour_for(chunk)}'")
            out.append(f"text {LEFT},{y} '{escape(chunk)}'")
            y += STEP
            if y > H - 60:
                return "\n".join(out + ["pop graphic-context"])
    return "\n".join(out + ["pop graphic-context"])


def render(scene: dict) -> Path:
    source = VIDEO / scene["source"]
    if source.suffix == ".png":
        return source
    lines = source.read_text().splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    mvg = VIDEO / "frames" / f"{scene['id']}.mvg"
    png = VIDEO / "frames" / f"{scene['id']}.png"
    mvg.write_text(build_mvg(scene["label"], lines))
    subprocess.run(
        ["convert", "-font", FONT, f"mvg:{mvg}", str(png)],
        check=True,
        capture_output=True,
    )
    return png


def main() -> int:
    (VIDEO / "frames").mkdir(exist_ok=True)
    scenes = json.loads((VIDEO / "scenes.json").read_text())["scenes"]
    for scene in scenes:
        path = render(scene)
        print(f"{scene['id']}  {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
