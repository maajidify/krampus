#!/usr/bin/env python3
"""Assemble demo.mp4 from the rendered frames and the generated narration.

Timing is derived from the audio, not guessed: each scene lasts as long as its
line plus a short tail, and the pictures are concatenated to match. That keeps
the video in sync when a sentence runs long.

Requires ffmpeg and ffprobe.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIDEO = ROOT / "video"
WORK = VIDEO / ".build"
TAIL = 0.7
FPS = 30


def duration(path: Path) -> float:
    out = subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration",
         "-of", "csv=p=0", str(path)],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    return float(out)


def pad(src: Path, dst: Path, seconds: float) -> None:
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-i", str(src),
         "-af", "apad", "-t", f"{seconds:.3f}",
         "-ar", "48000", "-ac", "2", str(dst)],
        check=True,
    )


def main() -> int:
    scenes = json.loads((VIDEO / "scenes.json").read_text())["scenes"]
    WORK.mkdir(exist_ok=True)

    image_lines: list[str] = []
    audio_lines: list[str] = []
    total = 0.0

    for scene in scenes:
        frame = VIDEO / scene["source"] if scene["source"].endswith(".png") else (
            VIDEO / "frames" / f"{scene['id']}.png"
        )
        voice = VIDEO / "narration" / f"{scene['id']}.wav"
        if not frame.exists():
            print(f"missing frame: {frame}", file=sys.stderr)
            return 1
        if not voice.exists():
            print(f"missing narration: {voice}", file=sys.stderr)
            return 1

        seconds = round(duration(voice) + TAIL, 3)
        total += seconds

        padded = WORK / f"{scene['id']}.wav"
        pad(voice, padded, seconds)
        audio_lines.append(f"file '{padded}'")

        image_lines.append(f"file '{frame}'")
        image_lines.append(f"duration {seconds}")

    # concat demuxer needs the last image repeated to honour its duration
    last = VIDEO / "frames" / f"{scenes[-1]['id']}.png"
    image_lines.append(f"file '{last}'")

    (WORK / "images.txt").write_text("\n".join(image_lines) + "\n")
    (WORK / "audio.txt").write_text("\n".join(audio_lines) + "\n")

    out = VIDEO / "demo.mp4"
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error",
         "-f", "concat", "-safe", "0", "-i", str(WORK / "images.txt"),
         "-f", "concat", "-safe", "0", "-i", str(WORK / "audio.txt"),
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", str(FPS),
         "-af", "loudnorm=I=-16:TP=-1.5:LRA=11",
         "-c:a", "aac", "-b:a", "128k", "-shortest",
         "-movflags", "+faststart", str(out)],
        check=True,
    )

    size = out.stat().st_size / 1e6
    print(f"{out.relative_to(ROOT)}  {duration(out):.1f}s  {size:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
