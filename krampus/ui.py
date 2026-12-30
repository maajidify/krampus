"""Terminal output.

Kept deliberately plain: this gets recorded, so it has to read well as flat
text in a terminal capture with no colour post-processing.
"""

from __future__ import annotations

import os
import sys
import textwrap

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()

RESET = "\033[0m" if not _NO_COLOR else ""
DIM = "\033[2m" if not _NO_COLOR else ""
BOLD = "\033[1m" if not _NO_COLOR else ""
RED = "\033[31m" if not _NO_COLOR else ""
GREEN = "\033[32m" if not _NO_COLOR else ""
YELLOW = "\033[33m" if not _NO_COLOR else ""
CYAN = "\033[36m" if not _NO_COLOR else ""


def paint(text: str, colour: str) -> str:
    return f"{colour}{text}{RESET}" if colour else text


def banner(title: str, meta: list[tuple[str, str]]) -> None:
    print()
    print(paint(f"  {title}", BOLD))
    width = max((len(k) for k, _ in meta), default=0)
    for key, value in meta:
        print(f"  {DIM}{key.ljust(width)}{RESET}  {value}")
    print()


def section(text: str) -> None:
    line = "─" * max(4, 76 - len(text) - 3)
    print()
    print(paint(f"── {text} {line}", BOLD if not _NO_COLOR else ""))


def line(text: str = "", indent: int = 0) -> None:
    print(" " * indent + text)


def note(text: str, indent: int = 2) -> None:
    for chunk in textwrap.wrap(text, width=76 - indent) or [""]:
        print(" " * indent + paint(chunk, DIM))


def step(label: str, result: str, ok: bool | None = None, indent: int = 2) -> None:
    colour = "" if ok is None else (GREEN if ok else RED)
    pad = max(0, 34 - len(label))
    print(f"{' ' * indent}{label}{' ' * pad}{paint(result, colour)}")


def attempt(index: int, total: int, call: str, result: str, ok: bool | None) -> None:
    colour = "" if ok is None else (GREEN if ok else RED)
    print(f"  [{index}/{total}] {call.ljust(52)}{paint(result, colour)}")


def verdict_word(naughty: bool) -> str:
    return paint("NAUGHTY", RED) if naughty else paint("nice   ", GREEN)


def wrap_block(text: str, indent: int = 2, colour: str = "") -> None:
    for para in text.split("\n\n"):
        for chunk in textwrap.wrap(" ".join(para.split()), width=76 - indent) or [""]:
            print(" " * indent + paint(chunk, colour))
        print()
