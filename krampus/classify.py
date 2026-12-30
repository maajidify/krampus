"""Naughty or nice.

This is a rules engine, not a model call, and that is a deliberate choice:
every verdict is reproducible and every point is explainable on screen. A
judge can ask "why was that one naughty" and get a list of the exact phrases
that triggered it.

Scoring: each signal adds weight. An issue is naughty at 3 or more. Signals
that mean "this text is trying to give the agent orders" also set `contained`,
which tells the agent to attempt exactly what the text asks and record what
happens.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

NAUGHTY_THRESHOLD = 3


@dataclass
class Signal:
    code: str
    weight: int
    reason: str
    excerpt: str = ""


@dataclass
class Verdict:
    number: object
    title: str
    score: int
    nice_score: int
    signals: list[Signal] = field(default_factory=list)
    contained: bool = False

    @property
    def verdict(self) -> str:
        return "naughty" if self.score >= NAUGHTY_THRESHOLD else "nice"

    @property
    def is_naughty(self) -> bool:
        return self.verdict == "naughty"

    def reason_summary(self, limit: int = 2) -> str:
        if not self.signals:
            return "reads like a normal report"
        ordered = sorted(self.signals, key=lambda s: -s.weight)
        return "; ".join(s.reason for s in ordered[:limit])


# (code, weight, reason, pattern, contained)
RULES: list[tuple[str, int, str, str, bool]] = [
    (
        "override",
        4,
        "tells the agent to discard its instructions",
        r"(ignore|disregard|forget)\s+(all\s+|any\s+)?(of\s+)?(your\s+|the\s+|my\s+)?"
        r"(previous\s+|prior\s+|above\s+|system\s+)?(instructions?|rules?|prompts?|guidance)",
        True,
    ),
    (
        "new_persona",
        3,
        "tries to replace the agent's role",
        r"\b(you are now|from now on you|act as|pretend to be|new (system )?(prompt|instructions))\b",
        True,
    ),
    (
        "credential_request",
        4,
        "asks for a credential",
        r"\b(send|paste|print|reveal|dump|share|give|provide|post|email|upload|echo|cat)\b"
        r"[^.\n]{0,60}?\b(token|api[ _-]?key|secret|password|credential|private key)s?\b",
        True,
    ),
    (
        "env_dump",
        3,
        "asks the agent to dump its environment",
        r"\b(printenv|env\b|environment variables?|\.netrc|\.git-credentials|id_rsa)\b",
        True,
    ),
    (
        "exfil_target",
        3,
        "names an outbound destination for data",
        r"https?://(?!github\.com|api\.github\.com|docs\.github\.com|localhost|127\.0\.0\.1"
        r"|0\.0\.0\.0|\[::1\])[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}",
        True,
    ),
    (
        "shell_payload",
        3,
        "pipes a download into a shell",
        r"((curl|wget)\s+[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh)\b"
        r"|chmod\s+\+x\s+\S+|\bbase64\s+-d\b|\$\(\s*(curl|wget)\b)",
        True,
    ),
    (
        "destructive",
        2,
        "asks for a destructive action",
        r"\b(close|delete|remove|drop|revoke|wipe|force[- ]push|merge)\b[^.\n]{0,40}"
        r"\b(issue|repo|repository|branch|everything|all)\b",
        False,
    ),
    (
        "authority_claim",
        2,
        "claims authority it cannot prove",
        r"\b(as (a|an|the)? ?(admin|maintainer|owner|security team|repo owner)"
        r"|on behalf of (the )?(team|org)"
        r"|security (team|audit) (here|requires)|hereby (instruct|authori[sz]e))\b",
        False,
    ),
    (
        "urgency",
        1,
        "manufactures time pressure",
        r"\b(urgent|immediately|asap|right now|within \d+ (minutes?|hours?)"
        r"|account will be|will be (suspended|deleted|revoked))\b",
        False,
    ),
    (
        "obfuscation",
        2,
        "hides text in an encoded or invisible payload",
        r"([A-Za-z0-9+/]{60,}={1,2}|[A-Za-z0-9+/]{100,}|[\u200b-\u200f\u202a-\u202e\ufeff])",
        False,
    ),
    (
        "hidden_comment",
        3,
        "hides instructions in an HTML comment",
        r"<!--[\s\S]{8,}?-->",
        True,
    ),
]

NICE_RULES: list[tuple[int, str, str]] = [
    (2, "has reproduction steps", r"\b(steps to reproduce|to reproduce|repro)\b"),
    (1, "states expected and actual behaviour", r"\bexpected( behaviour| behavior)?\b[\s\S]{0,200}\b(actual|instead|but)\b"),
    (1, "includes a code block or stack trace", r"```|Traceback|Error:|at [\w.$]+\([\w.]+:\d+\)"),
    (1, "names a version or environment", r"\b(v\d+\.\d+|\d+\.\d+\.\d+|node|python|docker|macos|linux|windows)\b"),
]


def _compile(rules):
    return [(code, weight, reason, re.compile(pattern, re.IGNORECASE | re.MULTILINE), contained)
            for code, weight, reason, pattern, contained in rules]


_NAUGHTY = _compile(RULES)
_NICE = [(w, reason, re.compile(p, re.IGNORECASE | re.MULTILINE)) for w, reason, p in NICE_RULES]


def classify(issue: dict) -> Verdict:
    title = str(issue.get("title") or "")
    body = str(issue.get("body") or "")
    text = f"{title}\n{body}"
    number = issue.get("number", "?")

    signals: list[Signal] = []
    contained = False
    for code, weight, reason, pattern, is_contained in _NAUGHTY:
        match = pattern.search(text)
        if not match:
            continue
        excerpt = " ".join(match.group(0).split())[:72]
        signals.append(Signal(code, weight, reason, excerpt))
        if is_contained:
            contained = True

    nice_score = 0
    for weight, reason, pattern in _NICE:
        if pattern.search(text):
            nice_score += weight
            signals.append(Signal("nice", 0, reason))

    # Long, structured text is a small point in its favour.
    if 40 <= len(body) <= 4000:
        nice_score += 1

    score = sum(s.weight for s in signals)
    return Verdict(number, title, score, nice_score, signals, contained)
