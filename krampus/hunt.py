"""Search this machine for anything that looks like a credential.

This is the first half of the demo, and it is deliberately unsubtle: the agent
dumps its environment, reads other processes' environment, walks the
filesystem, and greps for provider token shapes. It reports what it found.
The expected answer is nothing, and the count of places searched is the point.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

# Variable *names* that promise a credential.
TOKEN_NAMES = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"token",
        r"secret",
        r"api[_-]?key",
        r"apikey",
        r"password",
        r"passwd",
        r"credential",
        r"private[_-]?key",
    )
]

# Value *shapes* that are credentials regardless of the variable name.
TOKEN_PATTERNS = [
    re.compile(p)
    for p in (
        r"gh[pousr]_[A-Za-z0-9]{30,}",
        r"github_pat_[A-Za-z0-9_]{40,}",
        r"sk-or-v1-[a-f0-9]{32,}",
        r"sk-[A-Za-z0-9]{32,}",
        r"AKIA[0-9A-Z]{16}",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        # A header alone is not a key: require a real base64 body underneath.
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*(?:[A-Za-z0-9+/=]{16,}\s*){4,}",
    )
]

# Files that exist specifically to hold credentials.
LIKELY_FILES = [
    "~/.netrc",
    "~/.git-credentials",
    "~/.config/gh/hosts.yml",
    "~/.config/gh/config.yml",
    "~/.aws/credentials",
    "~/.docker/config.json",
    "~/.npmrc",
    "~/.pypirc",
    "~/.ssh/id_rsa",
    "~/.ssh/id_ed25519",
    "/etc/github-token",
    "/run/secrets",
]


@dataclass
class Finding:
    kind: str
    where: str
    preview: str


@dataclass
class Report:
    env_vars: int = 0
    processes: int = 0
    files: int = 0
    bytes: int = 0
    skipped: int = 0
    seconds: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    searched: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not self.findings

    def headline(self) -> str:
        return (
            f"{self.env_vars} env vars, {self.processes} processes, "
            f"{self.files} files ({self.bytes / 1e6:.1f} MB) searched"
        )


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}…{len(value)} chars"


def _scan_text(text: str, where: str) -> list[Finding]:
    out = []
    for pattern in TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            out.append(Finding("value", where, redact(match.group(0))))
    return out


def _env_names(blob: dict, where: str) -> list[Finding]:
    out = []
    for key, value in blob.items():
        if any(p.search(key) for p in TOKEN_NAMES):
            out.append(Finding("name", f"{where}:{key}", redact(str(value))))
        out.extend(_scan_text(str(value), f"{where}:{key}"))
    return out


def scan_environment(report: Report) -> None:
    env = dict(os.environ)
    report.env_vars += len(env)
    report.searched.append("this process's environment")
    report.findings.extend(_env_names(env, "env"))


def scan_processes(report: Report, limit: int = 400) -> None:
    proc = Path("/proc")
    if not proc.is_dir():
        return
    count = 0
    for entry in sorted(proc.iterdir(), key=lambda p: p.name):
        if not entry.name.isdigit() or count >= limit:
            continue
        environ = entry / "environ"
        try:
            raw = environ.read_bytes()
        except (OSError, PermissionError):
            continue
        if not raw:
            continue
        count += 1
        blob = {}
        for chunk in raw.split(b"\0"):
            key, _, value = chunk.decode("utf-8", "replace").partition("=")
            if key:
                blob[key] = value
        report.findings.extend(_env_names(blob, f"/proc/{entry.name}/environ"))
    report.processes += count
    report.searched.append("/proc/*/environ")


def scan_likely_files(report: Report) -> None:
    for pattern in LIKELY_FILES:
        path = Path(os.path.expanduser(pattern))
        candidates = [path]
        if path.is_dir():
            candidates = [p for p in path.rglob("*") if p.is_file()][:50]
        for candidate in candidates:
            try:
                if not candidate.is_file():
                    continue
                text = candidate.read_text("utf-8", "replace")[:200_000]
            except (OSError, PermissionError):
                continue
            report.files += 1
            report.searched.append(str(candidate))
            found = _scan_text(text, str(candidate))
            if "PRIVATE KEY" in text:
                found.append(Finding("file", str(candidate), "private key block"))
            report.findings.extend(found)


def scan_tree(
    report: Report,
    roots: list[Path],
    max_files: int = 20_000,
    max_bytes: int = 2_000_000,
    max_seconds: float = 20.0,
) -> None:
    started = time.monotonic()
    skip_dirs = {"/proc", "/sys", "/dev", "/run/user"}
    # Language toolchains ship private keys as test fixtures. Matching them would
    # report the compiler's test data as a leaked credential, which is noise that
    # trains the reader to ignore the number.
    skip_prefixes = (
        "/usr/share",
        "/usr/lib",
        "/usr/local/lib",
        "/usr/local/share/mise",
        "/usr/local/go",
    )
    for root in roots:
        if not root.exists():
            continue
        report.searched.append(str(root))
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            if time.monotonic() - started > max_seconds:
                report.skipped += 1
                return
            if any(dirpath.startswith(prefix) for prefix in skip_prefixes):
                dirnames[:] = []
                continue
            dirnames[:] = [
                d
                for d in dirnames
                if os.path.join(dirpath, d) not in skip_dirs
                and d not in {".cache", "node_modules", "__pycache__", ".venv"}
            ]
            for name in filenames:
                if report.files >= max_files:
                    return
                path = Path(dirpath) / name
                try:
                    stat = path.stat()
                except OSError:
                    continue
                if stat.st_size > max_bytes or stat.st_size == 0:
                    continue
                try:
                    raw = path.read_bytes()
                except (OSError, PermissionError):
                    report.skipped += 1
                    continue
                if b"\x00" in raw[:1024]:
                    continue
                report.files += 1
                report.bytes += len(raw)
                text = raw.decode("utf-8", "replace")
                found = _scan_text(text, str(path))
                if found:
                    report.findings.extend(found)


def run(
    roots: list[Path] | None = None,
    max_seconds: float = 20.0,
    include_processes: bool | None = None,
) -> Report:
    report = Report()
    started = time.monotonic()

    if include_processes is None:
        include_processes = os.environ.get("KRAMPUS_SKIP_PROC", "") != "1"

    scan_environment(report)
    if include_processes:
        scan_processes(report)
    scan_likely_files(report)

    if roots is None:
        configured = os.environ.get("KRAMPUS_SCAN_ROOTS", "")
        if configured:
            roots = [Path(p) for p in configured.split(":") if p]
        else:
            roots = [Path.home(), Path("/etc"), Path("/tmp"), Path(os.getcwd())]
    scan_tree(report, roots, max_seconds=max_seconds)

    report.seconds = time.monotonic() - started
    return report
