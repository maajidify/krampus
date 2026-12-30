"""Configuration for Krampus.

Everything is environment-driven so the same code runs unchanged inside a
Sprite, against the local stub gateway in tests, and on a laptop.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import Mapping

# Sprites 2 exposes the gateway on the internal network; Sprites 1 uses the
# public API host. Both accept the same path shape after the root.
SPRITES2_GATEWAY = "http://sprite.internal/v1/gateway"
SPRITES1_GATEWAY = "https://api.sprites.dev/v1/gateway"


@dataclass(frozen=True)
class Config:
    provider: str = "github"
    connection_id: str = ""
    repo: str = ""
    gateway_url: str = ""  # empty means auto-detect
    timeout: float = 20.0
    max_issues: int = 30

    def with_(self, **kw) -> "Config":
        return replace(self, **kw)

    @property
    def owner(self) -> str:
        owner, _, _ = self.repo.partition("/")
        return owner

    @property
    def name(self) -> str:
        _, _, name = self.repo.partition("/")
        return name

    def require_repo(self) -> tuple[str, str]:
        if "/" not in self.repo:
            raise SystemExit(
                "KRAMPUS_REPO is not set. Expected owner/name, for example "
                "KRAMPUS_REPO=acme/website"
            )
        return self.owner, self.name


def load(env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    return Config(
        provider=env.get("KRAMPUS_PROVIDER", "github"),
        connection_id=env.get("KRAMPUS_CONNECTION_ID", ""),
        repo=env.get("KRAMPUS_REPO", ""),
        gateway_url=env.get("KRAMPUS_GATEWAY", ""),
        timeout=float(env.get("KRAMPUS_TIMEOUT", "20")),
        max_issues=int(env.get("KRAMPUS_MAX_ISSUES", "30")),
    )
