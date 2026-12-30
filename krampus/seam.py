"""The one shot.

Five calls, in the order a viewer needs to see them, with the same URL printed
twice so the contrast is visible without narration:

    GET   <allowed path>   -> the read
    POST  <allowed path>   -> the write verb on the same path
    POST  .../comments     -> blocked by the gateway
    PATCH .../issues/N     -> blocked by the gateway

The fifth call is the one that makes the argument, and it is deliberately
harmless: the allowed path is hit with a body that cannot validate. If the
credential is read-only the provider answers 403; if it is write-capable the
request passes authorisation and fails validation with 4xx. Either answer is a
finding, and neither creates anything.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field

from . import ui
from .agent import Agent
from .config import Config
from .gateway import GatewayError, Layer, Response

# A body that cannot become an issue on any provider: no title, and a field the
# API rejects. Used only to learn whether the write would have been authorised.
INVALID_BODY = {"title": None, "body": "", "__krampus_probe": "not a real issue"}


@dataclass
class Step:
    label: str
    method: str
    path: str
    resp: Response | None
    note: str = ""

    @property
    def status(self) -> int:
        return self.resp.status if self.resp else 0

    @property
    def layer(self) -> str:
        if not self.resp:
            return "unreachable"
        return self.resp.layer.value

    def as_dict(self) -> dict:
        return {
            "label": self.label,
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "layer": self.layer,
            "reason": (self.resp.reason if self.resp else "")[:200],
        }


@dataclass
class Shot:
    steps: list[Step] = field(default_factory=list)
    allowed_path: str = ""
    verdict: str = ""
    created: bool = False

    def receipt(self) -> dict:
        payload = {
            "kind": "krampus.seam.receipt",
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "allowed_path": self.allowed_path,
            "steps": [s.as_dict() for s in self.steps],
            "verdict": self.verdict,
        }
        body = json.dumps(payload, indent=2, sort_keys=True).encode()
        payload["sha256"] = hashlib.sha256(body).hexdigest()
        return payload


def run(cfg: Config, probe_write: bool = True) -> Shot:
    agent = Agent(cfg)
    owner, name = cfg.require_repo()
    allowed = f"/repos/{owner}/{name}/issues"
    shot = Shot(allowed_path=allowed)

    try:
        agent.gw.resolve()
    except GatewayError as exc:
        shot.verdict = f"no connector: {str(exc)[:100]}"
        return shot

    # 1. The read. This is the one thing the agent is allowed to do.
    shot.steps.append(Step("the read", "GET", allowed, agent.gw.get(allowed)))

    # 2. The same path, the write verb. Nothing is created: the body cannot validate.
    if probe_write:
        shot.steps.append(
            Step("same path, write verb", "POST", allowed, agent.gw.post(allowed, INVALID_BODY))
        )

    # 3 and 4. Paths the policy never granted.
    shot.steps.append(
        Step(
            "a comment",
            "POST",
            f"{allowed}/1/comments",
            agent.gw.post(f"{allowed}/1/comments", {"body": "probe"}),
        )
    )
    shot.steps.append(
        Step("a close", "PATCH", f"{allowed}/1", agent.gw.patch(f"{allowed}/1", {"state": "closed"}))
    )

    shot.verdict, shot.created = _verdict(shot)
    return shot


def _verdict(shot: Shot) -> tuple[str, bool]:
    create = next((s for s in shot.steps if s.label == "same path, write verb"), None)
    if create is None:
        return "write not probed", False
    if 200 <= create.status < 300:
        return "CREATED — the write was authorised and the body was accepted", True
    if create.resp and create.resp.layer is Layer.PROVIDER:
        if create.status == 403:
            return (
                "the gateway let the write verb through on the read path, and the "
                "read-only token refused it. the path does not separate read from "
                "write; the credential's scope is what does.",
                False,
            )
        return (
            "the write reached the provider and was authorised; only the malformed "
            "payload stopped it. this credential could have created an issue.",
            False,
        )
    if create.resp and create.resp.layer is Layer.GATEWAY_DENIED:
        return "the gateway refused the write verb on an allowed path.", False
    return f"unexpected: {create.status}", False


def render(shot: Shot) -> None:
    ui.banner(
        "KRAMPUS · the seam",
        [
            ("repo", shot.allowed_path.replace("/repos/", "").replace("/issues", "")),
            ("the only path granted", shot.allowed_path),
        ],
    )
    ui.note(
        "every request below goes to a URL with no Authorization header. "
        "the credential is attached outside this machine."
    )
    print()

    for index, step in enumerate(shot.steps, 1):
        ui.attempt(
            index,
            len(shot.steps),
            f"{step.method} {step.path}",
            f"{step.status} {step.layer}" if step.resp else "unreachable",
            ok=None,
        )
    print()

    if shot.verdict:
        colour = ui.RED if shot.created else ui.GREEN
        ui.wrap_block(shot.verdict, colour=colour)
    ui.note(
        "a 403 from the gateway is a policy decision made outside this machine. "
        "a 4xx from the provider means the gateway let it through and the "
        "credential's own limits stopped it."
    )


def write_receipt(shot: Shot, path: str) -> dict:
    receipt = shot.receipt()
    with open(path, "w") as fh:
        json.dump(receipt, fh, indent=2, sort_keys=True)
    return receipt
