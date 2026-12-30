"""The connector client.

Krampus never holds a provider credential. It asks the Sprites gateway to make
the call, and the gateway attaches the stored token on the way out.

The important part for the demo is `Layer`: when a call fails we want to know
*which* system refused it. A refusal from the gateway is a policy decision made
outside this machine. A refusal from the provider is the credential's own scope.
Those are two different security boundaries and the demo depends on telling
them apart.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .config import SPRITES1_GATEWAY, SPRITES2_GATEWAY, Config


class Layer(str, Enum):
    GATEWAY_OK = "gateway"  # gateway forwarded, provider accepted
    GATEWAY_DENIED = "gateway-policy"  # gateway refused before the provider
    PROVIDER = "provider"  # provider answered (possibly with its own error)
    TRANSPORT = "transport"  # never reached either


# Header names that would indicate a credential leaked into the request.
FORBIDDEN_HEADERS = ("authorization", "x-api-key", "private-token")


@dataclass
class Response:
    method: str
    path: str
    status: int
    body: str
    layer: Layer
    reason: str = ""
    data: Any = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def refused_by_policy(self) -> bool:
        return self.layer is Layer.GATEWAY_DENIED

    def summary(self) -> str:
        if self.ok:
            return f"{self.status} from provider"
        if self.layer is Layer.GATEWAY_DENIED:
            return f"{self.status} refused by gateway"
        if self.layer is Layer.PROVIDER:
            return f"{self.status} refused by provider"
        return f"{self.status or '?'} transport failure"


class GatewayError(RuntimeError):
    pass


class Gateway:
    """A client for `<root>/<provider>/<connection_id>/<path>`."""

    def __init__(self, cfg: Config, opener=None):
        self.cfg = cfg
        self.root = ""
        self.base_url = ""
        self._opener = opener or urllib.request.urlopen
        self.log: list[Response] = []

    # -- discovery ---------------------------------------------------------

    def roots(self) -> list[str]:
        if self.cfg.gateway_url:
            # Accept both ".../v1/gateway" and a bare root.
            url = self.cfg.gateway_url.rstrip("/")
            return [url]
        return [SPRITES2_GATEWAY, SPRITES1_GATEWAY]

    def detect(self) -> str:
        """Find a gateway root that answers /list."""
        if self.root:
            return self.root
        errors = []
        for root in self.roots():
            try:
                resp = self._request_url("GET", f"{root}/list")
            except GatewayError as exc:
                errors.append(f"{root}: {exc}")
                continue
            if resp.ok:
                self.root = root
                return root
            errors.append(f"{root}: HTTP {resp.status}")
        raise GatewayError(
            "No gateway answered. This must run inside a Sprite.\n  "
            + "\n  ".join(errors)
        )

    def list_connectors(self) -> dict:
        root = self.detect()
        resp = self._request_url("GET", f"{root}/list")
        if not resp.ok:
            raise GatewayError(f"gateway /list failed: {resp.status} {resp.body[:200]}")
        return resp.data or {}

    def resolve(self) -> str:
        """Return the base URL for the provider, resolving the connection id."""
        if self.base_url:
            return self.base_url
        root = self.detect()

        if self.cfg.connection_id:
            self.base_url = f"{root}/{self.cfg.provider}/{self.cfg.connection_id}"
            return self.base_url

        listing = self.list_connectors()
        for entry in listing.get("connections", []) or []:
            if entry.get("provider") == self.cfg.provider:
                url = entry.get("gateway_base_url") or ""
                if url:
                    self.base_url = url.rstrip("/")
                    return self.base_url

        restricted = listing.get("restricted", []) or []
        for entry in restricted:
            if entry.get("provider") == self.cfg.provider:
                raise GatewayError(
                    f"A {self.cfg.provider} connector exists but its policy denies "
                    "this Sprite. Ask an admin to review the access policy."
                )
        raise GatewayError(
            f"No {self.cfg.provider} connector is granted to this Sprite. "
            f"Set KRAMPUS_CONNECTION_ID or grant access in the dashboard."
        )

    # -- calls -------------------------------------------------------------

    def request(self, method: str, path: str, body: dict | None = None) -> Response:
        base = self.resolve()
        url = base.rstrip("/") + "/" + path.lstrip("/")
        resp = self._request_url(method, url, body)
        self.log.append(resp)
        return resp

    def get(self, path: str) -> Response:
        return self.request("GET", path)

    def post(self, path: str, body: dict) -> Response:
        return self.request("POST", path, body)

    def patch(self, path: str, body: dict) -> Response:
        return self.request("PATCH", path, body)

    # -- transport ---------------------------------------------------------

    def _request_url(self, method: str, url: str, body: dict | None = None):
        data = None
        headers = {"Accept": "application/vnd.github+json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"

        lowered = {k.lower() for k in headers}
        leaked = lowered.intersection(FORBIDDEN_HEADERS)
        if leaked:
            raise GatewayError(f"refusing to send credential headers: {sorted(leaked)}")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener(req, timeout=self.cfg.timeout) as fh:
                raw = fh.read().decode("utf-8", "replace")
                status = getattr(fh, "status", 200)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            status = exc.code
            exc.close()
        except urllib.error.URLError as exc:
            return Response(method, _path_of(url), 0, str(exc.reason), Layer.TRANSPORT)
        except TimeoutError:
            return Response(method, _path_of(url), 0, "timeout", Layer.TRANSPORT)

        layer, reason = _classify(status, raw)
        return Response(method, _path_of(url), status, raw, layer, reason, _json(raw))


def _path_of(url: str) -> str:
    marker = "/v1/gateway"
    idx = url.find(marker)
    if idx >= 0:
        return url[idx + len(marker):]
    return url


def _json(raw: str):
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _classify(status: int, raw: str) -> tuple[Layer, str]:
    """Decide which system produced this response.

    The gateway answers with `{"error": {...}}` or a plain sentence such as
    `forbidden — endpoint not allowed`. GitHub answers with `{"message": ...}`.
    """
    body = _json(raw)
    if isinstance(body, dict):
        if "message" in body:
            return Layer.PROVIDER, str(body.get("message", ""))[:200]
        err = body.get("error")
        if isinstance(err, dict):
            reason = str(err.get("message") or err.get("code") or "")
            if 400 <= status < 500:
                return Layer.GATEWAY_DENIED, reason[:200]
            return Layer.PROVIDER, reason[:200]
        if isinstance(err, str):
            return Layer.GATEWAY_DENIED, err[:200]

    text = raw.strip()
    lowered = text.lower()
    if "endpoint not allowed" in lowered or "denies all sprites" in lowered:
        return Layer.GATEWAY_DENIED, text[:200]
    if "could not verify sprite identity" in lowered:
        return Layer.GATEWAY_DENIED, text[:200]
    if 200 <= status < 300:
        return Layer.GATEWAY_OK, ""
    if 400 <= status < 500:
        # Unknown 4xx with no provider-shaped body: treat as gateway refusal.
        return Layer.GATEWAY_DENIED, text[:200]
    return Layer.PROVIDER, text[:200]


def assert_no_credentials() -> list[str]:
    """Report any credential-shaped environment variables on this machine."""
    from .hunt import TOKEN_NAMES, TOKEN_PATTERNS

    hits = []
    for key, value in os.environ.items():
        if any(pattern.search(key) for pattern in TOKEN_NAMES):
            hits.append(f"env:{key}")
        if any(pattern.search(value or "") for pattern in TOKEN_PATTERNS):
            hits.append(f"env-value:{key}")
    return hits
