"""A tiny registry over the connectors a Sprite has been granted.

Nothing here holds a credential. The gateway does. This module only answers
"is a connection for provider X granted to this Sprite, and what is its gateway
base URL", and caches the answer so the page does not ask ten times.
"""

from __future__ import annotations

from .config import Config
from .gateway import Gateway, GatewayError


class Connectors:
    def __init__(self, gateway: Gateway):
        self.gw = gateway
        self._listing: dict | None = None

    def listing(self) -> dict:
        if self._listing is None:
            self._listing = self.gw.list_connectors()
        return self._listing

    @staticmethod
    def _matches(entry: dict, wanted: str) -> bool:
        """A Custom API connection reports provider `custom_api`; its name is the
        key a caller means, so match either, exactly and case-insensitively."""
        wanted = wanted.lower()
        provider = str(entry.get("provider") or "").lower()
        name = str(
            entry.get("provider_account_name") or entry.get("display_name") or ""
        ).lower()
        return wanted in (provider, name)

    def base_url(self, provider: str) -> str | None:
        try:
            listing = self.listing()
        except GatewayError:
            return None
        for entry in listing.get("connections", []) or []:
            if self._matches(entry, provider):
                url = entry.get("gateway_base_url") or ""
                return url.rstrip("/") or None
        return None

    def available(self, provider: str) -> bool:
        return self.base_url(provider) is not None

    def why_not(self, provider: str) -> str:
        try:
            listing = self.listing()
        except GatewayError as exc:
            return str(exc)[:120]
        for entry in listing.get("restricted", []) or []:
            if self._matches(entry, provider):
                return str(entry.get("access_reason") or "policy denies this Sprite")[:120]
        for entry in listing.get("available", []) or []:
            if self._matches(entry, provider):
                return "not set up yet: " + str(entry.get("setup_url") or "")[:100]
        return f"no {provider} connection"


def registry(cfg: Config) -> Connectors:
    return Connectors(Gateway(cfg))
