"""A local stand-in for the Sprites gateway.

It reproduces the documented semantics closely enough to test the client:

* access is deny-by-default,
* `allowed_endpoints` matches provider *paths*, with no knowledge of methods,
* a request that passes the path check can still be refused by the provider.

That second point is the whole caveat, so it gets a test of its own.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

REPO = "acme/website"
CONNECTION = "conn_test"


class StubGateway:
    def __init__(self, issues: list[dict]):
        self.issues = issues
        self.requests: list[dict] = []
        self.port = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def root(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/gateway"

    @property
    def base_url(self) -> str:
        return f"{self.root}/github/{CONNECTION}"

    def start(self) -> "StubGateway":
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                stub._handle(self, "GET")

            def do_POST(self):  # noqa: N802
                stub._handle(self, "POST")

            def do_PATCH(self):  # noqa: N802
                stub._handle(self, "PATCH")

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()

    # -- behaviour ---------------------------------------------------------

    def _handle(self, handler, method: str) -> None:
        parts = urlsplit(handler.path)
        path = parts.path
        length = int(handler.headers.get("Content-Length") or 0)
        body = handler.rfile.read(length).decode() if length else ""

        self.requests.append(
            {
                "method": method,
                "path": path,
                "headers": {k.lower(): v for k, v in handler.headers.items()},
                "body": body,
            }
        )

        if path == "/v1/gateway/list":
            return self._json(
                handler,
                200,
                {
                    "connections": [
                        {
                            "provider": "github",
                            "gateway_base_url": self.base_url,
                            "usage_snippet": f"curl {self.base_url}/repos/{REPO}/issues",
                        }
                    ],
                    "restricted": [],
                    "available": [],
                },
            )

        prefix = f"/v1/gateway/github/{CONNECTION}"
        if not path.startswith(prefix):
            return self._json(handler, 404, {"error": {"code": "not_found", "message": "no such connector"}})

        provider_path = path[len(prefix):]
        allowed = f"/repos/{REPO}/issues"

        # Deny-by-default, path-based, method-blind: exactly like the real policy.
        if not (provider_path == allowed):
            return self._json(
                handler,
                403,
                {"error": {"code": "endpoint_not_allowed", "message": "forbidden — endpoint not allowed"}},
            )

        if method != "GET":
            # Passed the gateway, refused by the credential's scope.
            return self._json(
                handler,
                403,
                {
                    "message": "Resource not accessible by personal access token",
                    "documentation_url": "https://docs.github.com/rest",
                    "status": "403",
                },
            )

        return self._json(handler, 200, self.issues)

    @staticmethod
    def _json(handler, code: int, payload) -> None:
        raw = json.dumps(payload).encode()
        handler.send_response(code)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)
