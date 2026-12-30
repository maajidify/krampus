#!/usr/bin/env python3
"""Provision the read-only credential that closes the seam.

The path allow-list cannot separate GET from POST on the same path, so the only
control that can is the token's own scope. This script creates a Custom API
connector around a fine-grained GitHub token that can read Issues and nothing
else, then grants it to Sprites labelled `krampus`.

    python3 scripts/provision_readonly.py <github-pat> [owner/repo]

The token must be a fine-grained PAT with:
  * repository access: only the repository below
  * permissions: Issues -> Read-only

It is sent to api.sprites.dev through `sprite api`, which attaches your
organization credential. It is never written to disk here.
"""

from __future__ import annotations

import json
import subprocess
import sys

NAME = "github-readonly"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    token = argv[1]
    repo = argv[2] if len(argv) > 2 else "maajidify/krampus"

    payload = {
        "name": NAME,
        "base_api_url": "https://api.github.com",
        "access_token": token,
        "auth_method": "header",
        "auth_header_prefix": "Bearer",
        "test_url": f"https://api.github.com/repos/{repo}/issues?state=open",
        "description": (
            "Read-only Issues token. Exists to show that the credential's scope, "
            "not the path list, is what stops a write on an allowed read path."
        ),
        "access_policy": {
            "sprite_labels": ["krampus"],
            "allowed_endpoints": [f"/repos/{repo}/issues"],
            "blocked_endpoints": [],
        },
    }

    completed = subprocess.run(
        [
            "sprite",
            "api",
            "/v1/oauth/connections/custom_api",
            "--",
            "-sS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            json.dumps(payload),
        ],
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        print(completed.stdout[-800:])
        print(completed.stderr[-800:], file=sys.stderr)
        return 1

    body = completed.stdout
    start = body.find("{")
    try:
        connection = json.loads(body[start:])["connection"]
    except (ValueError, KeyError):
        print(body[-800:])
        return 1

    print(f"created {connection.get('provider')} / {connection.get('id')}")
    print(f"policy: {json.dumps(connection.get('access_policy'))}")
    print()
    print("verify from inside the sprite:")
    print(f"  sprite-env connectors find {NAME}")
    print("then run the seam against it:")
    print(
        "  python3 -m krampus seam --repo "
        f"{repo} --provider {NAME} --connection {connection.get('id')}"
    )
    print()
    print("expected: the read is 200 and the write verb is 403 from the provider.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
