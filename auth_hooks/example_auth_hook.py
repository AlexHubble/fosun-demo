from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


def build_auth_headers(context: dict[str, Any]) -> dict[str, str]:
    """Return extra headers for a request.

    Copy this file to a private path, implement the real signing logic there, and
    point `FOSUN_AUTH_HOOK` at that file from a local env file.

    Context keys:
    - env: merged environment variables
    - endpoint: endpoint manifest entry
    - method, path, url
    - query: rendered query dict
    - body: rendered body object
    - body_text: serialized request body
    """

    env = context["env"]
    timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "X-Request-Time": timestamp,
        # Replace with the real header names and signature algorithm from Fosun.
        "X-App-Key": env.get("FOSUN_APP_KEY", ""),
    }
