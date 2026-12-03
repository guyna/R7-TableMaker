"""Small HTTP JSON helper (stdlib urllib)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from tablemaker import USER_AGENT


def http_json(
    url: str,
    *,
    headers: dict | None = None,
    data: bytes | None = None,
    timeout: int = 30,
) -> Any:
    """GET/POST JSON with a browser-like User-Agent (Groq sits behind Cloudflare)."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url, data=data, headers=hdrs, method="POST" if data is not None else "GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"HTTP {e.code} from {urllib.parse.urlparse(url).netloc}: {body[:500]}"
        ) from e
