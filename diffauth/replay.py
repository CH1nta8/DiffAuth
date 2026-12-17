"""Sends requests. Deliberately small and readable: stdlib urllib only, no third-party deps."""
from __future__ import annotations

import hashlib
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from .models import ProbeOutcome

DEFAULT_UA = "DiffAuth/0.1 (authorized-testing)"


class Throttle:
    """Simple fixed-rate limiter so the tool never hammers the target."""
    def __init__(self, per_second: float) -> None:
        self.interval = 1.0 / max(per_second, 0.1)
        self._last = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        delta = self._last + self.interval - now
        if delta > 0:
            time.sleep(delta)
        self._last = time.monotonic()


def _cookie_header(cookies: Dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def send(base_url: str, method: str, path: str, session: Dict[str, Any],
         body: Optional[str] = None, content_type: Optional[str] = None,
         timeout: float = 15.0) -> ProbeOutcome:
    url = base_url + path
    headers: Dict[str, str] = {"User-Agent": DEFAULT_UA}
    headers.update(session.get("headers") or {})
    cookies = session.get("cookies") or {}
    if cookies:
        headers["Cookie"] = _cookie_header(cookies)
    data = body.encode("utf-8") if body is not None else None
    if data is not None and content_type:
        headers["Content-Type"] = content_type

    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read() or b""
        status = exc.code
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return ProbeOutcome(session="?", status=0, length=0, body_hash="", elapsed_ms=0,
                            error=str(exc))
    elapsed = int((time.monotonic() - start) * 1000)
    return ProbeOutcome(session="?", status=status, length=len(raw),
                        body_hash=hashlib.sha256(raw).hexdigest()[:16], elapsed_ms=elapsed)
