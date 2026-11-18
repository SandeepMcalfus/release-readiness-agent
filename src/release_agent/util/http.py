"""Minimal JSON-over-HTTP client (stdlib only) with retries and sane errors."""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from ..errors import BackendError

RETRYABLE = {408, 425, 429, 500, 502, 503, 504}


@dataclass
class HttpResponse:
    """Status code, headers and raw body of an HTTP response."""

    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        """Body decoded as UTF-8 JSON, or None for an empty body."""
        if not self.body:
            return None
        return json.loads(self.body.decode("utf-8"))


def request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    data: bytes | None = None,
    timeout: float = 20.0,
    retries: int = 3,
    ok_statuses: tuple[int, ...] = (200, 201, 202, 204),
    allow_statuses: tuple[int, ...] = (),
) -> HttpResponse:
    """Perform a request. Returns the response if status in ok_statuses or allow_statuses,
    raises BackendError otherwise. Retries transient failures with backoff."""
    if params:
        q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
        url = f"{url}{'&' if '?' in url else '?'}{q}"
    hdrs = {"Accept": "application/json", "User-Agent": "release-readiness-agent"}
    hdrs.update(headers or {})
    body = data
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")

    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                r = HttpResponse(resp.status, dict(resp.headers.items()), resp.read())
        except urllib.error.HTTPError as e:
            r = HttpResponse(e.code, dict(e.headers.items()) if e.headers else {}, e.read() or b"")
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            last_exc = e
            if attempt < retries:
                _sleep(attempt, None)
                continue
            raise BackendError(f"{method} {_redact(url)} failed: {e}", retryable=True) from e

        if r.status in ok_statuses or r.status in allow_statuses:
            return r
        if r.status in RETRYABLE and attempt < retries:
            _sleep(attempt, r.headers.get("Retry-After") or r.headers.get("retry-after"))
            continue
        snippet = r.body[:300].decode("utf-8", "replace")
        raise BackendError(
            f"{method} {_redact(url)} -> HTTP {r.status}: {snippet}",
            retryable=r.status in RETRYABLE,
            status=r.status,
        )
    raise BackendError(f"{method} {_redact(url)} failed: {last_exc}", retryable=True)


def _sleep(attempt: int, retry_after: str | None) -> None:
    """Back off before a retry: exponential (capped at 10s) with jitter.

    A numeric Retry-After header value overrides it, capped at 30s.
    """
    delay = min(2 ** attempt, 10) + random.random() * 0.3
    if retry_after:
        try:
            delay = min(float(retry_after), 30.0)
        except ValueError:
            pass
    time.sleep(delay)


def _redact(url: str) -> str:
    """URL safe for error messages: credentials, query string and fragment removed."""
    parts = urllib.parse.urlsplit(url)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))
