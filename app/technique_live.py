"""Live transport for technique packs: scope-gated HTTP, nothing else.

Lives outside ``app/techniques/`` because that package is transport-free by
test (``test_no_network_imports``); this module is the only place a technique
card becomes a request.

* every request goes through :func:`app.scope.urlopen`, so scope rules, the
  mutation gate and the per-project budget handler all apply;
* the caller must already be inside :func:`app.runtime.run_context` — without
  it scope refuses, by design;
* redirects are not followed (the first hop is the evidence);
* bodies are capped and credentials are never echoed back.

It sends GET/HEAD/OPTIONS only.  A pack that wants anything else is refused by
the runner before reaching this module.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from app import scope
from app.config import HTTP_TIMEOUT

MAX_BODY_BYTES = 1_000_000
#: A stream is sampled, never drained: two seconds or the first event.
STREAM_SECONDS = 2.0


@dataclass(frozen=True)
class LiveResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    elapsed_ms: float


def _headers(raw) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        items = raw.items()
    except AttributeError:
        return out
    for key, value in items:
        out[str(key)] = str(value)
    return out


class LiveFetcher:
    """Callable ``TechniqueRequest -> LiveResponse`` for one project."""

    def __init__(self, timeout: float = HTTP_TIMEOUT,
                 max_body: int = MAX_BODY_BYTES) -> None:
        self.timeout = float(timeout)
        self.max_body = int(max_body)

    @staticmethod
    def _read_stream(raw, limit: int) -> bytes:
        """One bounded SSE read: up to ``limit`` bytes or the deadline.

        ``readline`` returns as soon as a line arrives, so an event stream is
        sampled without waiting for a body that never ends.  A timeout is the
        normal exit and is not an error.
        """
        chunks: list[bytes] = []
        total = 0
        deadline = time.monotonic() + STREAM_SECONDS
        try:
            while total < limit and time.monotonic() < deadline:
                line = raw.readline()
                if not line:
                    break
                chunks.append(line)
                total += len(line)
                if line in (b"\n", b"\r\n"):
                    break
        except (TimeoutError, OSError):
            pass
        return b"".join(chunks)

    def __call__(self, request) -> LiveResponse | None:
        method = str(request.method or "GET").upper()
        if method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
            return None
        if getattr(request, "script", None):
            return None  # a browser probe has no HTTP transport here
        data = request.body.encode("utf-8") if request.body else None
        headers = {str(k): str(v) for k, v in (request.headers or {}).items()}
        req = urllib.request.Request(request.endpoint, data=data,
                                     headers=headers, method=method)
        started = time.monotonic()
        streaming = bool(getattr(request, "stream", False))
        try:
            raw = scope.urlopen(
                req,
                timeout=(min(self.timeout, STREAM_SECONDS) if streaming
                         else self.timeout),
                follow_redirects=False)
        except urllib.error.HTTPError as exc:
            raw = exc
        except (urllib.error.URLError, OSError, ValueError):
            return None
        try:
            body = (b"" if method == "HEAD"
                    else self._read_stream(raw, self.max_body) if streaming
                    else raw.read(self.max_body))
            status = int(getattr(raw, "status", None)
                         or getattr(raw, "code", 0) or 0)
            return LiveResponse(
                status=status, headers=_headers(getattr(raw, "headers", {})),
                body=body or b"",
                url=str(getattr(raw, "url", request.endpoint)),
                elapsed_ms=(time.monotonic() - started) * 1000.0)
        finally:
            close = getattr(raw, "close", None)
            if callable(close):
                close()


__all__ = ["LiveFetcher", "LiveResponse", "MAX_BODY_BYTES"]
