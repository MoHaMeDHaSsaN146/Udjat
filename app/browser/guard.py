"""Network guard: the only place that decides whether a request may leave.

The guard is deliberately deaf to context.  A host is either inside the
operator's allowlist or the request is aborted and recorded; a method is either
listed or aborted.  There is no "same origin so it is probably fine" branch.

Two different limits are applied, because they measure different things:

* ``pacing.delay_ms`` / ``pacing.max_rps`` govern *probe traffic* — document
  navigations plus XHR/fetch.  Static subresources of an allowed page are not
  slept on, otherwise a normal page with 30 assets would take minutes.
* ``allowlist`` and ``methods`` govern *everything*, including subresources.

429 responses set :attr:`NetworkGuard.stop_reason`; the runner stops instead of
retrying, as the operator directive requires.  A 403 does too, but only when the
forbidden request was probe traffic (document/xhr/fetch): a blocked image, font
or stylesheet is recorded and the run continues, because a static asset saying
"no" is not the page refusing to be verified (B-3).
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app.browser.config import Config

# Requests that are probe traffic rather than the page's own furniture.
PACED_TYPES = {"document", "xhr", "fetch"}

STOP_STATUSES = {429, 403}
#: 429 is server-wide throttling: any resource carrying it stops the run.  A 403
#: is caller-specific, so it stops only probe traffic (see observe_response).
ALWAYS_STOP_STATUSES = {429}


@dataclass
class BlockedRequest:
    url: str
    method: str
    reason: str
    resource_type: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "url": self.url,
            "method": self.method,
            "reason": self.reason,
            "resource_type": self.resource_type,
        }


@dataclass
class NetworkGuard:
    config: Config
    blocked: list[BlockedRequest] = field(default_factory=list)
    allowed_count: int = 0
    stop_reason: str = ""
    _next_allowed: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _log_path: Path | None = None
    _log_fh: Any = None

    # -- scope -----------------------------------------------------------
    def host_allowed(self, host: str, port: int | None = None) -> bool:
        """True when the host is allowlisted, and the port too if one is named.

        A bare entry keeps its old meaning (any port on that host).  Writing
        ``host:port`` narrows it to that authority: without the port check, a
        scope entry for ``127.0.0.1:8081`` let the browser reach every other
        service on the same loopback host (``guard.py`` keyed on hostname
        only).
        """
        host = (host or "").lower().rstrip(".")
        if not host:
            return False
        allowed = False
        for raw in self.config.allowlist:
            raw = str(raw)
            deny = raw.startswith("!")
            entry, entry_port = _split_authority(raw[1:] if deny else raw)
            if not entry:
                continue
            if entry_port is not None and port is not None and entry_port != port:
                continue
            if entry.startswith("*."):
                base = entry[2:]
                matched = host == base or host.endswith("." + base)
            else:
                matched = host == entry
            if not matched:
                continue
            if deny:
                return False
            allowed = True
        return allowed

    def decide(self, url: str, method: str) -> tuple[bool, str]:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False, "unparseable URL"
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            return False, f"scheme {scheme or '(none)'} is not http(s)"
        host = (parts.hostname or "").lower()
        # The effective port, not the raw one: https://host means 443.
        port = parts.port or (443 if scheme == "https" else 80)
        if not self.host_allowed(host, port):
            return False, "host (or port) not in allowlist"
        if method.upper() not in self.config.methods:
            return False, f"method {method.upper()} not in allowed methods"
        return True, "allowed"

    # -- pacing ----------------------------------------------------------
    def wait(self) -> None:
        """Block until the next probe request is permitted."""
        delay = self.config.pacing.delay_ms / 1000.0
        gap = max(delay, 1.0 / self.config.pacing.max_rps)
        with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                time.sleep(self._next_allowed - now)
                now = time.monotonic()
            self._next_allowed = now + gap

    def note_allowed(self, resource_type: str) -> None:
        self.allowed_count += 1
        if resource_type in PACED_TYPES:
            self.wait()

    # -- logging ---------------------------------------------------------
    def attach_log(self, directory: Path, name: str) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        self._log_path = path
        self._log_fh = path.open("a", encoding="utf-8")
        return path

    def _log(self, record: dict[str, Any]) -> None:
        if self._log_fh is None:
            return
        self._log_fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._log_fh.flush()

    def close(self) -> None:
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None

    # -- playwright wiring ----------------------------------------------
    def route(self, route, request) -> None:  # noqa: ANN001 - playwright types
        method = request.method.upper()
        resource_type = getattr(request, "resource_type", "") or ""
        allowed, reason = self.decide(request.url, method)
        if not allowed:
            self.blocked.append(BlockedRequest(request.url, method, reason, resource_type))
            self._log({"event": "blocked", "url": request.url, "method": method,
                       "reason": reason, "resource_type": resource_type})
            try:
                route.abort()
            except Exception:  # page may have closed while the route was queued
                pass
            return
        self.note_allowed(resource_type)
        try:
            route.continue_()
        except Exception:
            pass

    def observe_response(self, response) -> None:  # noqa: ANN001 - playwright types
        status = int(getattr(response, "status", 0) or 0)
        if status not in STOP_STATUSES:
            return
        url = getattr(response, "url", "")
        resource_type = _response_resource_type(response)
        # An unknown resource type counts as probe traffic: this guard is
        # fail-closed, so losing a real block is worse than stopping early.
        probe_traffic = resource_type in PACED_TYPES or not resource_type
        if status not in ALWAYS_STOP_STATUSES and not probe_traffic:
            # A forbidden static asset is recorded, not fatal: it says nothing
            # about whether the page under verification may be tested.
            self._log({"event": "forbidden-asset", "status": status,
                       "url": url, "resource_type": resource_type})
            return
        self._log({"event": "stop", "status": status, "url": url,
                   "resource_type": resource_type})
        if not self.stop_reason:
            self.stop_reason = f"HTTP {status} at {url}"

    # -- reporting -------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        return {
            "allowed_requests": self.allowed_count,
            "blocked_count": len(self.blocked),
            "blocked": [b.as_dict() for b in self.blocked],
            "stop_reason": self.stop_reason,
            "log_path": str(self._log_path) if self._log_path else "",
        }


def _split_authority(entry: str) -> tuple[str, int | None]:
    """``host:port`` -> (host, port); a bare host keeps port None (any)."""
    value = (entry or "").strip().lower().rstrip(".")
    if not value:
        return "", None
    if value.startswith("*."):
        head, sep, tail = value.rpartition(":")
        if sep and tail.isdigit():
            return head, int(tail)
        return value, None
    try:
        parts = urlsplit("//" + value)
    except ValueError:
        return value, None
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        return value, None
    return host, port


def _response_resource_type(response) -> str:  # noqa: ANN001 - playwright types
    """The request's resource type, or "" when the response does not expose it."""
    request = getattr(response, "request", None)
    return str(getattr(request, "resource_type", "") or "").lower()


def install_guard(context, guard: NetworkGuard) -> None:  # noqa: ANN001
    """Attach the guard to a Playwright context.

    Downloads are refused at the context level; the route handler covers
    everything that is still a request.
    """
    context.route("**/*", guard.route)
    context.on("response", guard.observe_response)
    try:
        context.on("download", lambda download: download.cancel())
    except Exception:
        pass
