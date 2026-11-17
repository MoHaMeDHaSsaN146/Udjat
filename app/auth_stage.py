"""General authenticated-request stage for collectors.

The session store already knows how to produce a host-bound ``Cookie`` or
``Authorization: Bearer`` header, but a collector that calls ``urlopen``
directly can silently bypass that knowledge.  This module is the single
policy point for those callers: resolve the run's session (or an explicitly
named one), ask ``sessions.headers_for`` for the exact URL host/scheme, and
merge the result into the request headers.

The stage is deliberately target-agnostic.  It does not know a framework,
route, token shape, or lab; it only applies the existing session policy.  A
session bound to host A never sends material to host B, and an ``https_only``
session refuses a cleartext URL exactly as the session store does.

Counters are observability, not findings: ``attached`` says a request carried
session material, and ``unattached`` says a configured session could not be
used for that URL (host mismatch, cleartext refusal, or a stale session).
"""
from __future__ import annotations

import logging
import urllib.parse

from app import runtime, sessions

log = logging.getLogger(__name__)


class AuthStage:
    """Resolve and apply one run's session headers to each request URL."""

    def __init__(self, project, session_name: str | None = None):
        self.project = project
        self.session_name = (session_name or "").strip()
        if not self.session_name:
            ctx = runtime.current.get() or {}
            self.session_name = str(ctx.get("session") or "").strip()
        self.attached = 0
        self.unattached = 0
        self.last_reason = ""

    @property
    def configured(self) -> bool:
        return bool(self.session_name)

    def headers_for(self, url: str) -> dict[str, str]:
        """Session headers for exactly this URL, or an empty mapping."""
        if not self.configured or self.project is None:
            return {}
        try:
            parts = urllib.parse.urlsplit(url)
        except (TypeError, ValueError):
            self.unattached += 1
            self.last_reason = "invalid URL"
            return {}
        if not parts.netloc:
            self.unattached += 1
            self.last_reason = "URL has no host"
            return {}
        try:
            headers = sessions.headers_for(
                self.project, self.session_name, parts.netloc,
                scheme=parts.scheme)
        except (OSError, ValueError, sessions.SessionError) as exc:
            # A deleted/broken session must not silently turn into a clean
            # anonymous scan claim.  The caller records the miss, while the
            # request remains anonymous and safe.
            self.unattached += 1
            self.last_reason = f"session unavailable: {type(exc).__name__}"
            log.warning("auth stage: session %r unavailable for %s: %s",
                        self.session_name, parts.netloc, exc)
            return {}
        if not headers:
            self.unattached += 1
            self.last_reason = "session not bound to this host or scheme"
            return {}
        self.attached += 1
        return headers

    def apply(self, url: str, headers: dict[str, str] | None = None) -> dict[str, str]:
        """Merge session headers under explicit per-request headers.

        Explicit headers win: a check that deliberately uses a throwaway
        token must not be replaced by the run's main session.
        """
        merged = self.headers_for(url)
        merged.update(headers or {})
        return merged

    def summary(self) -> dict:
        return {
            "session": self.session_name or None,
            "configured": self.configured,
            "attached": self.attached,
            "unattached": self.unattached,
            "last_reason": self.last_reason,
        }


__all__ = ["AuthStage"]
