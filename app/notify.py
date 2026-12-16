"""Notifications webhook (Phase 9): optional POST on key events, never blocking.

Configure with env (nothing to configure =stay silent, everything works):
- NOTIFY_WEBHOOK_URL  e.g. https://hooks.slack.com/... or any JSON receiver
- NOTIFY_ON           comma list among: kev, alerts, diff, scans
                      (default: kev — only the interrupt-worthy signal)
Timeouts short, failures logged and swallowed: a dead webhook must never
fail a sync, a scan, or a page render.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.request

log = logging.getLogger(__name__)


def _url() -> str:
    return os.environ.get("NOTIFY_WEBHOOK_URL", "").strip()


def _events() -> set[str]:
    return {e.strip().lower()
            for e in os.environ.get("NOTIFY_ON", "kev").split(",") if e.strip()}


def is_configured() -> bool:
    return bool(_url())


def wants(event: str) -> bool:
    return is_configured() and event.lower() in _events()


def send(event: str, text: str, extra: dict | None = None) -> bool:
    """POST {"event", "text", ...extra}. Returns True if delivered."""
    if not wants(event):
        return False
    payload = json.dumps({"event": event, "text": text,
                          **(extra or {})}).encode()
    req = urllib.request.Request(_url(), data=payload,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "Udjat/notify"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            ok = 200 <= resp.status < 300
            if not ok:
                log.warning("webhook HTTP %s for event %s", resp.status, event)
            return ok
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("webhook failed for event %s (ignored): %s", event, exc)
        return False


def alert_summary(project: str, kev: int, unack: int) -> None:
    if kev and wants("kev"):
        send("kev", f"[Udjat] {kev} actively-exploited (KEV) alert(s) on {project}",
             {"project": project, "kev": kev, "unacknowledged": unack})
    elif unack and wants("alerts"):
        send("alerts", f"[Udjat] {unack} unacknowledged alert(s) on {project}",
             {"project": project, "unacknowledged": unack})
