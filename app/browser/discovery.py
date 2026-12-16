"""Managed, target-agnostic navigation for browser discovery.

Nothing in this module names a target or a lesson. The selectors are anchors the
application itself exposes in its DOM: both hash routes (``#/x``) and ordinary
same-origin path routes (``/dashboard``). A browser-only application may expose
no anchors at all; that is reported as a bounded discovery result, never
invented here. Links are clicked through the DOM and the page is allowed to
settle between clicks, so XHR/fetch events belong to the recorder that is
already attached to the page.

Destructive-looking path links are deliberately not clicked: discovery must not
end the operator's session or mutate a record just because the page linked it.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from app.browser.recorder import same_origin

log = logging.getLogger("udjat.browser.discovery")

MAX_LINKS = 80
SETTLE_MS = 700
# A GET to one of these can terminate the session or mutate/delete a resource.
# They are DOM links a human would recognise as actions, not route discovery.
_DESTRUCTIVE_RE = re.compile(
    r"(?i)(?:^|/)(?:logout|log-out|signout|sign-out|logoff|log-off|"
    r"delete|remove|destroy|drop|reset|deactivate|disable|revoke|"
    r"transfer|purchase|pay)(?:$|[/_.-])")

# Read client-side route anchors. No route prefix is assumed: a fragment link
# and an ordinary same-origin path are both navigation the page exposes.
LINKS_JS = r"""
() => {
  const out = [];
  const seen = new Set();
  for (const anchor of document.querySelectorAll('a[href]')) {
    let raw = anchor.getAttribute('href') || '';
    if (!raw || raw === '#' || raw.startsWith('javascript:')
        || raw.startsWith('mailto:') || raw.startsWith('tel:')
        || raw.startsWith('data:')) continue;
    let resolved;
    try { resolved = new URL(anchor.href, location.href); }
    catch (err) { continue; }
    if (resolved.origin !== location.origin) continue;
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
    const value = raw;
    if (seen.has(value)) continue;
    seen.add(value);
    out.push({
      href: value,
      url: resolved.href,
      text: (anchor.textContent || '').trim().slice(0, 160)
    });
  }
  return out;
}
"""

# Click the first anchor whose raw href is exactly this value. Using the
# attribute rather than a selector avoids CSS escaping and selector injection
# from page-controlled hrefs.
CLICK_JS = r"""
(href) => {
  for (const anchor of document.querySelectorAll('a[href]')) {
    if ((anchor.getAttribute('href') || '') !== href) continue;
    anchor.click();
    return true;
  }
  return false;
}
"""


@dataclass(frozen=True)
class RouteLink:
    href: str
    url: str
    text: str = ""


@dataclass
class NavigationResult:
    opened: int = 0
    failed: list[str] = field(default_factory=list)
    links: list[RouteLink] = field(default_factory=list)
    settled: bool = True


def parse_links(raw: Any, origin: str) -> list[RouteLink]:
    """Defensive Python mirror of the DOM filter (also unit-testable)."""
    if not isinstance(raw, list):
        return []
    out: list[RouteLink] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        href = str(item.get("href") or "").strip()
        if not href or href == "#" or href.lower().startswith(
                ("javascript:", "mailto:", "tel:", "data:")):
            continue
        url = str(item.get("url") or "")
        if not url:
            url = urllib.parse.urljoin(origin.rstrip("/") + "/", href)
        if not same_origin(origin, url):
            continue
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            continue
        if _DESTRUCTIVE_RE.search(urllib.parse.urlsplit(url).path or "/"):
            continue
        if href in seen:
            continue
        seen.add(href)
        out.append(RouteLink(
            href=href, url=url,
            text=str(item.get("text") or "").strip()[:160],
        ))
    return out


class DiscoveryNavigator:
    """Open DOM route links and let the page settle after each one."""

    def __init__(self, page, origin: str, settle_ms: int = SETTLE_MS,
                 max_links: int = MAX_LINKS):
        self.page = page
        self.origin = origin
        self.settle_ms = max(0, int(settle_ms))
        self.max_links = max(1, int(max_links))

    def links(self) -> list[RouteLink]:
        try:
            raw = self.page.evaluate(LINKS_JS)
        except Exception as exc:
            log.debug("route link discovery failed: %s", exc)
            return []
        return parse_links(raw, self.origin)

    def open(self, href: str) -> bool:
        href = (href or "").strip()
        if not href or href == "#" or href.lower().startswith(
                ("javascript:", "mailto:", "tel:", "data:")):
            return False
        url = urllib.parse.urljoin(self.origin.rstrip("/") + "/", href)
        if not same_origin(self.origin, url):
            return False
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            return False
        if _DESTRUCTIVE_RE.search(urllib.parse.urlsplit(url).path or "/"):
            return False
        try:
            return bool(self.page.evaluate(CLICK_JS, href))
        except Exception as exc:
            log.debug("route click failed for a discovered link: %s", exc)
            return False

    def settle(self) -> bool:
        try:
            self.page.wait_for_timeout(self.settle_ms)
            return True
        except Exception as exc:
            log.debug("route settle failed: %s", exc)
            return False

    def run(self) -> NavigationResult:
        """Open client-side route links, re-reading links after each click.

        The initial page is already loaded by the caller; this method only
        performs navigation that the page itself exposes.  It never submits a
        form, presses a button, or follows a cross-origin link.
        """
        result = NavigationResult()
        if not self.settle():
            result.settled = False
        queue = self.links()
        result.links = list(queue)
        seen: set[str] = set()
        while queue and result.opened < self.max_links:
            link = queue.pop(0)
            if link.href in seen:
                continue
            seen.add(link.href)
            if not self.open(link.href):
                result.failed.append(link.href)
                continue
            result.opened += 1
            if not self.settle():
                result.settled = False
                break
            for extra in self.links():
                if extra.href not in seen and all(
                        item.href != extra.href for item in queue):
                    queue.append(extra)
                    result.links.append(extra)
        return result


__all__ = [
    "CLICK_JS", "DiscoveryNavigator", "LINKS_JS", "NavigationResult",
    "RouteLink", "parse_links",
]
