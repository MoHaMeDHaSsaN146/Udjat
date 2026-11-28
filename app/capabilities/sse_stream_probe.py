"""A server-sent event stream the page subscribes to is readable without a session."""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "sse_stream_probe"
CATEGORY = "INFO"
MODE = "probe"
ANONYMOUS = True

_SOURCE = re.compile(
    r"""new\s+EventSource\(\s*["']([^"']+)["']""", re.I)
_LINK = re.compile(
    r"""<link[^>]+type=["']text/event-stream["'][^>]*href=["']([^"']+)["']""", re.I)
MAX_BYTES = 4096
MAX_EVENTS = 20


def _stream_urls(base: str, body: str) -> list[str]:
    import urllib.parse

    found: list[str] = []
    for raw in _SOURCE.findall(body) + _LINK.findall(body):
        absolute = urllib.parse.urljoin(base, raw)
        if absolute not in found:
            found.append(absolute)
    return found[:3]


def run(ctx: Context) -> list[Result]:
    page = ctx.get(ctx.base_url)
    status = int(page.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {page.get('error') or 'no response'}")]
    urls = _stream_urls(ctx.base_url, text(page))
    if not urls:
        return [Result(NAME, CATEGORY, "negative",
                       "The page subscribes to no server-sent event stream",
                       f"{ctx.base_url}: stream_links=0", url=ctx.base_url,
                       status=status)]
    stream = ctx.get(urls[0], headers={"Accept": "text/event-stream"})
    code = int(stream.get("status") or 0)
    body = text(stream)[:MAX_BYTES]
    events = [line for line in body.splitlines() if line.startswith("data:")]
    ctype = ""
    headers = stream.get("headers") or {}
    for key, value in (headers.items() if hasattr(headers, "items") else []):
        if str(key).lower() == "content-type":
            ctype = str(value)
    evidence = (f"{ctx.base_url}: stream={urls[0]}; status={code}; "
                f"content_type={ctype or 'none'}; events={len(events)}")
    if code == 200 and events:
        return [Result(
            NAME, CATEGORY, "candidate",
            "A server-sent event stream is readable without a session",
            evidence + "; the first event was read and the connection closed",
            url=urls[0], status=code,
            raw={"events": min(len(events), MAX_EVENTS),
                 "content_type": ctype})]
    return [Result(NAME, CATEGORY, "negative",
                   "The stream a page subscribes to is not readable anonymously",
                   evidence, url=urls[0], status=code)]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
