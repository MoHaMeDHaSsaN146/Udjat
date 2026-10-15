"""crawler: hakrawler first, small same-domain Python fallback.

Hard Rule 6: NEVER follow a link onto a different root domain silently —
off-domain URLs are skipped (not even queued).
"""

from __future__ import annotations

import logging
import re
import urllib.parse
import urllib.request
from pathlib import Path

from app import db
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)
HREF_RE = re.compile(r'''(?:href|src|action)\s*=\s*["']([^"'#]+)''', re.IGNORECASE)


def _same_or_subdomain(candidate: str, root: str) -> bool:
    c = candidate.lower()
    return c == root or c.endswith("." + root)


def _via_hakrawler(root: str, workdir: Path, on_item=None) -> list[tuple[str, str]] | None:
    """Returns [(host, path)] or None if binary missing."""
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _line(line: str) -> None:
        line = line.strip()
        if not line.startswith("http"):
            return
        try:
            parts = urllib.parse.urlsplit(line)
        except ValueError:
            return
        host = (parts.hostname or "").lower()
        if not host or not _same_or_subdomain(host, root):
            return  # Hard Rule 6: stay in scope-domain, even live
        pair = (host, parts.path or "/")
        if pair in seen:
            return
        seen.add(pair)
        out.append(pair)
        if on_item:
            on_item({"type": "path", "host": pair[0], "path": pair[1]})

    res = _shell.run_streaming(
        ["hakrawler", "-url", f"https://{root}", "-depth", "2", "-plain"],
        on_line=_line, timeout=600,
    )
    if res.missing_binary:
        log.warning("hakrawler not on PATH — %s", res.stderr)
        return None
    return out


def _fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Udjat phase1)"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        ctype = resp.headers.get("Content-Type", "")
        if "html" not in ctype and "text" not in ctype and ctype:
            return ""
        return resp.read(500_000).decode("utf-8", "replace")


def _via_python(root: str, on_item=None) -> list[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    queue = [f"https://{root}/", f"https://{root}/robots.txt", f"https://{root}/sitemap.xml"]
    seen: set[str] = set()
    for url in queue:
        if url in seen:
            continue
        seen.add(url)
        try:
            body = _fetch_text(url)
        except (OSError, ValueError, TimeoutError) as exc:
            log.debug("crawl fetch failed %s: %s", url, exc)
            continue
        if url.endswith("robots.txt"):
            for line in body.splitlines():
                line = line.strip()
                if line.lower().startswith(("disallow:", "allow:")):
                    p = line.split(":", 1)[1].strip().split(" ")[0]
                    if p.startswith("/"):
                        pair = (root, p)
                        if pair not in found and on_item:
                            on_item({"type": "path", "host": pair[0],
                                     "path": pair[1]})
                        found.add(pair)
            continue
        for m in HREF_RE.finditer(body):
            link = m.group(1).strip()
            if link.startswith(("javascript:", "mailto:", "tel:", "data:")):
                continue
            abs_url = urllib.parse.urljoin(url, link)
            try:
                parts = urllib.parse.urlsplit(abs_url)
            except ValueError:
                continue
            if parts.scheme not in ("http", "https"):
                continue
            host = (parts.hostname or "").lower()
            if not host or not _same_or_subdomain(host, root):
                continue
            pair = (host, parts.path or "/")
            if pair not in found and on_item:
                on_item({"type": "path", "host": pair[0], "path": pair[1]})
            found.add(pair)
        if len(found) > 2000:
            break
    return sorted(found)


def run(project: Project, workdir: Path, on_item=None) -> list[Finding]:
    root = project.root_target.lower()
    # Prefer crawling hosts already known-alive, else the root.
    hosts = db.list_hostnames(project.db_path) or [root]
    log.info("crawler: starting from %d known hosts", len(hosts))

    urls = _via_hakrawler(root, workdir, on_item=on_item)
    if urls is None:
        urls = _via_python(root, on_item=on_item)

    (workdir / "crawled_urls.txt").write_text(
        "\n".join(f"https://{h}{p}" for h, p in urls) + "\n", encoding="utf-8"
    )
    log.info("crawler: %d in-scope URLs/paths", len(urls))
    findings: list[Finding] = []
    for host, path in urls:
        if len(path) > 500:
            continue
        findings.append(
            Finding(hostname=host, category="INFO", kind="endpoint",
                    value=f"{host}{path}", endpoint_path=path)
        )
    return findings
