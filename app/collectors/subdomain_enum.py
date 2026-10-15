"""subdomain_enum: subfinder first, crt.sh (free, passive) fallback.

run(project, workdir) -> list[Finding(kind=subdomain)]
"""

from __future__ import annotations

import json
import logging
import urllib.parse
import urllib.request
from pathlib import Path

from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)


def _via_subfinder(root: str, workdir: Path, on_item=None) -> list[str] | None:
    """None = binary missing (caller falls back). [] = ran, found nothing."""
    seen: set[str] = set()

    def _line(line: str) -> None:
        name = line.strip().lower().rstrip(".")
        if not name or (name != root and not name.endswith("." + root)):
            return  # Hard Rule 6: no opportunistic off-domain, even live
        if name in seen:
            return
        seen.add(name)
        if on_item:
            on_item({"type": "subdomain", "host": name})

    res = _shell.run_streaming(["subfinder", "-d", root, "-silent"],
                                on_line=_line, timeout=300)
    if res.missing_binary:
        log.warning("subfinder not on PATH — %s", res.stderr)
        return None
    if res.timed_out:
        log.warning("subfinder timed out for %s", root)
    names = [l.strip().lower().rstrip(".") for l in res.stdout.splitlines() if l.strip()]
    # keep only in-scope names to honor Hard Rule 6 (no opportunistic off-domain)
    names = [n for n in names if n == root or n.endswith("." + root)]
    return sorted(set(names) | seen)


def _via_crtsh(root: str) -> list[str]:
    """Free passive fallback — Certificate Transparency, no key, no cost."""
    q = urllib.parse.quote(f"%.{root}", safe="")
    url = f"https://crt.sh/?q={q}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "Udjat/phase1"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except (OSError, ValueError, TimeoutError) as exc:
        log.warning("crt.sh fallback failed for %s: %s", root, exc)
        return []
    out: set[str] = set()
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            nv = str(row.get("name_value", ""))
            for line in nv.splitlines():
                h = line.strip().lower().rstrip(".").lstrip("*.")
                if h and (h == root or h.endswith("." + root)):
                    out.add(h)
    return sorted(out)


def run(project: Project, workdir: Path, on_item=None) -> list[Finding]:
    root = project.root_target.lower()
    names: list[str] = [root]

    sub = _via_subfinder(root, workdir, on_item=on_item)
    if sub is None:
        log.info("falling back to crt.sh for %s", root)
        crt = _via_crtsh(root)
        for h in crt:
            if on_item:
                on_item({"type": "subdomain", "host": h})
        names = sorted(set([root] + crt))
    else:
        names = sorted(set([root] + sub))

    (workdir / "subdomains.txt").write_text("\n".join(names) + "\n", encoding="utf-8")
    log.info("subdomain_enum: %d hostnames for %s", len(names), root)
    return [
        Finding(hostname=h, category="INFO", kind="subdomain", value=h) for h in names
    ]
