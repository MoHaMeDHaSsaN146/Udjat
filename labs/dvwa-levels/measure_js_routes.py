"""Control for the JS route-hint crawler change, on a non-DVWA target.

The DVWA gain is measured by the four-level matrix. What a crawler change can
also do is pull in junk, and the DVWA matrix cannot show that. This walks a
local target one hop deep and compares the links the crawler would enqueue
with `JS_ROUTE_RE` live versus disabled, then checks every extra link with one
HEAD/GET so a "new route" can be told apart from a 404 or a fragment.

The crawl itself is capped at MAX_PAGES, so even a bad pattern cannot unbounded
the walk; this measures what the pattern adds, not what the cap allows.

Usage:
  measure_js_routes.py --base http://127.0.0.1:8081
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY"):
    os.environ.pop(_v, None)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import requests  # noqa: E402

from app.collectors import crawler  # noqa: E402

UA = {"User-Agent": "Udjat-lab-control/1.0"}
NEVER = re.compile(r"(?!x)x")


def get(url: str) -> tuple[int, str]:
    try:
        r = requests.get(url, headers=UA, timeout=8, allow_redirects=True)
        return r.status_code, r.text
    except requests.RequestException as exc:
        return 0, f"<{type(exc).__name__}>"


def links_in(body: str, pattern) -> list[str]:
    out = [m.group(1) for m in crawler.HREF_RE.finditer(body)]
    out += [m.group(1) for m in pattern.finditer(body)]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8081")
    ap.add_argument("--pages", type=int, default=12)
    args = ap.parse_args()
    base = args.base.rstrip("/")

    seen: list[str] = [base + "/"]
    added: dict[str, str] = {}
    removed = 0
    fetched = 0
    while seen and fetched < args.pages:
        url = seen.pop(0)
        fetched += 1
        status, body = get(url)
        if status != 200:
            print(f"  skip {url} -> {status}")
            continue
        with_js = links_in(body, crawler.JS_ROUTE_RE)
        without = links_in(body, NEVER)
        extra = [l for l in with_js if l not in without]
        for link in extra:
            absolute = link if link.startswith("http") else base + "/" + link.lstrip("/")
            added.setdefault(absolute, url)
        removed += len([l for l in without if l not in with_js])
        for link in without + extra:
            absolute = link if link.startswith("http") else base + "/" + link.lstrip("/")
            if absolute.startswith(base) and absolute not in seen:
                seen.append(absolute)

    print(f"\npages fetched: {fetched} (cap {args.pages})")
    print(f"links lost by the JS hints: {removed}")
    print(f"links added by the JS hints: {len(added)}")
    for url, source in sorted(added.items()):
        status, body = get(url)
        marker = "route" if status == 200 else ("redirect" if 300 <= status < 400 else "not-a-route")
        print(f"  + {url}  -> {status} ({marker})  found on {source}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
