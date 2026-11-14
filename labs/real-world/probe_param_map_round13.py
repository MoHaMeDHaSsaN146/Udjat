"""Ask /catalog which parameter names it actually reads (read-only GET only).

Two questions per name, one request each:
  raw    — does the canary come back in the HTML? (reflection = a DOM source)
  base64 — does the base64 form of the canary come back DECODED? (the
           "base64-encoded data in parameter" class, which is invisible to a
           scanner that only tries literal payloads)

Every request is GET, paused, and refused if the host is out of scope. The
report keeps the status, the length and where the canary landed so a context
(attribute / script string / href) can be read off the raw bytes later.
"""
from __future__ import annotations

import base64
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path("labs/real-world/gj-r13")
UA = "Udjat/1.2 (authorized read-only verifier; GET only)"
BASE = "https://ginandjuice.shop/catalog"

NAMES = [
    "category", "searchTerm", "productId", "storeId", "transport_url",
    "redirect", "redirect_uri", "url", "next", "return", "returnUrl",
    "callback", "continue", "target", "link", "href", "dest", "destination",
    "goto", "file", "page", "view", "q", "query", "sort", "order", "filter",
    "ref", "data", "payload", "id", "coupon",
]

sys.path.insert(0, str(ROOT))
from app import scope as scope_mod  # noqa: E402


SCOPE_LINES = ["ginandjuice.shop"]


def allowed(url: str) -> bool:
    # Reuse the product's scope reader instead of inventing a second policy.
    return scope_mod.is_in_scope(url, SCOPE_LINES)


def get(url: str) -> tuple[int | None, str]:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def run() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, name in enumerate(NAMES):
        raw = f"udjat{i:02d}canary"
        b64 = base64.b64encode(raw.encode()).decode()
        for mode, value in (("raw", raw), ("base64", b64)):
            url = f"{BASE}?{name}={urllib.parse.quote(value, safe='')}"
            if not allowed(url):
                rows.append({"name": name, "mode": mode, "status": None,
                             "note": "refused by scope"})
                continue
            status, body = get(url)
            decoded = raw in body
            encoded = value in body
            rows.append({
                "name": name, "mode": mode, "status": status,
                "len": len(body),
                "canary_plain": decoded,
                "canary_encoded": encoded,
                "in_categories": decoded and "const categories" in body
                and raw in body.split("const categories", 1)[1][:4000],
            })
            print(f"{name:14s} {mode:6s} {status} {len(body):5d} "
                  f"plain={decoded} encoded={encoded}")
            time.sleep(0.6)
    Path(OUT / "param-map.json").write_text(json.dumps(rows, indent=2),
                                            encoding="utf-8")
    hits = [r for r in rows if r.get("canary_plain")]
    print(f"\nreflections: {len(hits)} across {len({r['name'] for r in hits})} names")
    for r in hits:
        print("  ", r["name"], r["mode"], "status", r["status"],
              "in_categories", r.get("in_categories"))
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
