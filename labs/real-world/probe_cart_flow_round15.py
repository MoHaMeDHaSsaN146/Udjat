"""Read-only: what does the purchase flow actually ask for?

Steps (1)+(2) of the IDOR decision need the exact forms before anything is sent:
the add-to-cart endpoint and its fields, the checkout form and its confirmed
email, and whether a CSRF token is required. Every request here is GET.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import scope as scope_mod  # noqa: E402

UA = "Udjat/1.2 (authorized read-only verifier; GET only)"
BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r15")
PAGES = ("/catalog/product?productId=1", "/catalog/cart", "/catalog/checkout",
         "/order/details?orderId=0254809")

FORM_RX = re.compile(r"<form[^>]*>", re.I)
INPUT_RX = re.compile(r"<(input|select|textarea)[^>]*>", re.I)


def get(path: str) -> tuple[int, str]:
    url = BASE + path
    if not scope_mod.is_in_scope(url, ["ginandjuice.shop"]):
        raise SystemExit("out of scope: " + url)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


report = {}
for path in PAGES:
    status, body = get(path)
    name = path.strip("/").replace("/", "_").replace("?", "_").replace("=", "-")
    (OUT / f"{name}.html").write_text(body, encoding="utf-8")
    forms = FORM_RX.findall(body)
    fields = INPUT_RX.findall(body)
    report[path] = {"status": status, "len": len(body), "forms": forms[:6],
                    "fields": [" ".join(f.split()) for f in fields[:14]]}
    print(f"\n== {path} -> {status} ({len(body)})")
    for f in forms[:6]:
        print("  form:", " ".join(f.split()))
    for f in fields[:14]:
        print("  field:", " ".join(f.split())[:150])
    time.sleep(0.6)

(OUT / "cart-flow.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
