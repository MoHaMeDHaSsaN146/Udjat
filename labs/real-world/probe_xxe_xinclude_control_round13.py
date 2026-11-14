"""Is the XInclude rejection about file:// or about XInclude itself?

Three identical "XML parsing error" answers could mean either. This control
uses the same namespaced element with a harmless relative href: if that also
fails to parse, the mechanism is not available in this parser at all and the
file:// scheme was never the reason. Also repeats the empty-storeId baseline
so the run is comparable to round 12.
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import mutation  # noqa: E402

UA = "Udjat/1.2 (authorized verifier; gated XInclude control)"
URL = "https://ginandjuice.shop/catalog/product/stock"
OUT = Path("labs/real-world/gj-r13")


def body(store_inner: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<stockCheck><productId>1</productId>"
        f'<storeId xmlns:xi="http://www.w3.org/2001/XInclude">{store_inner}'
        "</storeId></stockCheck>\n"
    ).encode()


def send(payload: bytes, reason: str) -> tuple[int | None, str]:
    if not mutation.permit("POST", URL, payload, reason):
        raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(
        URL, data=payload, method="POST",
        headers={"Content-Type": "application/xml", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read(3000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(3000).decode("utf-8", "replace")


CASES = (
    ("xi_relative", '<xi:include href="udjat-control.txt" parse="text"/>',
     "XInclude control: relative href, no file:// scheme involved"),
    ("plain_child", "<b>1</b>",
     "control: an ordinary child element inside storeId (parser tolerance)"),
    ("empty_store", "",
     "baseline: empty storeId (round 12 said this passes as 200)"),
)

report = {}
for label, inner, reason in CASES:
    status, text = send(body(inner), reason)
    flat = " ".join(text.split())
    report[label] = {"status": status, "len": len(text), "body": flat[:300]}
    print(f"{label:14s} {status} {len(text):5d} {flat[:120]!r}")

(OUT / "xxe-xinclude-control.json").write_text(json.dumps(report, indent=2),
                                              encoding="utf-8")
