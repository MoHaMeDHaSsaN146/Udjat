"""Is the parse error caused by the namespace declaration itself?

The XInclude run made every variant fail with the same 19-byte
"XML parsing error", including a harmless relative href and a bare child
element — but all of those carried xmlns:xi on storeId. This isolates that
one attribute: bare empty storeId (round 12's 200 baseline), then the same
element with a namespace declaration and nothing else.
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

UA = "Udjat/1.2 (authorized verifier; gated namespace control)"
URL = "https://ginandjuice.shop/catalog/product/stock"
OUT = Path("labs/real-world/gj-r13")


def send(store_xml: str, reason: str) -> tuple[int | None, str]:
    payload = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               "<stockCheck><productId>1</productId>"
               f"{store_xml}</stockCheck>\n").encode()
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
    ("bare_empty", "<storeId></storeId>",
     "namespace control 1/2: bare empty storeId (round 12 baseline: 200)"),
    ("ns_empty", '<storeId xmlns:xi="http://www.w3.org/2001/XInclude"></storeId>',
     "namespace control 2/2: same element plus xmlns:xi, no include"),
)

report = {}
for label, store_xml, reason in CASES:
    status, text = send(store_xml, reason)
    flat = " ".join(text.split())
    report[label] = {"status": status, "len": len(text), "body": flat[:300]}
    print(f"{label:12s} {status} {len(text):5d} {flat[:120]!r}")

(OUT / "xml-ns-control.json").write_text(json.dumps(report, indent=2),
                                        encoding="utf-8")
