"""Is the stock number deterministic? Three identical store checks.

Every numeric comparison in this round depends on it: if store 1 answers 56,
189 and 632 on three identical requests, then a changing number after an entity
proves nothing and must not be reported as a blind oracle.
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

URL = "https://ginandjuice.shop/catalog/product/stock"
PAYLOAD = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
           b"<stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>\n")
UA = "Udjat/1.2 (authorized verifier; three identical control requests)"

answers = []
for i in range(3):
    if not mutation.permit("POST", URL, PAYLOAD,
                           f"XXE control {i + 1}/3: identical stock check, store 1"):
        raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(URL, data=PAYLOAD, method="POST",
                                 headers={"Content-Type": "application/xml",
                                          "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            answers.append((resp.status, resp.read(2000).decode("utf-8", "replace")))
    except urllib.error.HTTPError as exc:
        answers.append((exc.code, exc.read(2000).decode("utf-8", "replace")))
    print(i + 1, answers[-1])

deterministic = len({a[1] for a in answers}) == 1
print("deterministic:", deterministic)
Path("labs/real-world/gj-r12/stock-determinism.json").write_text(
    json.dumps({"answers": answers, "deterministic": deterministic}, indent=2),
    encoding="utf-8")
