"""IDOR step (1): add ONE item to a guest cart, then read the cart page.

Approved scope: a single order plus reading its id anonymously. This is only
the cart step — no checkout yet, because the checkout form is only rendered for
a non-empty cart and its fields must be seen before anything is posted. Both
requests go through app.mutation (the gate prints the request and reason first).
"""
from __future__ import annotations

import http.cookiejar
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import mutation  # noqa: E402

UA = "Udjat/1.2 (authorized verifier; one cart item)"
BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r15")
JAR = OUT / "guest-session.jar"

cart = http.cookiejar.LWPCookieJar(str(JAR))
try:
    cart.load(ignore_discard=True, ignore_expires=True)
except (OSError, http.cookiejar.LoadError):
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cart))


def call(method: str, url: str, body: bytes | None = None,
         reason: str = "") -> tuple[int, str]:
    if method.upper() not in ("GET", "HEAD"):
        if not mutation.permit(method, url, body, reason):
            raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(url, data=body, method=method.upper(),
                                 headers={"User-Agent": UA})
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


body = urllib.parse.urlencode({"productId": "1", "quantity": "1",
                               "redir": "PRODUCT"}).encode()
status, text = call("POST", BASE + "/catalog/cart", body,
                    "IDOR step (1): one quantity-1 item in a guest cart; no order yet")
print(f"add-to-cart -> {status} ({len(text)} bytes)")
(OUT / "step1-add-to-cart.html").write_text(text, encoding="utf-8")

status2, cart_html = call("GET", BASE + "/catalog/cart")
print(f"cart -> {status2} ({len(cart_html)} bytes)")
(OUT / "step1-cart.html").write_text(cart_html, encoding="utf-8")

cart.save(ignore_discard=True, ignore_expires=True)
print("cookies now:", [c.name for c in cart])
