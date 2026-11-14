"""Same login POST, two redirect shapes, bodies kept.

A 400 with a 20-byte body on the absolute URL says the server did not accept the
value as-is. The question is whether it rejects everything that is not a
same-site path, or only the scheme — a network-path value (`//host`) is the
classic bypass, so it is tested next to a relative control.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import mutation  # noqa: E402

BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r18")
UA = "Udjat/1.2 (authorized verifier; gated login variants)"
CSRF_RX = re.compile(r'name="csrf"[^>]*value="([^"]+)"', re.I)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirect)
report = {}


def call(method, url, body=None, reason=""):
    if method.upper() not in ("GET", "HEAD"):
        if not mutation.permit(method, url, body, reason):
            raise SystemExit("refused by the mutation gate")
    req = urllib.request.Request(url, data=body, method=method.upper(),
                                 headers={"User-Agent": UA})
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, dict(resp.headers), resp.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read(4000).decode("utf-8", "replace")
    finally:
        time.sleep(0.7)


def attempt(label: str, value: str) -> dict:
    url = f"{BASE}/login?redirect={urllib.parse.quote(value, safe='')}"
    status, _, page = call("GET", url)
    token = CSRF_RX.search(page)
    if not token:
        return {"value": value, "stage": "get", "status": status}
    body = urllib.parse.urlencode({"csrf": token.group(1), "redirect": value,
                                   "username": "carlos"}).encode()
    status2, headers, page2 = call(
        "POST", BASE + "/login", body,
        f"open-redirect check: username step with redirect={value!r} (.invalid host)")
    location = headers.get("Location") or headers.get("location") or ""
    row = {"value": value, "get_status": status, "post_status": status2,
           "location": location, "len": len(page2),
           "body": " ".join(page2.split())[:300]}
    print(f"\n{label}: redirect={value!r}")
    print(f"  GET  {status} len={len(page)}   POST {status2} len={len(page2)} Location={location!r}")
    print(f"  body: {row['body']!r}")
    return row


report["network_path"] = attempt("network-path", "//udjat.invalid/x")
report["relative_control"] = attempt("relative control", "/admin")
(OUT / "redirect-variants.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
