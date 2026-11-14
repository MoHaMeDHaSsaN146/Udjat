"""Read-only: what does /login do with a `redirect` value?

The parameter map found that /login reads `redirect`, writes it into a hidden
input, and shrinks the page from 7492 to 1692 bytes. Three questions, all GET:
is the value HTML-escaped, does the page navigate anywhere on its own, and is
the carry-through limited to same-site paths.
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
from app import scope as scope_mod  # noqa: E402

BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r17")
UA = "Udjat/1.2 (authorized read-only verifier; GET only)"
VALUES = {
    "quote": 'udjat"<canary>',
    "samesite": "/admin",
    "network_path": "//udjat.invalid/x",
    "absolute": "https://udjat.invalid/x",
}


def get(url: str) -> tuple[int, str]:
    if not scope_mod.is_in_scope(url, ["ginandjuice.shop"]):
        raise SystemExit("out of scope: " + url)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


report = {}
for label, value in VALUES.items():
    url = f"{BASE}/login?redirect={urllib.parse.quote(value, safe='')}"
    status, body = get(url)
    (OUT / f"login-redirect-{label}.html").write_text(body, encoding="utf-8")
    hidden = re.search(r'<input[^>]*name="?redirect"?[^>]*>', body, re.I)
    raw_echo = value in body
    escaped = urllib.parse.quote(value, safe="") in body or "&quot;" in body or "&lt;" in body
    meta = re.findall(r'<meta[^>]*http-equiv=[^>]*>', body, re.I)
    scripts = re.findall(r'(?:window\.)?location(?:\.href)?\s*=\s*[^;\n]{0,120}', body)
    report[label] = {
        "status": status, "len": len(body),
        "hidden_input": " ".join(hidden.group(0).split()) if hidden else "",
        "raw_value_present": raw_echo,
        "encoded_or_escaped": escaped,
        "meta_refresh": meta[:2],
        "location_assignments": scripts[:3],
    }
    print(f"\n== {label}: {value!r} -> {status} ({len(body)})")
    print("   hidden:", report[label]["hidden_input"][:160])
    print("   raw present:", raw_echo, "| escaped/encoded:", escaped)
    if meta:
        print("   meta:", meta[:2])
    if scripts:
        print("   location:", scripts[:2])
    time.sleep(0.6)

(OUT / "login-redirect.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
