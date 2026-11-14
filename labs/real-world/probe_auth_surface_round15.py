"""Read-only: is there a registration surface, or only the published lab login?

Option B in the round-15 report (a canary account) only exists if the site
offers self-registration; option A only makes sense if the login form is the
published lab account. Both questions are answered by three GETs.
"""
from __future__ import annotations

import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import scope as scope_mod  # noqa: E402

BASE = "https://ginandjuice.shop"
OUT = Path("labs/real-world/gj-r15")
UA = "Udjat/1.2 (authorized read-only verifier; GET only)"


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


for path in ("/login", "/register", "/my-account"):
    status, body = get(path)
    name = path.strip("/")
    (OUT / f"auth-{name}.html").write_text(body, encoding="utf-8")
    forms = [" ".join(f.split()) for f in re.findall(r"<form[^>]*>", body, re.I)]
    inputs = [" ".join(i.split()) for i in re.findall(r"<input[^>]*>", body, re.I)]
    print(f"\n== {path} -> {status} ({len(body)})")
    for f in forms[:4]:
        print("  form:", f[:140])
    for i in inputs[:8]:
        print("  input:", i[:140])
    time.sleep(0.6)
