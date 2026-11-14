"""Measure the two proposed bridge rules on a LIVE app, from its real HTML.

No scan needed: fetch each page, parse forms with the app's own parser, apply
the rule. This is the non-DVWA control the DVWA benchmark cannot provide.

  python measure_live_rules.py --base http://127.0.0.1:8080
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import inputs  # noqa: E402

TOKEN_FIELD_RE = re.compile(
    r"(?:^|_)(?:csrf|xsrf|token|nonce|authenticity)(?:$|_)|"
    r"authenticity_token|requestverificationtoken", re.I)
IDENTITY_FIELD_RE = re.compile(r"user|login|email|account|uname|uid|mail|name", re.I)
# A mutation of credentials or identity: the class the CSRF playbook describes.
SENSITIVE_FIELD_RE = re.compile(
    r"password|passwd|pass|email|mail|new_|_new|conf|confirm", re.I)

PAGES = ["/", "/login", "/login/", "/forgot-password", "/password-reset",
         "/reset-password", "/profile", "/profile/email", "/admin",
         "/dashboard/tickets", "/search", "/actuator", "/plain"]


def analyse(base, path):
    import urllib.request
    url = base + path
    try:
        with urllib.request.urlopen(url, timeout=6) as r:
            html = r.read().decode("utf-8", "replace")
    except Exception as exc:                       # noqa: BLE001
        return None, str(exc)
    return inputs.parse_forms(html, url), None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    a = ap.parse_args()

    total_login = total_csrf = 0
    for path in PAGES:
        forms, err = analyse(a.base, path)
        if err:
            print(f"{path:22s} -- {err}")
            continue
        if not forms:
            continue
        for form in forms:
            fields = form.get("fields") or []
            names = [str(f.get("name") or "").lower() for f in fields]
            types = {str(f.get("type") or "text").lower() for f in fields}
            tokens = [n for n in names if TOKEN_FIELD_RE.search(n)]
            identity = [n for n in names
                        if IDENTITY_FIELD_RE.search(n) and n not in tokens]

            login = "password" in types and bool(identity)
            sensitive = any(SENSITIVE_FIELD_RE.search(n) for n in names)
            csrf = (not tokens) and sensitive and not login

            if login:
                total_login += 1
            if csrf:
                total_csrf += 1
            if login or csrf:
                tag = []
                if login:
                    tag.append("LOGIN")
                if csrf:
                    tag.append("CSRF")
                print(f"{path:22s} {str(form.get('method')).upper():5s} "
                      f"{'/'.join(tag):11s} {names}")

    print(f"\nTOTAL  login-throttle={total_login}  csrf-missing={total_csrf}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
