"""Apply the REAL login bridge to a LIVE app's HTML: raw fires vs deduped.

This is the non-DVWA control for option B. It does not re-implement the rule:
it imports `scan._login_forms` (the production function) and applies the same
form-identity dedupe the bridge applies, so the difference between the two
totals is the dedupe and nothing else.

Redirects are followed, which is the whole point: /profile and /profile/email
serve the login page when unauthenticated, so a route-keyed dedupe counted
them as separate surfaces.

  python measure_login_bridge.py --base http://127.0.0.1:8081
"""
from __future__ import annotations

import argparse
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import inputs, scan  # noqa: E402

PAGES = ["/", "/login", "/login/", "/forgot-password", "/password-reset",
         "/reset-password", "/profile", "/profile/email", "/admin",
         "/dashboard/tickets", "/search", "/actuator", "/plain"]


def forms_at(base: str, path: str):
    url = base + path
    with urllib.request.urlopen(url, timeout=6) as r:
        final = r.geturl()
        html = r.read().decode("utf-8", "replace")
    return final, inputs.parse_forms(html, url)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8081")
    a = ap.parse_args()

    raw = 0
    seen = set()
    deduped = 0
    for path in PAGES:
        try:
            final, forms = forms_at(a.base, path)
        except Exception as exc:                        # noqa: BLE001
            print(f"{path:22s} -- {exc}")
            continue
        if not forms:
            continue
        # The row shape `_input_candidates` / `_login_forms` expect.
        row = {"forms": forms, "params": [], "query": "", "path": path}
        for login in scan._login_forms(row):
            raw += 1
            key = login["identity"]           # (action, frozenset(field names))
            fresh = key not in seen
            seen.add(key)
            if fresh:
                deduped += 1
            print(f"{path:22s} -> {final:34s} "
                  f"{login['method'].upper():5s} field={login['field']:9s} "
                  f"{'NEW' if fresh else 'DUP of an earlier form'}")
    print(f"\nRAW={raw}  DEDUPED={deduped}  collapsed={raw - deduped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
