"""Measure what a proposed bridge rule WOULD queue, without applying it.

Reads the endpoint inventory of any finished project and reports which rows a
rule would fire on. Used to size a change on DVWA (recall) and on non-DVWA
targets (false positives) before touching app/scan.py.

  python propose_rules.py --project dvwa9-low
  python propose_rules.py --project eval-ginandjuice-20261026
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

# A field that carries an anti-CSRF secret. Deliberately broad: anything that
# looks like a token/nonce/hash field counts as "the app HAS a defence".
TOKEN_FIELD_RE = re.compile(
    r"(?:^|_)(?:csrf|xsrf|token|nonce|authenticity|__requestverificationtoken)"
    r"(?:$|_)|(?:^|_)token(?:$|_)|authenticity_token|requestverificationtoken",
    re.I)
# A field that makes the submission state-changing.
SECRET_FIELD_TYPES = ("password",)
# An identity field: the thing a login form asks for besides the password.
IDENTITY_FIELD_RE = re.compile(
    r"user|login|email|account|uname|uid|mail|name", re.I)


def forms_of(row):
    return row.get("forms") or ()


def csrf_candidates(row):
    """State-changing form with no anti-CSRF field."""
    out = []
    for form in forms_of(row):
        fields = form.get("fields") or ()
        types = {str(f.get("type") or "text").lower() for f in fields}
        names = [str(f.get("name") or "").lower() for f in fields]
        if not any(t in SECRET_FIELD_TYPES for t in types):
            continue
        if any(TOKEN_FIELD_RE.search(n) for n in names):
            continue
        out.append((form.get("method"), names))
    return out


def login_candidates(row):
    """A LOGIN form: an identity field plus a password field.

    Deliberately not "any form with a password": a password-CHANGE form
    (`password_new` + `password_conf`) is not a login surface, and queueing a
    throttle probe on it would be a wrong playbook. Requiring an identity
    field is what separates the two.
    """
    out = []
    for form in forms_of(row):
        fields = form.get("fields") or ()
        types = {str(f.get("type") or "text").lower() for f in fields}
        names = [str(f.get("name") or "").lower() for f in fields]
        if "password" not in types:
            continue
        # `user_token` is an anti-CSRF field, not an identity field: the token
        # filter has to run first or every protected form looks like a login.
        identity = [n for n in names
                    if IDENTITY_FIELD_RE.search(n) and not TOKEN_FIELD_RE.search(n)]
        if not identity:
            continue
        out.append((form.get("method"), names))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--show", action="store_true", help="list every row")
    a = ap.parse_args()

    db_path = PROJECTS_DIR / a.project / "project.db"
    if not db_path.exists():
        print(f"missing {db_path}")
        return 2
    rows = db.list_endpoint_inventory(db_path)
    print(f"== {a.project}: {len(rows)} endpoints, "
          f"{sum(1 for r in rows if forms_of(r))} with forms")

    csrf, login = [], []
    for r in rows:
        path = r.get("path") or "/"
        for m, names in csrf_candidates(r):
            csrf.append((path, m, names))
        for m, names in login_candidates(r):
            login.append((path, m, names))

    print(f"\n-- CSRF (state-changing form, no token field): {len(csrf)}")
    for path, m, names in csrf[:12]:
        print(f"   {path:44s} {str(m).upper():5s} {names}")
    print(f"\n-- LOGIN-THROTTLE (form with a password field): {len(login)}")
    for path, m, names in login[:12]:
        print(f"   {path:44s} {str(m).upper():5s} {names}")

    if a.show:
        print("\n-- all rows with forms")
        for r in rows:
            if forms_of(r):
                for f in forms_of(r):
                    print(f"   {r.get('path'):40s} {f.get('method')} "
                          f"{[(x.get('name'), x.get('type')) for x in f.get('fields') or ()]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
