"""Second-order write/read/restore for the bWAPP lab (authorized 2026-11-11).

The read-only check (`checks.check_second_order_sink`) can only judge a marker
the operator stored earlier. This tool performs that write for the eleven
`suggested` storage fields of the bWAPP lab, reads a FRESH page afterwards, and
restores the field when the original value is retrievable.

Rules it follows, in order:

1. **Never write a field whose original value cannot be read back.** A password
   or a hidden secret has no retrievable baseline, so overwriting it is not
   reversible: those fields are skipped before any request and reported with the
   reason.
2. **Judge on a fresh GET, never on the POST echo.** `commandi.php` echoes its
   input, so the POST response is not evidence of storage. The verdict comes from
   a second GET issued after the write.
3. **Restore, then verify equality.** The baseline value is posted back and a
   final GET must show the baseline and no canary; otherwise the row is reported
   as `not_restored` (a real problem the operator has to see).
4. **Bounded.** Fixed small request count per field, 0.7 s between requests,
   loopback target only, and every write goes through `checks._http`, so the
   mutation gate records it in `data/mutations.jsonl`.

Usage:
    python labs/bwapp/tools/second_order_write.py [--base http://127.0.0.1:8081]
"""

from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from app import checks, runtime, sessions          # noqa: E402
from app.models import Project                     # noqa: E402

SLEEP = 0.7
CANARY_ID = "UDJAT2O"
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
FIELD_RE = re.compile(r"<(input|textarea|select)\b([^>]*)>(.*?)(?=<(?:input|textarea|select|/form)\b|$)",
                      re.I | re.S)
ATTR_RE = re.compile(r'([\w:-]+)\s*=\s*"([^"]*)"')
SECRET_NAME = re.compile(r"pass|secret|token|otp", re.I)

# (route, field, why we may not touch it)
TARGETS = [
    ("/ba_pwd_attacks_1.php", "password", None),
    ("/bof_1.php", "title", None),
    ("/clickjacking.php", "ticket_quantity", None),
    ("/commandi.php", "target", None),
    ("/commandi_blind.php", "target", None),
    ("/csrf_3.php", "secret", None),
    ("/htmli_stored.php", "entry", None),
    ("/insecure_direct_object_ref_1.php", "secret", None),
    ("/insecure_direct_object_ref_2.php", "ticket_quantity", None),
    ("/ldap_connect.php", "server", None),
    ("/ldap_connect.php", "dn", None),
]


def _attrs(raw: str) -> dict[str, str]:
    return {k.lower(): v for k, v in ATTR_RE.findall(raw)}


def forms_with_values(body: str, base: str) -> list[dict]:
    """Forms with field values kept (the parser in app.inputs drops values)."""
    out = []
    for attrs_raw, inner in FORM_RE.findall(body or ""):
        attrs = _attrs(attrs_raw)
        action = urllib.parse.urljoin(base, attrs.get("action") or base)
        fields, buttons = [], []
        for tag, field_raw, _tail in FIELD_RE.findall(inner):
            fa = _attrs(field_raw)
            name = (fa.get("name") or "").strip()
            if not name:
                continue
            kind = (fa.get("type") or tag.lower()).lower()
            if kind in ("submit", "button", "reset", "image", "file"):
                buttons.append(name)
                continue
            value = fa.get("value", "")
            if tag.lower() == "textarea":
                value = ""
            if tag.lower() == "select":
                options = re.findall(r'<option\b([^>]*)>', inner, re.I)
                chosen = ""
                for opt in options:
                    oa = _attrs(opt)
                    if "selected" in opt.lower() and "value" in oa:
                        chosen = oa["value"]
                value = chosen
            fields.append({"name": name, "type": kind, "value": value})
        out.append({"action": action, "method": (attrs.get("method") or "get").lower(),
                    "fields": fields, "buttons": buttons})
    return out


def pick_form(forms: list[dict], field: str) -> dict | None:
    for form in forms:
        if form["method"] != "post":
            continue
        if any(f["name"] == field for f in form["fields"]):
            return form
    return None


def post(project, base: str, form: dict, values: dict, reason: str) -> tuple[int, str]:
    payload = {f["name"]: values.get(f["name"], f["value"]) for f in form["fields"]}
    for name in form["buttons"][:1]:
        payload[name] = "Submit"
    body = urllib.parse.urlencode(payload).encode()
    # Sessions are keyed on host:port; a bare hostname returns no headers.
    headers = dict(sessions.headers_for(
        project, "login", urllib.parse.urlsplit(base).netloc))
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    headers["Referer"] = base + form["action"].split(base, 1)[-1] if form["action"].startswith(base) else base
    code, _hdrs, text = checks._http("POST", form["action"], headers=headers, body=body,
                                     follow_redirects=False, reason=reason)
    return code, text


def get(project, url: str) -> tuple[int, str]:
    headers = sessions.headers_for(
        project, "login", urllib.parse.urlsplit(url).netloc)
    code, _hdrs, text = checks._http("GET", url, headers=headers, follow_redirects=False)
    return code, text


def judge(page: str, canary: str) -> tuple[str, str]:
    """Verdict from a FRESH page read, raw before escaped."""
    if not page:
        return "inconclusive", "empty body"
    if canary in page:
        return "stored_raw", "canary present unescaped in a fresh GET"
    if html.escape(canary) in page:
        return "stored_escaped", "canary present but HTML-escaped: stored, not injectable"
    return "inconclusive", "canary absent: not stored on this page"


def project_for(base: str) -> Project:
    """The project whose `sessions.json` holds the lab login.

    Sessions live beside the project folder (the share checkout); the live match
    database may sit under ``~/.local/share`` after a re-home, so both places are
    searched instead of assuming one of them.
    """
    # `root_target` must be a bare host (a "/" means a CIDR to run_scan, which
    # refuses subnet enumeration), while the scope line keeps scheme + port.
    netloc = urllib.parse.urlsplit(base).netloc or "127.0.0.1:8081"
    candidates = [ROOT / "projects" / "bwapp-r4",
                  Path.home() / ".local" / "share" / "udjat" / "projects" / "bwapp-r4"]
    for directory in candidates:
        if (directory / "sessions.json").exists():
            # The sessions live beside the share checkout, but the live match
            # database sits under ~/.local/share after a re-home; the share copy
            # is a 4096-byte placeholder, and a scan cannot write into it
            # (app.db.WriteBlocked: no such table: project_meta, 2026-11-11).
            local_db = (Path.home() / ".local" / "share" / "udjat" / "projects"
                        / "bwapp-r4" / "project.db")
            db_path = local_db if local_db.exists() else directory / "project.db"
            return Project("bwapp-r4", netloc, directory, db_path,
                           directory / ".scope")
    raise SystemExit("no sessions.json for bwapp-r4 — store the lab login first")


def ensure_login(project: Project, base: str) -> str:
    """Return the session name, logging in with the lab account if needed."""
    try:
        names = [s.get("name") for s in sessions.list_sessions(project)]
    except Exception:                                   # noqa: BLE001
        names = []
    if "login" in names:
        return "login"
    user = os.environ.get("UDJAT_LAB_USER", "bee")
    password = os.environ.get("UDJAT_LAB_PASS", "bug")
    host = urllib.parse.urlsplit(base).netloc or "127.0.0.1"
    code, headers, _body = checks._http("GET", base + "/login.php",
                                        follow_redirects=False)
    cookie = _cookie_from(headers)
    body = urllib.parse.urlencode({"login": user, "password": password,
                                   "form": "Login"}).encode()
    post_headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookie:
        post_headers["Cookie"] = cookie
    code, headers, _body = checks._http("POST", base + "/login.php",
                                        headers=post_headers, body=body,
                                        follow_redirects=False,
                                        reason="lab login for the second-order write")
    cookie = _cookie_from(headers) or cookie
    if not cookie:
        raise SystemExit(f"login produced no cookie (status {code})")
    sessions.save_session(project, "login", "authenticated", host, cookie,
                          notes="bWAPP lab login (bee) created by second_order_write.py")
    print(json.dumps({"bootstrapped_session": "login", "host": host,
                      "status": code}, ensure_ascii=False))
    return "login"


def _cookie_from(headers: dict[str, str]) -> str:
    raw = headers.get("set-cookie") or headers.get("Set-Cookie") or ""
    parts = []
    for chunk in raw.split("\n"):
        name = chunk.split(";", 1)[0].strip()
        if name:
            parts.append(name)
    return "; ".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8081")
    ap.add_argument("--out", default=str(ROOT / "labs" / "bwapp" /
                                        "second-order-writes.json"))
    args = ap.parse_args()
    if urllib.parse.urlsplit(args.base).hostname not in ("127.0.0.1", "localhost", "::1"):
        print("refusing: this tool only runs against a loopback lab", file=sys.stderr)
        return 2

    project = project_for(args.base)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rows: list[dict] = []

    with runtime.run_context(project, session="login"):
        ensure_login(project, args.base)
        for route, field, pre_reason in TARGETS:
            canary = f"{CANARY_ID}-{route.strip('/').split('.')[0]}-{field}-{stamp}"
            row = {"route": route, "field": field, "canary": canary,
                   "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            url = args.base + route
            try:
                code, page = get(project, url)
                time.sleep(SLEEP)
                forms = forms_with_values(page, url)
                form = pick_form(forms, field)
                row["read_status"] = code
                if form is None:
                    row.update(verdict="blocked", reason="no POST form carries that field")
                    rows.append(row)
                    continue
                current = next(f for f in form["fields"] if f["name"] == field)
                baseline = current["value"]
                reversible = bool(baseline) or not SECRET_NAME.search(field)
                if pre_reason or not reversible or SECRET_NAME.search(field):
                    row.update(verdict="skipped_not_reversible",
                               baseline_len=len(baseline),
                               reason=("the field's current value is not readable back "
                                       "(hidden/secret), so overwriting it cannot be undone"))
                    rows.append(row)
                    continue
                row["baseline"] = baseline

                values = {f["name"]: f["value"] for f in form["fields"]}
                values[field] = canary
                wcode, wbody = post(project, args.base, form, values,
                                    reason=f"second-order canary on {route} {field}")
                time.sleep(SLEEP)
                row["write_status"] = wcode
                row["write_echoed"] = canary in (wbody or "")

                rcode, fresh = get(project, url)
                time.sleep(SLEEP)
                row["read_after_write"] = rcode
                verdict, why = judge(fresh, canary)
                row.update(verdict=verdict, evidence=why)

                values[field] = baseline
                rcode2, _ = post(project, args.base, form, values,
                                 reason=f"restore {route} {field} to its baseline")
                time.sleep(SLEEP)
                vcode, restored = get(project, url)
                row["restore_status"] = rcode2
                row["verify_status"] = vcode
                if canary in (restored or ""):
                    row["restore"] = "not_restored"
                elif baseline and baseline in (restored or ""):
                    row["restore"] = "restored_equal"
                elif not baseline:
                    row["restore"] = "restored_empty"
                else:
                    row["restore"] = "unverified"
                rows.append(row)
                print(json.dumps(row, ensure_ascii=False))
            except Exception as exc:                     # noqa: BLE001 - report, never hide
                row.update(verdict="error", reason=f"{type(exc).__name__}: {exc}")
                rows.append(row)
                print(json.dumps(row, ensure_ascii=False))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {"target": args.base, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "rows": rows,
               "counts": {k: sum(1 for r in rows if r.get("verdict") == k)
                          for k in sorted({r.get("verdict") for r in rows})}}
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload["counts"], ensure_ascii=False))
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
