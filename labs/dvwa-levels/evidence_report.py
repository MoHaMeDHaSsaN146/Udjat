"""Per-module evidence inventory: the factual basis for the report.

For every DVWA module route it prints what the matcher can actually see:
form field names, the inputs that survived the generic-name gate, and the
Tier-A / Tier-B tokens from the captured response block. No scoring internals,
so the output can be checked against the database by hand.

  python evidence_report.py --project dvwa5-low
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db as dbmod  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze import EXPECT, MODULE_PATH  # noqa: E402

GENERIC_HINT = {
    "name", "username", "user", "password", "pass", "email", "message",
    "text", "comment", "search", "q", "default", "submit", "login",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    a = ap.parse_args()

    db_path = PROJECTS_DIR / a.project / "project.db"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    scan_id = conn.execute("select max(id) from scans").fetchone()[0]

    forms: dict[str, list[str]] = {}
    for r in conn.execute(
            "select e.path as path, f.fields_json as fields from endpoint_forms f "
            "join endpoints e on e.id=f.endpoint_id"):
        try:
            raw = json.loads(r["fields"] or "[]")
        except ValueError:
            raw = []
        names = []
        for fld in raw:
            if isinstance(fld, dict):
                names.append(f"{fld.get('name')}:{fld.get('type') or 'text'}")
            else:
                names.append(str(fld))
        forms.setdefault(str(r["path"]), []).extend(names)

    params: dict[str, list[str]] = {}
    for r in conn.execute(
            "select e.path as path, p.name as name from endpoint_params p "
            "join endpoints e on e.id=p.endpoint_id"):
        params.setdefault(str(r["path"]), []).append(str(r["name"]))
    conn.close()

    findings = dbmod.get_scan_findings(db_path, scan_id)
    by_path: dict[str, dict] = {}
    for f in findings:
        if f.get("kind") != "endpoint":
            continue
        # value is "host/path" (no scheme); the module map is keyed on "/path"
        value = str(f.get("value") or "").split("?")[0]
        path = value[value.find("/"):] if "/" in value else "/"
        by_path.setdefault(path, f)

    print(f"### {a.project}  scan={scan_id}  findings={len(findings)}")
    for module, prefix in MODULE_PATH.items():
        eps = sorted({p for p in by_path if p.startswith(prefix)})
        if not eps:
            print(f"\n{module:14s} ABSENT")
            continue
        print(f"\n{module:14s} expect={','.join(EXPECT[module])}")
        for p in eps[:3]:
            f = by_path[p]
            raw = f.get("raw_json") or {}
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except ValueError:
                    raw = {}
            resp = raw.get("response") or {}
            print(f"  {p}")
            flds = forms.get(p) or []
            print(f"    form fields : {flds or '-'}")
            print(f"    params kept : {params.get(p) or '-'}")
            for side in ("anon", "auth"):
                e = resp.get(side)
                if not isinstance(e, dict):
                    continue
                print(f"    {side:4s} status={e.get('status')} "
                      f"len={e.get('length')} title={str(e.get('title'))[:46]!r}")
            # Tier-B tokens the matcher can promote
            toks = pe._response_tokens(f)
            t1 = sorted(pe._main_tokens(f))
            print(f"    tier-A path : {t1[:12]}")
            print(f"    tier-B resp : {sorted(toks) or '-'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
