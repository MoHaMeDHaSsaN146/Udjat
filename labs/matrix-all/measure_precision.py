"""Measure two precision candidates on the decoy set + every stored scan.

A) a lone `cve:<id>` token must not admit a suggestion on its own.
B) the password-reset signal override must not admit a suggestion on a
   documentation route (`_doc_copy_route`), where the path only NAMES the
   class the page is documenting.

Both are measured, not assumed: the script scores the matrix decoy bodies in
memory and re-scores the latest scan of every project under `projects/`.

    python labs/matrix-all/measure_precision.py
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from app import db, playbook_engine as pe  # noqa: E402

import lab_app  # noqa: E402


def finding_for(body: bytes, path: str, ctype: str, headers=None) -> dict:
    block = {"status": 200, "content_type": ctype,
             "formats": pe.detect_body_formats(body), "json_keys": [],
             "forms": [], "params": [], "headers": headers or {},
             "final_url": "http://127.0.0.1" + path}
    return {"id": 1, "hostname": "127.0.0.1", "kind": "endpoint",
            "value": "127.0.0.1" + path, "endpoint_path": path,
            "category": "INFO",
            "raw_json": json.dumps({"response": {"anon": block}})}


def lone_cve(suggestion) -> bool:
    rows = [m for m in (suggestion.matched or []) if "Tier B" in m]
    return len(rows) == 1 and "(cve)" in rows[0]


def override_reset(suggestion) -> bool:
    reason = str(getattr(suggestion, "reason", "") or "")
    return "signal-override: password-reset-endpoint" in reason


def score(fixture: dict, playbooks) -> list:
    body = base64.b64decode(fixture["body_b64"])
    finding = finding_for(body, fixture["path"], fixture.get("content_type", ""),
                          fixture.get("headers"))
    return [s for s in pe.match_all(playbooks, [finding])]


def decoy_scan() -> None:
    playbooks = list(pe.load_playbooks())
    fixtures = json.loads((HERE / "fixtures.json").read_text("utf-8"))["classes"]
    before = after = 0
    details = {"A": [], "B": []}
    for row in fixtures:
        ctype = row.get("content_type", "")
        if not row.get("format") or row["format"] not in pe.NON_HTML_FORMATS:
            path = "/guide/" + lab_app.slugify(row["class_key"])
        else:
            path = "/docs/" + lab_app.slugify(row["class_key"])
        body = lab_app.decoy_body(row).encode("utf-8")
        finding = finding_for(body, path, "text/html; charset=utf-8")
        suggestions = pe.match_all(playbooks, [finding])
        before += len(suggestions)
        for s in suggestions:
            if lone_cve(s):
                details["A"].append((row["class_key"], s.playbook_id))
                continue
            if override_reset(s) and pe._doc_copy_route(path):
                details["B"].append((row["class_key"], s.playbook_id))
                continue
            after += 1
    print(f"decoy bodies: {len(fixtures)}  suggestions {before} -> {after}")
    print(f"A (lone cve) removed {len(details['A'])}: {details['A']}")
    print(f"B (override on doc route) removed {len(details['B'])}: {details['B']}")


def stored_scans() -> None:
    playbooks = list(pe.load_playbooks())
    total = lost_a = lost_b = 0
    rows = []
    for db_path in sorted((ROOT / "projects").glob("*/project.db")):
        try:
            scans = db.list_scans(db_path, limit=1)
            if not scans:
                continue
            findings = db.get_scan_findings(db_path, scans[0]["id"])
        except Exception:  # noqa: BLE001
            continue
        if not findings:
            continue
        suggestions = pe.match_all(playbooks, findings)
        a = [s for s in suggestions if lone_cve(s)]
        b = [s for s in suggestions if override_reset(s)
             and pe._doc_copy_route(s.finding_value or "")]
        total += len(suggestions)
        lost_a += len(a)
        lost_b += len(b)
        if a or b:
            rows.append((db_path.parent.name, len(suggestions),
                         [(s.finding_value, s.playbook_id) for s in a + b]))
    print(f"\nstored scans: {total} suggestions, A would drop {lost_a}, "
          f"B would drop {lost_b}")
    for row in rows:
        print("  ", row)


def main() -> int:
    decoy_scan()
    stored_scans()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
