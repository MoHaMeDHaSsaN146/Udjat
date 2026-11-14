"""Before/after: YAML OpenAPI detection (openapi:/swagger: + paths:).

The change is additive to BODY_FORMATS, so every existing detection is
preserved by construction; what must be measured is (a) whether the YAML
fixture now fires and (b) whether any decoy/negative body starts firing.

    python labs/matrix-all/measure_openapi_yaml.py
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from app import db, playbook_engine as pe  # noqa: E402

JSON_ONLY = (("\"openapi\"", "\"paths\""), ("\"swagger\"", "\"paths\""))


def set_yaml(on: bool) -> None:
    spec = dict(pe.BODY_FORMATS["openapi-spec"])
    markers = (("\"openapi\"", "\"paths\""), ("\"swagger\"", "\"paths\""),
               ("openapi:", "paths:"), ("swagger:", "paths:"))
    spec["markers"] = markers if on else JSON_ONLY
    pe.BODY_FORMATS["openapi-spec"] = spec


def score_fixture(fixture: dict, playbooks) -> list[tuple[float, str]]:
    body = base64.b64decode(fixture["body_b64"])
    block = {"status": 200, "content_type": fixture.get("content_type", ""),
             "formats": pe.detect_body_formats(body), "json_keys": [],
             "forms": [], "params": [], "headers": fixture.get("headers") or {},
             "final_url": "http://127.0.0.1" + fixture["path"]}
    finding = {"id": 1, "hostname": "127.0.0.1", "kind": "endpoint",
               "value": "127.0.0.1" + fixture["path"],
               "endpoint_path": fixture["path"], "category": "INFO",
               "raw_json": json.dumps({"response": {"anon": block}})}
    out = []
    for playbook in playbooks:
        score, _ = pe.match_score(playbook, finding)
        if score >= pe.SUGGEST_THRESHOLD:
            out.append((round(score, 4), playbook.id))
    return out


def scan_body_before_after() -> None:
    playbooks = list(pe.load_playbooks())
    fixtures = json.loads((HERE / "fixtures.json").read_text("utf-8"))["classes"]
    set_yaml(False)
    before = {row["class_key"]: {p for _, p in score_fixture(row, playbooks)}
              for row in fixtures}
    set_yaml(True)
    after = {row["class_key"]: {p for _, p in score_fixture(row, playbooks)}
             for row in fixtures}
    set_yaml(True)

    added = {key: sorted(after[key] - before[key]) for key in before
             if after[key] - before[key]}
    removed = {key: sorted(before[key] - after[key]) for key in before
               if before[key] - after[key]}
    print(f"fixtures: {len(fixtures)}")
    print(f"fixtures with a NEW suggestion: {len(added)}")
    for key, ids in added.items():
        print(f"  + {key[:52]:52} {ids}")
    print(f"fixtures that LOST a suggestion: {len(removed)} {removed}")

    decoys = [row for row in fixtures if row["class_key"] in before]
    for row in decoys:
        pass  # decoy bodies are built by lab_app, measured in the scan run


def stored_scans() -> None:
    """Re-score every saved scan in projects/ before and after the change."""
    playbooks = list(pe.load_playbooks())
    total_before = total_after = 0
    added: dict[str, int] = {}
    per_project = []
    for db_path in sorted((ROOT / "projects").glob("*/project.db")):
        try:
            scans = db.list_scans(db_path, limit=1)
            if not scans:
                continue
            findings = db.get_scan_findings(db_path, scans[0]["id"])
        except Exception as error:  # noqa: BLE001 - one bad project must not stop
            per_project.append((db_path.parent.name, f"error {error}"))
            continue
        if not findings:
            continue
        set_yaml(False)
        before = pe.match_all(playbooks, findings)
        set_yaml(True)
        after = pe.match_all(playbooks, findings)
        set_yaml(True)
        b_ids = [(s.finding_id, s.playbook_id) for s in before]
        a_ids = [(s.finding_id, s.playbook_id) for s in after]
        new = [item for item in a_ids if item not in set(b_ids)]
        lost = [item for item in b_ids if item not in set(a_ids)]
        total_before += len(before)
        total_after += len(after)
        for fid, pid in new:
            added[pid] = added.get(pid, 0) + 1
        per_project.append((db_path.parent.name, len(before), len(after),
                            len(new), len(lost)))
    print(f"\nstored scans re-scored: {len(per_project)} projects")
    print(f"suggestions: {total_before} -> {total_after}")
    print("added by playbook:", added)
    for row in per_project:
        print("  ", row)


def main() -> int:
    scan_body_before_after()
    stored_scans()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
