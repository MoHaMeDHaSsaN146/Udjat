"""Per-miss diagnosis: for each scenario that did not fire, show what the
matcher actually saw — the finding, its detected formats, its promoted tokens,
and the score my draft reached. Prints only misses and the decoy FP.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("broad_scenarios",
                                               HERE / "scenarios.py")
_sc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_sc)

WANT = set(sys.argv[1:]) or None


def _path_of(finding: dict) -> str:
    path = str(finding.get("endpoint_path") or "")
    if path:
        return path
    value = str(finding.get("value") or "")
    parts = value.split("/", 1)
    return "/" + parts[1] if len(parts) == 2 else "/"


def main() -> int:
    db_path = PROJECTS_DIR / "cybergym-broad" / "project.db"
    # Same rule as the runner: newest scan per host, unioned across scans.
    done: set[str] = set()
    findings: list[dict] = []
    for scan in db.list_scans(db_path, limit=20):
        try:
            rows = db.get_scan_findings(db_path, scan["id"])
        except (OSError, ValueError):
            continue
        by_host: dict[str, list[dict]] = {}
        for row in rows:
            by_host.setdefault(str(row.get("hostname") or "").lower(),
                               []).append(row)
        for host, items in by_host.items():
            if host in done:
                continue
            done.add(host)
            findings.extend(items)
    pbs = pe.load_playbooks()
    by_finding: dict[int, list] = {}
    for sug in pe.match_all(pbs, findings):
        by_finding.setdefault(sug.finding_id, []).append(sug)

    index: dict[tuple[str, str], list[dict]] = {}
    for finding in findings:
        index.setdefault((str(finding.get("hostname") or "").lower(),
                          _path_of(finding)), []).append(finding)

    positives, decoys = _sc.placement()
    for host, scenario in positives:
        if WANT and scenario["id"] not in WANT:
            continue
        path = scenario["route"].split("?")[0]
        want = "broad-" + scenario["id"]
        rows = index.get((host, path), [])
        hit = any(s.playbook_id == want
                  for row in rows
                  for s in by_finding.get(int(row.get("id") or 0), []))
        if hit:
            continue
        print(f"\n=== {scenario['id']}  {host}{path}  fmt={scenario.get('fmt')}")
        if not rows:
            print("   NO FINDING on that (host, path)")
            continue
        for row in rows:
            fid = int(row.get("id") or 0)
            raw = row.get("raw_json") or {}
            if isinstance(raw, str):
                import json
                try:
                    raw = json.loads(raw)
                except ValueError:
                    raw = {}
            resp = raw.get("response") or {}
            anon = resp.get("anon") or {}
            print(f"   finding {fid} kind={row.get('kind')} value={row.get('value')}")
            print(f"      content_type={anon.get('content_type')!r} "
                  f"status={anon.get('status')}")
            print(f"      formats={anon.get('formats')} "
                  f"headers={sorted((anon.get('headers') or {}).keys())[:8]}")
            print(f"      params={anon.get('params')} json_keys="
                  f"{(anon.get('json_keys') or [])[:10]}")
            for sug in by_finding.get(fid, []):
                if sug.playbook_id == want:
                    print(f"      MY DRAFT score={sug.score:.3f} "
                          f"matched={sug.matched} reason={sug.reason}")
            mine = [s for s in by_finding.get(fid, []) if s.playbook_id == want]
            if not mine:
                print("      MY DRAFT: not scored at all")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
