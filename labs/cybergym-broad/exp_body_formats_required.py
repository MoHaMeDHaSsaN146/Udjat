"""Candidate fix: make an explicit `body_formats` claim a REQUIREMENT.

The regression run showed my drafts adding 11 wrong-route suggestions to
pre-existing labs (a git-head draft firing on `.git/config`, a Docker Engine
draft firing on a registry `/v2/` ping). All of them share one shape: the draft
declared which document it is about, and then matched on a prose word instead.

A draft that says `body_formats: [git-head]` is stating "this check is about the
git HEAD document". Treating that as a preference rather than a requirement is
what lets it fire on a sibling document. The candidate rule is:

    if a draft declares body_formats, the response must carry at least one of
    those formats; otherwise the draft does not match at all.

This measures the rule WITHOUT shipping it (the field is shared with the other
round-3 session, so the semantics are not mine to change mid-round):

  * what it removes from the pre-existing labs (must be only my wrong-route
    additions, never a suggestion that existed before this round);
  * what it costs on the broad lab (positives kept, sibling decoys silenced).

    python labs/cybergym-broad/exp_body_formats_required.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.body_formats_broad import EXTRA_FORMATS  # noqa: E402

CHAIN_FORMATS = {
    "mongo-http-interface", "mailhog-ui", "gitea-instance", "phpmyadmin-panel",
    "kubernetes-dashboard", "portainer-console", "docker-registry-catalog",
    "jenkins-dashboard", "java-heap-dump", "python-settings", "php-config-file",
    "k8s-service-list", "spring-actuator-env", "build-manifest",
}
MINE = set(EXTRA_FORMATS) | CHAIN_FORMATS
BROAD_PREFIX = "broad-"


def _findings(db_path: Path) -> list[dict]:
    scans = db.list_scans(db_path, limit=1)
    return db.get_scan_findings(db_path, scans[0]["id"]) if scans else []


def _run(findings: list[dict], mode: str):
    """mode: "off" | "strict" | "conditional".

    strict      — a declared format is always required.
    conditional — required only when the capture recorded a format inventory at
                  all (`formats` is a list). A capture that predates the format
                  table has `formats: None`, and suppressing it would make an
                  old scan go quiet for a reason that has nothing to do with the
                  document.
    """
    pbs = pe.load_playbooks()
    by_id = {p.id: p for p in pbs}
    kept, dropped = [], []
    for sug in pe.match_all(pbs, findings):
        pb = by_id.get(sug.playbook_id)
        if mode != "off" and pb is not None and pb.body_formats:
            finding = next((f for f in findings
                            if int(f.get("id") or 0) == sug.finding_id), None)
            entry = _entry(finding)
            inventory = entry.get("formats")
            required = mode == "strict" or (mode == "conditional"
                                            and inventory is not None)
            if required:
                toks = pe._response_tokens(finding) if finding else {}
                if not any(f"body:{n}" in toks for n in pb.body_formats):
                    dropped.append(sug)
                    continue
        kept.append(sug)
    return kept, dropped


def _entry(finding: dict | None) -> dict:
    if not finding:
        return {}
    raw = finding.get("raw_json")
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return {}
    block = (data or {}).get("response") or {}
    return block.get("anon") or {}


def main() -> int:
    labs = ["known-class-recall", "lookalike-lab", "dvwa-lab",
            "exposure-library-lab", "cybergym-batch", "cybergym-broad"]
    report = {}
    for name in labs:
        db_path = PROJECTS_DIR / name / "project.db"
        if not db_path.exists():
            continue
        findings = _findings(db_path)
        before, _ = _run(findings, "off")
        strict, _ = _run(findings, "strict")
        cond, _ = _run(findings, "conditional")
        before_keys = {(s.playbook_id, str(s.finding_value or "")) for s in before}
        strict_keys = {(s.playbook_id, str(s.finding_value or "")) for s in strict}
        cond_keys = {(s.playbook_id, str(s.finding_value or "")) for s in cond}
        removed = sorted(before_keys - cond_keys)
        strict_only = sorted(strict_keys ^ cond_keys)
        mine_removed = [k for k in removed if k[0].startswith(BROAD_PREFIX)
                        or k[0] in CHAIN_FORMATS or k[0] in {
                            "mongo-http-interface-exposed", "mailhog-web-ui-exposed",
                            "gitea-instance-public", "phpmyadmin-no-auth-dashboard",
                            "kubernetes-dashboard-anonymous-access",
                            "portainer-console-exposed",
                            "docker-registry-catalog-exposed",
                            "spring-actuator-heapdump-download",
                            "spring-actuator-env-exposure",
                            "exposed-python-settings-file",
                            "php-config-file-exposed",
                            "kubernetes-service-list-anonymous",
                            "ci-build-manifest-exposed"}]
        others = [k for k in removed if k not in mine_removed]
        print(f"== {name}: off {len(before)} | strict {len(strict)} | "
              f"conditional {len(cond)}")
        for pid, route in removed:
            print(f"   - conditional {pid:44} {route[:40]}")
        for pid, route in strict_only:
            print(f"   ! strict also drops {pid:40} {route[:36]}")
        report[name] = {
            "off": len(before), "strict": len(strict),
            "conditional": len(cond),
            "removed_conditional": [list(k) for k in removed],
            "strict_extra": [list(k) for k in strict_only],
        }
    total = sum(len(v["removed_conditional"]) for v in report.values())
    print(f"\nconditional removals: {total}")
    Path(__file__).with_name("exp_body_formats_required.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
