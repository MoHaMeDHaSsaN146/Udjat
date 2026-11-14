"""Field-by-field diagnosis of why the three draft playbooks return no verdict.

Read-only w.r.t. the engine: this script calls the shipped functions
(playbook_engine.match_score / match_and_record, checks.run_check) and prints
what each one decided, field by field. It changes no engine code.

    python labs/drafts/diagnose.py          # table + labs/drafts/diagnose.json

For every draft x fixture it records, in the order the product applies them:

  1. YAML fields as stored on disk (trigger, keywords, exclude, applies_to,
     category, tier) plus the file's sha256 — proof the repaired files are
     what the loader actually reads.
  2. Token arithmetic: indicator/context keywords, finding main tokens,
     raw_json tokens, matched sets, score, SUGGEST_THRESHOLD comparison.
  3. Suppression: _applies() kind check, _applies() tech check (the Phase 16
     fail-closed rule), _excluded().
  4. Suggestion stage through the production path (match_and_record).
  5. Execution stage: is_automated, INPUT_SPECS fields, the consent gate,
     run_check under a permissive scope and under the port-pinned scope.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))
import servers  # noqa: E402  (labs/drafts/servers.py)
from app import checks, db, playbook_engine as pe, runtime, scope  # noqa: E402
from app.models import Project  # noqa: E402

HERE = Path(__file__).resolve().parent
GROUND_TRUTH = HERE / "ground_truth.json"
SCOPE_FILE = HERE / "lab.scope"
OUT = HERE / "diagnose.json"
PERMISSIVE_DIR = ROOT / "projects" / "drafts-diag"
STRICT_DIR = ROOT / "projects" / "drafts-diag-strict"
DRAFTS = {
    "cache": "lab-web-cache-poisoning-with-an-unkeyed-header",
    "csrf": "csrf-detection-methodology-state-changing-endpoint-with-no-a",
    "reset": "host-header-password-reset-poisoning",
}


def _fresh(name: str, lines: list[str]) -> Project:
    d = PERMISSIVE_DIR if name == "drafts-diag" else STRICT_DIR
    if d.exists():
        assert d.name in ("drafts-diag", "drafts-diag-strict")
        shutil.rmtree(d)
    d.mkdir(parents=True)
    project = Project(name, "127.0.0.1", d, d / "project.db", d / ".scope")
    db.init_project_db(project.db_path)
    scope.write_scope(d, lines)
    return project


def _yaml_state(playbook) -> dict:
    path = None
    for candidate in (ROOT / "playbooks_drafts", ROOT / "playbooks"):
        p = candidate / f"{playbook.id}.yaml"
        if p.exists():
            path = p
            break
    return {
        "file": str(path.relative_to(ROOT)) if path else None,
        "sha256": (hashlib.sha256(path.read_bytes()).hexdigest()[:16]
                   if path else None),
        "category": playbook.category,
        "tier": playbook.tier,
        "requires_second_confirmation": playbook.requires_second_confirmation,
        "trigger_indicator": playbook.trigger.indicator,
        "trigger_context": playbook.trigger.context,
        "keywords": list(playbook.keywords),
        "exclude": list(playbook.exclude),
        "applies_to": (playbook.applies_to.model_dump()
                       if playbook.applies_to else None),
        "verification": bool(playbook.verification),
    }


def _score_detail(playbook, finding: dict) -> dict:
    ind_kws = pe.keywords_of(playbook.trigger.indicator)
    for tok in playbook.keywords:
        if tok not in ind_kws:
            ind_kws.append(tok)
    ctx_kws = pe.keywords_of(playbook.trigger.context)
    main = pe._main_tokens(finding)
    raw = set(pe._TOKEN_RE.findall(str(finding.get("raw_json") or "").lower()))
    matched_ind = [k for k in ind_kws if k in main]
    matched_ctx = [k for k in ctx_kws if k in main]
    matched_ind_json = [k for k in ind_kws if k not in main and k in raw]
    denom = len(ind_kws) + 0.5 * len(ctx_kws)
    score, matched = pe.match_score(playbook, finding)
    return {
        "indicator_keywords": ind_kws,
        "context_keywords": ctx_kws,
        "finding_main_tokens": sorted(main),
        "finding_raw_json_tokens": sorted(raw),
        "matched_indicator_main": matched_ind,
        "matched_context_main": matched_ctx,
        "matched_indicator_raw_json": matched_ind_json,
        "denominator": denom,
        "score": round(score, 4),
        "threshold": pe.SUGGEST_THRESHOLD,
        "passes_threshold": score >= pe.SUGGEST_THRESHOLD,
        "matched_reason": matched,
    }


def _suppression(playbook, finding: dict) -> dict:
    kind = str(finding.get("kind", ""))
    main = pe._main_tokens(finding)
    applies_kind = (playbook.applies_to.kind if playbook.applies_to else None)
    applies_tech = (playbook.applies_to.tech if playbook.applies_to else None)
    return {
        "applies_to_present": playbook.applies_to is not None,
        "kind_gate": ("no applies_to" if not applies_kind
                      else "kind in applies_to" if kind.lower() in
                      [str(k).lower() for k in applies_kind] else "kind NOT listed"),
        "tech_gate": ("no applies_to" if not applies_tech
                      else "tech empty -> fail-closed refusal"),
        "applies": pe._applies(playbook, kind, None),
        "excluded_by": pe._excluded(playbook, main),
    }


def _execution(playbook, finding: dict) -> dict:
    pid = playbook.id
    fields = [f.name for f in checks.needs_input(pid)]
    out = {
        "is_automated": checks.is_automated(pid),
        "input_specs_fields": fields,
        "needs_second_confirmation": checks.needs_second_confirmation(pid),
        "attention_ladder": [],
    }
    return out


def _run(project, mid: int, pid: str, finding: dict, inputs: dict) -> dict:
    result = checks.run_check(project, mid, pid, finding, inputs, "diagnose")
    return {"inputs": sorted(inputs), "verdict": result.verdict,
            "summary": result.summary}


def main() -> int:
    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    port_lines = [line for line in SCOPE_FILE.read_text(encoding="utf-8").splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
    permissive_lines = ["127.0.0.1", f"!{truth['targets']['canary']}"]
    playbooks = {pb.id: pb for pb in pe.load_playbooks()}
    missing = [pid for pid in DRAFTS.values() if pid not in playbooks]
    if missing:
        raise SystemExit(f"drafts did not load: {missing}")
    servers.start_all()
    import time
    time.sleep(0.3)
    servers.reset_counts()

    # ---- stage 1: the production suggestion path (match_and_record)
    project = _fresh("drafts-diag", permissive_lines)
    sid = db.create_scan(project.db_path)
    rows = []
    with runtime.run_context(project):
        for fixture in truth["fixtures"]:
            spec = fixture["probe_finding"]
            hid = db.upsert_host(project.db_path, "127.0.0.1", "127.0.0.1", sid)
            fid = db.add_finding(project.db_path, sid, hid, None, spec["category"],
                                 spec["kind"], spec["value"],
                                 json.dumps({"endpoint_path": spec.get("endpoint_path", "/")}))
            rows.append((fixture, fid))
        suggestions = pe.match_and_record(project, sid)
        by_finding: dict[int, set[str]] = {}
        for s in suggestions:
            by_finding.setdefault(s.finding_id, set()).add(s.playbook_id)

    # ---- stage 2: per-draft, per-fixture field diagnosis
    diagnosis = []
    strict = _fresh("drafts-diag-strict", port_lines)
    for fixture, fid in rows:
        spec = fixture["probe_finding"]
        finding = {"id": fid, "scan_id": sid, "hostname": spec["hostname"],
                   "category": spec["category"], "kind": spec["kind"],
                   "value": spec["value"],
                   "endpoint_path": spec.get("endpoint_path", "/"),
                   "raw_json": "{}", "tech_stack": None}
        entry = {"fixture": fixture["id"], "expected": fixture["expect"],
                 "playbook": fixture["playbook"],
                 "finding": finding,
                 "suggested_in_production_path": fixture["playbook"] in by_finding.get(fid, set()),
                 "suggested_ids_production": sorted(by_finding.get(fid, set())),
                 "score": _score_detail(playbooks[fixture["playbook"]], finding),
                 "suppression": _suppression(playbooks[fixture["playbook"]], finding),
                 "yaml": _yaml_state(playbooks[fixture["playbook"]]),
                 "execution": _execution(playbooks[fixture["playbook"]], finding),
                 "run_permissive": [],
                 "run_strict": []}
        # execution ladder on the permissive project
        mid = db.add_match(project.db_path, fid, fixture["playbook"], "suggested")
        with patch("app.budget.store_path", return_value=PERMISSIVE_DIR / "b.sqlite3"), \
                runtime.run_context(project):
            entry["run_permissive"].append(_run(project, mid, fixture["playbook"], finding, {}))
            entry["run_permissive"].append(
                _run(project, mid, fixture["playbook"], finding, {"confirm": "on"}))
        # same call under the port-pinned scope
        ssid = db.create_scan(strict.db_path)
        shid = db.upsert_host(strict.db_path, "127.0.0.1", "127.0.0.1", ssid)
        sfid = db.add_finding(strict.db_path, ssid, shid, None,
                              spec["category"], spec["kind"], spec["value"], "{}")
        smid = db.add_match(strict.db_path, sfid, fixture["playbook"], "suggested")
        with patch("app.budget.store_path", return_value=STRICT_DIR / "b.sqlite3"), \
                runtime.run_context(strict):
            entry["run_strict"].append(_run(strict, smid, fixture["playbook"], finding, {}))
        entry["failure_stage"] = _stage(entry)
        diagnosis.append(entry)

    requests_during_runs = servers.count_snapshot()
    payload = {"threshold": pe.SUGGEST_THRESHOLD, "rows": diagnosis,
               "lab_requests_during_engine_runs": requests_during_runs}
    OUT.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    # ---- print
    print(f"{'fixture':32} {'sugg':5} {'score':6} {'stage':22} verdict(permissive) / (strict)")
    for e in diagnosis:
        v1 = e["run_permissive"][0]["verdict"]
        v2 = e["run_strict"][0]["verdict"]
        print(f"{e['fixture']:32} {str(e['suggested_in_production_path']):5} "
              f"{e['score']['score']:<6} {e['failure_stage']:22} {v1} / {v2}")
    print()
    for e in diagnosis:
        print(f"--- {e['fixture']} ({e['playbook']})")
        s = e["score"]
        print(f"    indicator kws : {s['indicator_keywords']}")
        print(f"    matched       : {s['matched_indicator_main']} "
              f"score={s['score']} threshold={s['threshold']} pass={s['passes_threshold']}")
        print(f"    suppression   : applies_to={e['suppression']['applies_to_present']} "
              f"applies={e['suppression']['applies']} "
              f"excluded_by={e['suppression']['excluded_by']}")
        print(f"    execution     : automated={e['execution']['is_automated']} "
              f"fields={e['execution']['input_specs_fields']} "
              f"confirm2={e['execution']['needs_second_confirmation']}")
        for r in e["run_permissive"]:
            print(f"      permissive {r['inputs']} -> {r['verdict']}: {r['summary'][:90]}")
        for r in e["run_strict"]:
            print(f"      strict     {r['inputs']} -> {r['verdict']}: {r['summary'][:90]}")
    print(f"\n[*] lab requests during every run_check call: "
          f"{requests_during_runs or '{} (none — every call stopped before network)'}")
    print(f"[*] wrote {OUT.relative_to(ROOT)}")
    return 0


def _stage(entry: dict) -> str:
    if not entry["suggested_in_production_path"]:
        if not entry["score"]["passes_threshold"]:
            return "S1 matching (score)"
        if not entry["suppression"]["applies"]:
            return "S1 matching (suppression)"
        return "S1 matching (other)"
    first = entry["run_permissive"][0]
    if "scope refusal" in first["summary"]:
        return "S2 scope"
    if "second confirmation" in first["summary"]:
        second = entry["run_permissive"][1]["summary"]
        if "no automated check" in second:
            return "S3 consent -> S4 engine gap"
        return "S3 consent"
    if "no automated check" in first["summary"]:
        return "S4 engine gap"
    return f"S5 ran ({first['verdict']})"


if __name__ == "__main__":
    raise SystemExit(main())
