"""Decision 17.11: run the training lab through the REAL pipeline
(collectors, checks, playbook engine, tech confidence, budget signals),
score observed vs the frozen ground-truth table, and store/compare a
baseline.

Rules honoured here:
- thresholds are frozen in the table BEFORE measuring (digest pinned in
  training_baseline.json at first green run; changing expect/request_cap
  changes the digest and must be explained, never tuned silently);
- TP/FP/FN and precision/recall are reported WITH the table - rows with
  a zero denominator are "N/A", never a fake 100%;
- external binaries are declared skips, never silent passes;
- every fixture's request_cap is enforced against the lab request log.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

from unittest.mock import patch

from app import budget as budget_mod
from app import db, retest, runtime, services, tech_confidence
from app import checks
from app.collectors import graphql_detect, param_discovery, tech_fingerprint, waf_detect
from app.playbook_engine import load_playbooks, match_all, match_and_record

from lab_app.training_lab import CANARY_USERS, training_lab  # noqa: F401 (re-export)
from lab_app.training_lab import OAUTH_ALLOWED_REDIRECT

LAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = LAB_DIR.parents[1]
SHIPPED_PLAYBOOKS = REPO_ROOT / "playbooks"
TRUTH_PATH = LAB_DIR / "training_ground_truth.json"
BASELINE_PATH = LAB_DIR / "training_baseline.json"

MATCHER_EXPECTED_PROPOSAL = "graphql-introspection-exposure"
# Mirrors tests/test_phase16.py MATCH_CEILING.  The original 30s gate passed
# on an idle box (7.94s for this 10k run) but failed at 31.02s while the full
# 4388-test suite was running on the same 2-vCPU VM - load, not a matcher
# regression.  45s keeps ~5.7x headroom over the isolated measurement, so a
# real algorithmic regression still trips it, while full-suite load does not.
PERF_GATE_SECONDS = 45
BASELINE_VOLATILE_KEYS = ("elapsed_s",)


# ------------------------------------------------------------------ table
def load_truth(path: Path | None = None) -> dict:
    data = json.loads((path or TRUTH_PATH).read_text(encoding="utf-8"))
    ids = [f["id"] for f in data["fixtures"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate fixture ids in ground-truth table")
    return data


def thresholds_digest(truth: dict) -> str:
    """sha256 over fixtures[] only - the frozen run parameters."""
    canonical = json.dumps(truth["fixtures"], sort_keys=True,
                           separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ------------------------------------------------------------- run helpers
def _fetch(path_url: str) -> tuple[int, str]:
    try:
        with urllib.request.urlopen(path_url, timeout=10) as resp:
            return resp.status, resp.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(200_000).decode("utf-8", "replace")


def _persist_findings(project, scan_id: int, findings: list) -> None:
    for f in findings:
        hid = db.upsert_host(project.db_path, f.hostname, "127.0.0.1", scan_id)
        db.add_finding(project.db_path, scan_id, hid, None, f.category,
                       f.kind, f.value, f.raw_json)


def _run_under_scope(project, scan_id, call):
    # "127.0.0.1/32" (not "=127.0.0.1"): list_hostnames filters via
    # host_is_candidate, which only matches port-bearing "host:port"
    # strings against network rules.
    with runtime.run_context(project, scan_id, scope_lines=["127.0.0.1/32"]):
        return call()


def _finding_dict(project, hostname: str) -> dict:
    return {"hostname": hostname, "endpoint_path": "/",
            "category": "INFO", "kind": "endpoint",
            "value": f"{hostname}/", "raw_json": "{}"}


# ----------------------------------------------------------------- runners
def _r_check_session_fixation(ctx) -> dict:
    fixture, project, handle = ctx["fixture"], ctx["project"], ctx["handle"]
    inputs = {
        "url": f"http://{handle.host}{fixture['input']['path']}",
        "username": fixture["input"]["username"],
        "password": CANARY_USERS[fixture["input"]["username"]]["password"],
        "confirm": "on",
    }
    finding = _finding_dict(project, handle.host)
    result = _run_under_scope(project, ctx["scan_id"],
                              lambda: checks.check_session_fixation(
                                  finding, inputs, project))
    return {"verdict": result.verdict, "_evidence": result.evidence}


def _r_check_oauth_redirect(ctx) -> dict:
    fixture, project, handle = ctx["fixture"], ctx["project"], ctx["handle"]
    url = fixture["input"]["authorize_url"].replace("{host}", handle.host)
    finding = _finding_dict(project, handle.host)
    result = _run_under_scope(project, ctx["scan_id"],
                              lambda: checks.check_oauth_redirect(
                                  finding, {"url": url}, project))
    return {"verdict": result.verdict, "_evidence": result.evidence}


def _r_check_http_methods(ctx) -> dict:
    project, handle = ctx["project"], ctx["handle"]
    finding = _finding_dict(project, handle.host)
    result = _run_under_scope(project, ctx["scan_id"],
                              lambda: checks.check_http_methods_xst(
                                  finding, {}, project))
    return {"verdict": result.verdict, "_evidence": result.evidence}


def _r_auth_boundary(ctx) -> dict:
    fixture, handle = ctx["fixture"], ctx["handle"]
    bodies = {}
    for path in fixture["input"]["paths"]:
        _, body = _fetch(f"http://{handle.host}{path}")
        bodies[path] = body
    return {
        "login_page": retest.looks_like_login(bodies["/login"]),
        "oauthx_page": retest.looks_like_login(bodies["/oauthx"]),
        "login_help_page": retest.looks_like_login(bodies["/login-help"]),
        "string_oauthx": retest.looks_like_login("/oauthx"),
        "string_oauth_login": retest.looks_like_login("/oauth/login"),
    }


def _r_param_discovery_miner(ctx) -> dict:
    project, scan_id, handle = ctx["project"], ctx["scan_id"], ctx["handle"]
    fixture = ctx["fixture"]
    hid = db.upsert_host(project.db_path, handle.host, "127.0.0.1", scan_id)
    # The endpoint must carry its URL: a path-only row is stored as
    # `legacy-unresolved` and the collector deliberately skips those as
    # inventory notes, so the miner never saw /reflect (measured 2026-11-08:
    # params=[] with five probes against the host root).
    db.add_endpoint(project.db_path, hid, fixture["input"]["endpoint"], scan_id,
                    url=f"http://{handle.host}{fixture['input']['endpoint']}")
    with patch.object(param_discovery, "_arjun", return_value=None), \
            patch.object(param_discovery, "_param_names",
                         return_value=list(fixture["input"]["param_names"])):
        findings = _run_under_scope(project, scan_id,
                                    lambda: param_discovery.run(
                                        project, ctx["workdir"]))
    params = sorted({json.loads(f.raw_json)["param"] for f in findings})
    return {"params": params,
            "finding_kinds": sorted({f.kind for f in findings}),
            "_persist": findings}


def _r_graphql_detect(ctx) -> dict:
    project, scan_id = ctx["project"], ctx["scan_id"]
    findings = _run_under_scope(project, scan_id,
                                lambda: graphql_detect.run(
                                    project, ctx["workdir"]))
    return {"findings": len(findings),
            "kinds": sorted({f.kind for f in findings}),
            "value_targets_graphql": any("/graphql" in f.value
                                         for f in findings),
            "_persist": findings}


def _r_tech_fingerprint(ctx) -> dict:
    project, scan_id = ctx["project"], ctx["scan_id"]
    findings = _run_under_scope(project, scan_id,
                                lambda: tech_fingerprint.run(
                                    project, ctx["workdir"]))
    return {"tech_values": sorted({f.value for f in findings}),
            "_persist": findings}


def _r_waf_detect(ctx) -> dict:
    project, scan_id = ctx["project"], ctx["scan_id"]
    with patch.object(waf_detect, "_via_wafw00f", return_value=None):
        findings = _run_under_scope(project, scan_id,
                                    lambda: waf_detect.run(
                                        project, ctx["workdir"]))
    return {"waf_values": sorted({f.value for f in findings}),
            "_persist": findings}


def _r_budget_signals(ctx) -> dict:
    handle = ctx["handle"]
    out = {}
    for key, path in (("csrf_403", "/csrf"),
                      ("rate_limit_429", "/limited"),
                      ("waf_block", "/waf-blocked")):
        status, body = _fetch(f"http://{handle.host}{path}")
        out[key] = budget_mod.detect_signal(status, body)
    return out


def _r_matcher_suggestions(ctx) -> dict:
    project, scan_id = ctx["project"], ctx["scan_id"]
    suggestions = match_and_record(project, scan_id,
                                   playbooks_dir=SHIPPED_PLAYBOOKS)
    ids = [s.playbook_id for s in suggestions]
    forbidden = ctx["fixture"]["forbidden_suggestions"]
    return {
        "proposal_present": MATCHER_EXPECTED_PROPOSAL in ids,
        "forbidden_absent": not any(fid in ids for fid in forbidden),
        "reasons_present": all(bool(s.reason) for s in suggestions),
        "_suggested": sorted(ids),
    }


_EXCLUDE_CONTROL = """\
id: lab-exclude-probe
category: INFO
trigger:
  indicator: "a reflect param probe"
  context: "the request carries ?reflect=1"
technique: "training-lab control body"
"""

_EXCLUDE_TWIN = _EXCLUDE_CONTROL.replace(
    'technique: "training-lab control body"',
    'technique: "training-lab control body"\nexclude: ["reflect"]')


def _r_exclude(ctx) -> dict:
    project = ctx["project"]
    tmp = Path(ctx["workdir"]) / "exclude-lab"
    (tmp / "control").mkdir(parents=True, exist_ok=True)
    (tmp / "twin").mkdir(parents=True, exist_ok=True)
    (tmp / "control" / "lab-exclude-probe.yaml").write_text(
        _EXCLUDE_CONTROL, encoding="utf-8")
    (tmp / "twin" / "lab-exclude-probe.yaml").write_text(
        _EXCLUDE_TWIN, encoding="utf-8")
    finding = {
        "id": 9001, "hostname": "127.0.0.1", "kind": "discovered_param",
        "value": "127.0.0.1/reflect?reflect=1", "endpoint_path": "/reflect",
        "category": "INFO", "raw_json": "{}",
    }
    control = match_all(load_playbooks(tmp / "control"), [finding])
    twin = match_all(load_playbooks(tmp / "twin"), [finding])
    return {"excluded": sorted({s.playbook_id for s in twin}),
            "control": sorted({s.playbook_id for s in control})}


def _r_tech_conflict_pins(ctx) -> dict:
    project, scan_id = ctx["project"], ctx["scan_id"]
    case = ctx["fixture"]["input"]["case"]
    hid = db.upsert_host(project.db_path, "127.0.0.1", "127.0.0.1", scan_id)

    def add(svc, name, versions):
        db.add_tech(project.db_path, hid, name, versions, "banner-grab", svc)
        db.add_tech(project.db_path, hid, name, versions, "body-sign", svc)

    if case == "two_services":
        svc_mysql = services.ensure_service(project.db_path, hid,
                                            "http://127.0.0.1:3306")
        svc_mssql = services.ensure_service(project.db_path, hid,
                                            "https://127.0.0.1:1433")
        add(svc_mysql, "MySQL", "8.0")
        add(svc_mssql, "Microsoft SQL Server", "2019")
        finding = _finding_dict(project, "127.0.0.1")
        mysql_pin = tech_confidence.probe_family(
            "sqlmap-injection-probe", project.db_path, finding,
            "http://127.0.0.1:3306/s?id=1")
        mssql_pin = tech_confidence.probe_family(
            "sqlmap-injection-probe", project.db_path, finding,
            "https://127.0.0.1:1433/s?id=1")
        return {"mysql_pin": mysql_pin["args"], "mssql_pin": mssql_pin["args"]}
    svc = services.ensure_service(project.db_path, hid,
                                  "http://127.0.0.1:3306")
    add(svc, "MySQL", "8.0")
    add(svc, "Microsoft SQL Server", "2019")
    conflict = tech_confidence.probe_family(
        "sqlmap-injection-probe", project.db_path,
        _finding_dict(project, "127.0.0.1"), "http://127.0.0.1:3306/s?id=1")
    note = str(conflict.get("note", "")).lower()
    return {"conflict_mode": conflict["mode"], "conflict_args": conflict["args"],
            "conflict_note_ok": "conflict" in note and "generic" in note}


def _r_perf_10k(ctx) -> dict:
    playbooks = load_playbooks(SHIPPED_PLAYBOOKS)
    findings = [
        {"id": i, "hostname": f"h{i % 50}.lab.test", "kind": "discovered_param",
         "value": f"h{i % 50}.lab.test/x ? param{i}", "endpoint_path": "/x",
         "category": "INFO", "raw_json": "{}"}
        for i in range(10_000)
    ]
    started = time.monotonic()
    match_all(playbooks, findings)
    elapsed = time.monotonic() - started
    return {"under_gate": elapsed < PERF_GATE_SECONDS, "elapsed_s": round(elapsed, 2)}


def _r_crossref(ctx) -> dict:
    fixture = ctx["fixture"]
    paths = [REPO_ROOT / fixture["input"]["file"],
             REPO_ROOT / fixture["input"]["test"].split("::")[0]]
    return {"referenced": all(p.exists() for p in paths)}


RUNNERS = {
    "check-session-fixation": _r_check_session_fixation,
    "check-oauth-redirect": _r_check_oauth_redirect,
    "check-http-methods": _r_check_http_methods,
    "auth-boundary": _r_auth_boundary,
    "param-discovery-miner": _r_param_discovery_miner,
    "graphql-detect": _r_graphql_detect,
    "tech-fingerprint": _r_tech_fingerprint,
    "waf-detect": _r_waf_detect,
    "budget-signals": _r_budget_signals,
    "matcher-suggestions": _r_matcher_suggestions,
    "exclude": _r_exclude,
    "tech-conflict-pins": _r_tech_conflict_pins,
    "perf-10k": _r_perf_10k,
    "crossref": _r_crossref,
}


def run_fixture(ctx) -> dict:
    fixture = ctx["fixture"]
    if fixture.get("external"):
        return {"observed": {}, "requests": 0, "cap_ok": True,
                "external": True}
    handle = ctx.get("handle")
    before = handle.request_count if handle else 0
    observed = RUNNERS[fixture["runner"]](ctx)
    persist = observed.pop("_persist", None)
    if persist:
        _persist_findings(ctx["project"], ctx["scan_id"], persist)
    delta = (handle.request_count - before) if handle else 0
    return {"observed": observed, "requests": delta,
            "cap_ok": delta <= fixture["request_cap"], "external": False}


def run_all(truth: dict, projects: dict, scans: dict, handles: dict,
            workdir: Path) -> dict[str, dict]:
    """One project per lab mode: collectors on one mode must never see the
    other modes' hosts (a leaked host turns a negative control into a
    false positive)."""
    results: dict[str, dict] = {}
    for fixture in truth["fixtures"]:
        mode = fixture.get("mode", "none")
        ctx = {"fixture": fixture, "project": projects.get(mode),
               "scan_id": scans.get(mode), "workdir": Path(workdir),
               "handle": handles.get(mode)}
        results[fixture["id"]] = run_fixture(ctx)
    return results


# ----------------------------------------------------------------- scoring
def score(results: dict[str, dict], truth: dict) -> dict:
    rows = []
    tot_tp = tot_fp = tot_fn = 0
    for fixture in truth["fixtures"]:
        fid = fixture["id"]
        result = results.get(fid)
        if result is None:
            rows.append({"id": fid, "status": "MISSING", "tp": 0, "fp": 0,
                         "fn": 1, "precision": "N/A", "recall": "N/A",
                         "requests": 0, "cap_ok": False})
            tot_fn += 1
            continue
        if fixture.get("external"):
            rows.append({"id": fid, "status": "SKIPPED (declared external)",
                         "tp": 0, "fp": 0, "fn": 0,
                         "precision": "N/A", "recall": "N/A",
                         "requests": 0, "cap_ok": True})
            continue
        if fixture["runner"] == "crossref":
            rows.append({"id": fid, "status": "COVERED-ELSEWHERE",
                         "tp": 0, "fp": 0, "fn": 0,
                         "precision": "N/A", "recall": "N/A",
                         "requests": result["requests"],
                         "cap_ok": result["cap_ok"]})
            continue
        observed, expect = result["observed"], fixture["expect"]
        tp = fp = fn = 0
        for key, want in expect.items():
            got = observed.get(key)
            if isinstance(want, list):
                want_set = {str(x) for x in want}
                got_set = {str(x) for x in (got or [])}
                tp += len(want_set & got_set)
                fp += len(got_set - want_set)
                fn += len(want_set - got_set)
            else:
                if str(got) == str(want):
                    tp += 1
                else:
                    fp += 1
                    fn += 1
        precision = "N/A" if (tp + fp) == 0 else round(tp / (tp + fp), 3)
        recall = "N/A" if (tp + fn) == 0 else round(tp / (tp + fn), 3)
        rows.append({"id": fid, "status": "OK" if fn == 0 and fp == 0 else "MISMATCH",
                     "tp": tp, "fp": fp, "fn": fn,
                     "precision": precision, "recall": recall,
                     "requests": result["requests"], "cap_ok": result["cap_ok"]})
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn
    totals = {
        "tp": tot_tp, "fp": tot_fp, "fn": tot_fn,
        "precision": ("N/A" if (tot_tp + tot_fp) == 0
                      else round(tot_tp / (tot_tp + tot_fp), 3)),
        "recall": ("N/A" if (tot_tp + tot_fn) == 0
                   else round(tot_tp / (tot_tp + tot_fn), 3)),
        "skipped_external": [r["id"] for r in rows
                             if r["status"].startswith("SKIPPED")],
        "crossrefs": [r["id"] for r in rows
                      if r["status"] == "COVERED-ELSEWHERE"],
    }
    return {"rows": rows, "totals": totals}


# ---------------------------------------------------------------- baseline
def _flatten(observed: dict, prefix: str = "") -> dict:
    flat: dict[str, object] = {}
    for key, value in observed.items():
        if key.startswith("_"):
            continue
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, prefix=f"{name}."))
        else:
            flat[name] = value
    return flat


def _storable(flat: dict) -> dict:
    return {k: v for k, v in flat.items()
            if k not in BASELINE_VOLATILE_KEYS}


def write_baseline(path: Path, results: dict[str, dict], digest: str) -> None:
    payload = {
        "schema_version": 1,
        "thresholds_sha256": digest,
        "observed": {fid: _storable(_flatten(res["observed"]))
                     for fid, res in sorted(results.items())
                     if not res.get("external")},
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True),
                    encoding="utf-8")


def compare_baseline(baseline: dict, results: dict[str, dict],
                     digest: str) -> list[str]:
    diffs: list[str] = []
    if baseline.get("thresholds_sha256") != digest:
        diffs.append("THRESHOLDS CHANGED: fixtures[] digest differs from the "
                     "committed baseline - explain in the work log")
    observed = {fid: _storable(_flatten(res["observed"]))
                for fid, res in sorted(results.items())
                if not res.get("external")}
    for fid in sorted(set(baseline.get("observed", {})) | set(observed)):
        want = baseline.get("observed", {}).get(fid)
        got = observed.get(fid)
        if want != got:
            diffs.append(f"fixture {fid}: baseline={want} now={got}")
    return diffs


def format_table(scored: dict) -> str:
    lines = [f"{'fixture':44s} {'status':22s} TP FP FN precision recall reqs cap"]
    for row in scored["rows"]:
        lines.append(
            f"{row['id']:44s} {row['status']:22s} "
            f"{row['tp']:2d} {row['fp']:2d} {row['fn']:2d} "
            f"{str(row['precision']):>9s} {str(row['recall']):>6s} "
            f"{row['requests']:4d} {'ok' if row['cap_ok'] else 'EXCEEDED'}")
    totals = scored["totals"]
    lines.append(f"TOTALS tp={totals['tp']} fp={totals['fp']} fn={totals['fn']} "
                 f"precision={totals['precision']} recall={totals['recall']}")
    return "\n".join(lines)
