"""Run the real Udjat paths against the six draft labs and score the result.

Nothing here modifies the tool. It uses the same entry points the dashboard
uses — playbook_engine.match_all for suggestions, then checks.run_check for an
approval-gated execution (scope refusal, input whitelist, consent gate, audit
all live inside run_check) — against a disposable project under projects/.

    python labs/drafts/run_matrix.py            # measure + print, write results.json

Two different questions are scored, and they are never merged:

  ENGINE  what the shipped tool actually returns for each target today.
          TP = confirmed on a vulnerable lab; TN = not_found on a patched
          twin; FN = anything else on a vulnerable lab; FP = confirmed on a
          patched twin. "error"/no-suggestion is reported as FN(error) — a
          coverage miss, not a detection decision.

  ORACLE  whether the draft's OWN verification block, implemented literally
          against the lab (labs/oracle_* below, ~40 lines each, not the
          engine), separates vulnerable from patched. This answers "is the
          draft worth implementing in the engine?" without touching it.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

os.environ.setdefault("UDJAT_DISABLE_SCHEDULER", "1")

import servers  # noqa: E402  (labs/drafts/servers.py)
from app import checks, db, playbook_engine, runtime, scope  # noqa: E402
from app.models import Project  # noqa: E402

HERE = Path(__file__).resolve().parent
GROUND_TRUTH = HERE / "ground_truth.json"
SCOPE_FILE = HERE / "lab.scope"
RESULTS = HERE / "results.json"
PROJECT_DIR = ROOT / "projects" / "drafts-lab"
LOOPBACK_DIR = ROOT / "projects" / "drafts-lab-loopback"
CANARY = servers.LAB_CANARY_LINK
DRAFT_IDS = None  # filled from ground truth
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(url: str, headers: dict | None = None) -> tuple[int, str]:
    req = urllib.request.Request(url)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        resp = OPENER.open(req, timeout=5)
        return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _post(url: str, form: dict, headers: dict | None = None) -> tuple[int, str, dict]:
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(form).encode(), method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        resp = OPENER.open(req, timeout=5)
        return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), dict(exc.headers)


# ---------------------------------------------------------------- oracle
# Literal implementations of each draft's verification block. Not the engine.
def oracle_cache(url: str) -> dict:
    # Distinct cache-busters: a baseline that shares the probe's key would
    # itself populate the cache and mask the poisoning (draft step 2).
    _, baseline = _get(url + "/?cb=oracle-baseline")
    _, injected = _get(url + "/?cb=oracle-inject", {servers.CANDIDATE_HEADERS[0]: CANARY})
    _, replay = _get(url + "/?cb=oracle-inject")
    needle = f"http://{CANARY}/resources/js/"
    confirmed = (needle in injected and needle in replay and needle not in baseline)
    return {"verdict": "confirmed" if confirmed else "not_found",
            "detail": {"injected": needle in injected,
                       "survives_without_header": needle in replay,
                       "baseline_clean": needle not in baseline}}


def oracle_csrf(url: str) -> dict:
    status, _, headers = _post(url + "/login", {"u": "lab-user"})
    cookie = (headers.get("Set-Cookie") or "").split(";")[0]
    _, account = _get(url + "/account", {"Cookie": cookie})
    token_required = 'name="csrf_token"' in account
    samesite_strict = "samesite=strict" in (headers.get("Set-Cookie") or "").lower()
    code, _, _ = _post(url + "/account/email", {"email": "oracle@lab.invalid"},
                       {"Cookie": cookie})
    _, after = _get(url + "/account", {"Cookie": cookie})
    committed = "oracle@lab.invalid" in after
    confirmed = (not token_required) and (not samesite_strict) and committed
    return {"verdict": "confirmed" if confirmed else "not_found",
            "detail": {"token_required": token_required,
                       "samesite_strict": samesite_strict,
                       "tokenless_post_status": code,
                       "side_effect_observed": committed}}


def oracle_reset(url: str) -> dict:
    port = urllib.parse.urlsplit(url).port
    _post(url + "/forgot-password", {"username": "lab-user"}, {"Host": CANARY})
    _, mailbox = _get(url + "/mailbox")   # read the delivered mail, never the link
    poisoned = f"http://{CANARY}/reset" in mailbox
    canonical = f"http://{servers.HOST}:{port}/reset" in mailbox
    return {"verdict": "confirmed" if poisoned else "not_found",
            "detail": {"poisoned_link_in_mailbox": poisoned,
                       "canonical_only": canonical and not poisoned}}


ORACLES = {"cache": oracle_cache, "csrf": oracle_csrf, "reset": oracle_reset}


# ---------------------------------------------------------------- engine
def _fresh_project(name: str, lines: list[str]) -> Project:
    target = PROJECT_DIR if name == "drafts-lab" else LOOPBACK_DIR
    if target.exists():
        assert target.name in ("drafts-lab", "drafts-lab-loopback")
        shutil.rmtree(target)
    target.mkdir(parents=True)
    project = Project(name, "127.0.0.1", target,
                      target / "project.db", target / ".scope")
    db.init_project_db(project.db_path)
    scope.write_scope(target, lines)
    return project


def _finding_row(project: Project, fixture: dict) -> dict:
    sid = db.create_scan(project.db_path)
    hid = db.upsert_host(project.db_path, "127.0.0.1", "127.0.0.1", sid)
    spec = fixture["probe_finding"]
    fid = db.add_finding(project.db_path, sid, hid, None, spec["category"],
                         spec["kind"], spec["value"],
                         json.dumps({"endpoint_path": spec.get("endpoint_path", "/")}))
    return {"id": fid, "scan_id": sid, "hostname": spec["hostname"],
            "category": spec["category"], "kind": spec["kind"],
            "value": spec["value"], "endpoint_path": spec.get("endpoint_path", "/"),
            "raw_json": "{}"}


def _engine_row(project: Project, fixture: dict, playbooks: list) -> dict:
    finding = _finding_row(project, fixture)
    suggestions = playbook_engine.match_all(playbooks, [finding], tech_map={})
    suggested = {s.playbook_id: s for s in suggestions}
    row = {
        "fixture": fixture["id"],
        "target": fixture["target"],
        "expected": fixture["expect"],
        "automated": checks.is_automated(fixture["playbook"]),
        "suggested": fixture["playbook"] in suggested,
        "suggested_ids": sorted(suggested),
        "leaked_suggestions": sorted(set(suggested) & set(fixture["forbidden_suggestions"])),
        "verdict": None,
        "summary": None,
        "attempts": [],
    }
    if not row["suggested"]:
        row["summary"] = "not suggested — nothing for the operator to approve"
        row["verdict"] = "no_suggestion"
        return row

    mid = db.add_match(project.db_path, finding["id"], fixture["playbook"], "suggested")
    # The operator cannot supply a confirm checkbox that INPUT_SPECS never
    # renders, so record both the bare attempt and the one with `confirm`.
    for label, inputs in (("bare", {}), ("with_confirm", {"confirm": "on"})):
        result = checks.run_check(project, mid, fixture["playbook"], finding,
                                  inputs, "drafts-lab")
        row["attempts"].append({"inputs": sorted(inputs), "verdict": result.verdict,
                                "summary": result.summary})
        if result.verdict != "error" or "second confirmation" not in result.summary:
            break
    row["verdict"] = row["attempts"][-1]["verdict"]
    row["summary"] = row["attempts"][-1]["summary"]
    return row


def _scope_probe(truth: dict, lines: list[str]) -> dict:
    """Same run_check call, but with a port-pinned .scope.

    Records whether the scope layer alone blocks the run — and why — before
    any lab verdict exists. Leaves projects/drafts-lab/.scope as the requested
    6-host file so the artifact stays inspectable after the run.
    """
    project = _fresh_project("drafts-lab", lines)
    out = {}
    with patch("app.budget.store_path", return_value=PROJECT_DIR / "budget.sqlite3"), \
            runtime.run_context(project):
        for fixture in truth["fixtures"]:
            finding = _finding_row(project, fixture)
            mid = db.add_match(project.db_path, finding["id"], fixture["playbook"], "suggested")
            result = checks.run_check(project, mid, fixture["playbook"], finding, {}, "drafts-lab")
            out[fixture["id"]] = f"{result.verdict}: {result.summary[:110]}"
    return out


def _classify(row: dict) -> str:
    expected_vulnerable = row["expected"]["vulnerable"]
    verdict = row["verdict"]
    if verdict in ("error", "no_suggestion"):
        return "FN(error)" if expected_vulnerable else "UNTESTED"
    if verdict == "confirmed":
        return "TP" if expected_vulnerable else "FP"
    if verdict == "not_found":
        return "TN" if not expected_vulnerable else "FN"
    return "FN(inconclusive)" if expected_vulnerable else "UNTESTED"


def main() -> int:
    truth = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    playbooks = playbook_engine.load_playbooks()
    servers.start_all()
    import time
    time.sleep(0.3)
    behavior = servers.probe()

    twins_ok = (
        behavior["cache-vuln"]["reflection_survives_without_header"]
        and not behavior["cache-patched"]["reflection_survives_without_header"]
        and behavior["csrf-vuln"]["no_token_no_origin_committed"]
        and not behavior["csrf-patched"]["no_token_no_origin_committed"]
        and behavior["reset-vuln"]["poisoned_link_in_mailbox"]
        and not behavior["reset-patched"]["poisoned_link_in_mailbox"]
    )
    if not twins_ok:
        raise SystemExit("lab twins do not discriminate — fix the labs before measuring")

    # Scope shape A: the canonical 6-host file, one URL rule per lab port.
    port_lines = [line for line in SCOPE_FILE.read_text(encoding="utf-8").splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
    # Scope shape B: all loopback services, with the canary explicitly denied.
    loopback_lines = ["127.0.0.1", f"!{truth['targets']['canary']}"]

    scope_probe = _scope_probe(truth, port_lines)

    project = _fresh_project("drafts-lab-loopback", loopback_lines)
    rows = []
    with patch("app.budget.store_path", return_value=PROJECT_DIR / "budget.sqlite3"), \
            runtime.run_context(project):
        for fixture in truth["fixtures"]:
            row = _engine_row(project, fixture, playbooks)
            row["oracle"] = ORACLES[fixture["technique"]](fixture["target"])
            row["oracle"]["matches_expected"] = (
                row["oracle"]["verdict"] == fixture["expect"]["verdict"])
            row["classification"] = _classify(row)
            rows.append(row)

    if servers.CANARY_HITS:
        raise SystemExit(
            "canary was contacted — a lab run must never follow a poisoned link: "
            + repr(servers.CANARY_HITS))

    summary = {
        "canary_hits": 0,
        "engine": {k: sum(r["classification"].startswith(k) for r in rows)
                   for k in ("TP", "TN", "FP", "FN", "UNTESTED")},
        "oracle": {
            "matches_expected": sum(r["oracle"]["matches_expected"] for r in rows),
            "total": len(rows),
        },
        "leaked_suggestions": sum(len(r["leaked_suggestions"]) for r in rows),
    }
    payload = {"scope_file": str(SCOPE_FILE.relative_to(ROOT)),
               "ground_truth": str(GROUND_TRUTH.relative_to(ROOT)),
               "lab_behavior": behavior, "rows": rows, "summary": summary,
               "scope_probe": scope_probe}
    RESULTS.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    print(f"{'fixture':34} {'expected':10} {'suggested':9} {'engine':20} {'oracle':10} class")
    for row in rows:
        print(f"{row['fixture']:34} {row['expected']['verdict']:10} "
              f"{str(row['suggested']):9} {str(row['verdict']):20} "
              f"{row['oracle']['verdict']:10} {row['classification']}")
    print()
    print(f"canary hits (must be 0): {summary['canary_hits']}")
    print(f"engine summary : {summary['engine']}")
    print(f"oracle summary : {summary['oracle']}")
    print(f"leaked suggestions (forbidden playbooks suggested anyway): {summary['leaked_suggestions']}")
    print("scope shape A (url-per-port rules):")
    for name, verdict in scope_probe.items():
        print(f"    {name:34} {verdict}")
    print(f"[*] wrote {RESULTS.relative_to(ROOT)}")
    for row in rows:
        if row["attempts"]:
            for attempt in row["attempts"]:
                print(f"    {row['fixture']} inputs={attempt['inputs']} -> "
                      f"{attempt['verdict']}: {attempt['summary']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
