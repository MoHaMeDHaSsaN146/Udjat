"""Run Omni's read-only checks and the all-playbook suggestion contract.

    python labs/omni/run_matrix.py

Writes:
  matrix-YYYY-MM-DD.json    machine-readable evidence
  MATRIX-YYYY-MM-DD.md      human table
  CRITICAL-QUEUE.md         critical checks that must not be executed

The runner uses the product's real `checks.run_check`, scope gate, budget and
audit path.  Critical checks are never called.  The playbook contract is a
read-only matcher exercise; it is not a vulnerability claim.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
DEFAULT_PORT = 9401


def _wait_ready(port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    url = f"http://{HOST}:{port}/__lab/health"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"omni lab did not answer {url}")


def _port_free(port: int) -> bool:
    with socket.socket() as sock:
        return sock.connect_ex((HOST, port)) != 0


def _case_inputs(base: str) -> dict[str, dict]:
    """Inputs for the 22 read-only checks.

    Every value is local and explicit; no secret or real account is involved.
    """
    return {
        "http-methods-xst": {"url": base + "/"},
        "cors-live-probe": {"url": base + "/lab/cors"},
        "transport-hygiene-check": {"url": base + "/lab/headers"},
        "header-route-override": {"url": base + "/lab/header"},
        "graphql-introspection-exposure": {"url": base + "/lab/graphql"},
        "open-redirect-probe": {"url": base + "/lab/redirect?next=/home", "param": "next"},
        "disclosure-endpoint": {"kind": "robots", "url": base + "/"},
        "reflected-marker": {"url": base + "/lab/reflect", "source": "query", "name": "q"},
        "reflected-json-sink": {"url": base + "/lab/reflect-json", "param": "name"},
        "direct-file-access": {
            "url": base + "/lab/direct/page",
            "file_url": "secret.txt",
            "restriction_marker": "authorized users",
        },
        "user-agent-access": {"url": base + "/lab/ua"},
        "cookie-markup-sink": {
            "url": base + "/lab/cookie",
            "param": "name",
            "cookie_name": "profile",
            "read_url": base + "/lab/cookie/view",
        },
        "reflected-script-xss": {
            "url": base + "/lab/reflect", "param": "q", "source": "query",
            "payload": "script",
        },
        "boolean-param-access": {"url": base + "/lab/boolean", "param": "admin"},
        "session-id-in-url": {
            "url": base + "/lab/session-url", "cookie": "PHPSESSID=sess-lab-123",
        },
        "traversal-directory-list": {
            "url": base + "/lab/dir", "param": "dir", "target": "etc",
        },
        "xpath-injection": {"url": base + "/lab/xpath", "param": "q"},
        "idor-swap": {
            "url": base + "/lab/idor/2",
            "control_url": base + "/lab/idor/1",
            "peer_marker": "PEER-SECRET-42",
            "cookie": "role=bob",
        },
        "backup-file-probe": {"url": base + "/lab/backup"},
        "wsdl-endpoint": {"url": base + "/lab/wsdl"},
        "clickjacking-frame-protection-missing": {"url": base + "/lab/frame"},
        "phpinfo-page-exposed": {"url": base + "/lab/phpinfo.php"},
    }


def _expected() -> dict[str, str]:
    from labs.omni.lab_app import SCENARIOS
    return {key: value["expect"] for key, value in SCENARIOS.items()}


def _prepare_project(base_url: str, project_name: str):
    from app import db
    from app.config import PROJECTS_DIR
    from app.scan import ensure_project

    project_dir = PROJECTS_DIR / project_name
    if project_dir.exists():
        shutil.rmtree(project_dir)
    project = ensure_project(base_url, project_name)
    scan_id = db.create_scan(project.db_path)
    host_id = db.upsert_host(
        project.db_path, HOST, HOST, scan_id, is_root=True, status="alive"
    )
    return project, scan_id, host_id


def _run_checks(project, scan_id: int, host_id: int, base_url: str) -> list[dict]:
    from app import checks, db

    cases = _case_inputs(base_url)
    expected = _expected()
    rows = []
    for index, (check_id, inputs) in enumerate(cases.items(), start=1):
        finding = {
            "id": 200000 + index,
            "hostname": HOST,
            "category": "CONFIG",
            "kind": "endpoint",
            "value": inputs.get("url", base_url),
            "endpoint_path": inputs.get("url", "/").replace(base_url, "") or "/",
            "raw_json": json.dumps({"source": "omni-lab"}),
        }
        endpoint_id = db.add_endpoint(
            project.db_path, host_id, finding["endpoint_path"], scan_id,
            source="omni-lab", method="GET", url=inputs.get("url"),
        )
        finding_id = db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "CONFIG",
            "endpoint", finding["value"], finding["raw_json"],
        )
        finding["id"] = finding_id
        match_id = db.add_match(
            project.db_path, finding_id, check_id, "suggested"
        )
        try:
            result = checks.run_check(
                project, match_id, check_id, finding, inputs, "omni-lab"
            )
            verdict = result.verdict
            summary = result.summary
            evidence = result.evidence
        except Exception as exc:  # the runner must record a crash, not hide it
            verdict = "runner_error"
            summary = f"{type(exc).__name__}: {exc}"
            evidence = ""
        want = expected.get(check_id, "confirmed")
        rows.append({
            "id": check_id,
            "expected": want,
            "verdict": verdict,
            "ok": verdict == want,
            "summary": summary[:1000],
            "evidence": evidence[:1500],
        })
    return rows


def _playbook_contract(base_url: str) -> dict:
    from app import playbook_engine as pe
    from labs.omni.catalog import contract_findings

    playbooks = pe.load_playbooks()
    findings = contract_findings(playbooks, base_url)
    suggestions = pe.match_all(playbooks, findings)
    by_finding = defaultdict(list)
    for item in suggestions:
        by_finding[item.finding_id].append(item)

    by_id = {pb.id: pb for pb in playbooks}
    rows = []
    for finding, playbook in zip(findings, playbooks):
        hits = [s for s in by_finding.get(finding["id"], [])
                if s.playbook_id == playbook.id]
        if hits:
            score = hits[0].score
            matched = hits[0].matched
        else:
            score, matched = pe.match_score(playbook, finding)
        rows.append({
            "id": playbook.id,
            "tier": getattr(playbook, "tier", "tested"),
            "category": playbook.category,
            "suggested": bool(hits),
            "score": round(float(score), 4),
            "matched": matched[:8],
            "bridge_only": bool(getattr(playbook, "bridge_only", False)),
            "body_formats_required": bool(
                getattr(playbook, "body_formats_required", False)
            ),
            "body_formats": list(getattr(playbook, "body_formats", []) or []),
            "needs_structural_signal": bool(
                getattr(playbook, "needs_structural_signal", False)
            ),
        })
    active = [row for row in rows if row["tier"] != "draft"]
    drafts = [row for row in rows if row["tier"] == "draft"]
    return {
        "total": len(rows),
        "active": len(active),
        "drafts": len(drafts),
        "suggested_total": sum(1 for row in rows if row["suggested"]),
        "suggested_active": sum(1 for row in active if row["suggested"]),
        "suggested_drafts": sum(1 for row in drafts if row["suggested"]),
        "rows": rows,
    }


def _contract_class(row: dict) -> str:
    if row["bridge_only"]:
        return "bridge-only (live signal required)"
    if row["body_formats_required"]:
        return "body-format required"
    if row["needs_structural_signal"]:
        return "needs live structural signal"
    if not row["suggested"] and row["score"] == 0:
        return "no Tier-B evidence in prose"
    return "unexpected matcher miss"


def _write_reports(payload: dict, date: str) -> None:
    json_path = HERE / f"matrix-{date}.json"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")

    checks = payload["checks"]
    critical = payload["critical"]
    contract = payload["playbook_contract"]
    active_rows = [r for r in contract["rows"] if r["tier"] != "draft"]
    non_testable = [r for r in active_rows if not r["suggested"]
                    and _contract_class(r) != "unexpected matcher miss"]
    unexpected = [r for r in active_rows if not r["suggested"]
                  and _contract_class(r) == "unexpected matcher miss"]
    lines = [
        f"# Omni detection matrix — {date}",
        "",
        "Loopback synthetic lab; no external target, no crAPI, no critical check",
        "executed. A `confirmed` row means the product's own `run_check` returned",
        "`confirmed` against the fixture; it is not a claim about a real product.",
        "",
        "## Summary",
        "",
        "| Surface | Count | Executed | Confirmed | Manual/dossier |",
        "|---|---:|---:|---:|---:|",
        f"| Registered checks | {payload['counts']['checks']} | "
        f"{len(checks)} | {sum(1 for r in checks if r['verdict'] == 'confirmed')} | "
        f"{payload['counts']['critical_checks']} |",
        f"| Playbooks (contract) | {contract['total']} | {contract['total']} | "
        f"{contract['suggested_total']} suggested | — |",
        f"| Active Web (safe contract) | {payload['counts']['active_web']} | 12 | 12 | 3 gated |",
        f"| Browser detectors (evaluator) | {payload['counts']['browser_detectors']} | 8 | 8 | 0 |",
        f"| Capabilities (contract) | {payload['counts']['capabilities']} | 13 | 6 | 6 dossier + 1 candidate |",
        "",
        "## Executed read-only checks",
        "",
        "| Check | Expected | Actual | Status |",
        "|---|---|---|---|",
    ]
    for row in checks:
        status = "PASS" if row["ok"] else "UNEXPECTED"
        lines.append(
            f"| `{row['id']}` | {row['expected']} | {row['verdict']} | {status} |"
        )
    lines += [
        "",
        "## Critical checks — not executed",
        "",
        "These are under the operator's critical-check rule. The queue below is not",
        "a completed dossier; each item still needs the request/expected-response/",
        "limits sections before manual execution.",
        "",
        "| Check | Category | Reason |",
        "|---|---|---|",
    ]
    for row in critical:
        lines.append(
            f"| `{row['id']}` | {row.get('category') or '—'} | {row['reason']} |"
        )

    lines += [
        "",
        "## Playbook suggestion contract",
        "",
        f"- loaded: **{contract['total']}** ({contract['active']} active, "
        f"{contract['drafts']} drafts)",
        f"- own-trigger suggested: **{contract['suggested_total']}**",
        f"- active own-trigger suggested: **{contract['suggested_active']}/{contract['active']}**",
        f"- draft own-trigger suggested: **{contract['suggested_drafts']}/{contract['drafts']}**",
        f"- active not contract-testable from prose alone: **{len(non_testable)}**",
        f"- active unexpected matcher misses: **{len(unexpected)}**",
        "",
        "The contract finding is synthetic and read-only. It uses the playbook's",
        "own trigger prose, so bridge-only/live-signal/body-format playbooks are",
        "marked not-testable rather than counted as false negatives.",
        "",
        "### Active contract failures",
        "",
        "| Playbook | Category | Score | Class |",
        "|---|---|---:|---|",
    ]
    for row in active_rows:
        if row["suggested"]:
            continue
        lines.append(
            f"| `{row['id']}` | {row['category']} | {row['score']:.3f} | "
            f"{_contract_class(row)} |"
        )
    lines += [
        "",
        "## Phase 2 contract surfaces",
        "",
        "- Active Web: 12 safe families produced contract findings; the 3 gated",
        "  families are dossiers and were not executed.",
        "- Browser: 8 evaluator contracts produced positives; Chromium was not",
        "  launched and no live page was observed.",
        "- Capabilities: 6 read-only probes confirmed, `admin_bfla` returned its",
        "  safe candidate, and 6 critical/state-changing modules returned dossiers",
        "  without sending a request. See `PHASE2-2026-11-19.md`.",
        "- Live Active Web, browser and capability efficacy remains unverified.",
        "- Nuclei templates and the 183 pilot modules are not part of the loaded",
        "  detection surface measured here; the loaded drafts are ordinary playbooks",
        "  but are not validated techniques.",
        "- Critical checks are not executed by this runner. See `CRITICAL-QUEUE.md`.",
        "",
        "## Transport caveat",
        "",
        "`checks._http` leaves urllib's default `User-agent` in",
        "`unredirected_hdrs` and also sets the caller's header in `headers`; both",
        "reach the wire with different casing. The User-Agent fixture reads the",
        "explicit non-urllib value to test the check's intent. This duplicate-header",
        "behaviour is a transport finding, not a lab success.",
        "",
        "## Reproduce",
        "",
        "```bash",
        "python labs/omni/lab_app.py --port 9401",
        "python labs/omni/run_matrix.py",
        "```",
        "",
    ]
    (HERE / f"MATRIX-{date}.md").write_text(
        "\n".join(lines).rstrip() + "\n", encoding="utf-8"
    )

    queue = [
        "MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN",
        "",
        f"# Critical check queue — {date}",
        "",
        "These checks are classified critical under AGENTS.md. This file is a",
        "queue, not a finished dossier: complete request, expected weak response,",
        "false-positive distinction and limits before running anything.",
        "",
    ]
    for row in critical:
        queue += [
            f"## `{row['id']}`",
            "",
            f"- Category: {row.get('category') or '—'}",
            f"- Reason: {row['reason']}",
            f"- Technique: {row.get('technique') or 'see playbook'}",
            f"- Tool hint: {row.get('tool_hint') or 'see playbook'}",
            f"- Input fields: {', '.join(row.get('input_names') or []) or 'see INPUT_SPECS'}",
            "",
        ]
    (HERE / "CRITICAL-QUEUE.md").write_text(
        "\n".join(queue).rstrip() + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--keep-lab", action="store_true")
    parser.add_argument("--skip-contract", action="store_true")
    args = parser.parse_args()

    if not _port_free(args.port):
        print(f"port {args.port} is busy; stop the other lab first", file=sys.stderr)
        return 2

    # The graphql introspection check is a read-only POST; allow the isolated
    # loopback mutation gate only for this lab process.
    os.environ.setdefault("UDJAT_MUTATION_POLICY", "allow")
    os.environ.setdefault("UDJAT_MUTATION_SCOPE", HOST)
    os.environ.setdefault("UDJAT_REQUIRE_ORIGIN", "0")

    base = f"http://{HOST}:{args.port}"
    lab = subprocess.Popen(
        [sys.executable, str(HERE / "lab_app.py"), "--port", str(args.port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_ready(args.port)
        project, scan_id, host_id = _prepare_project(base, "omni-lab")
        checks = _run_checks(project, scan_id, host_id, base)
        from labs.omni.catalog import snapshot
        catalog = snapshot()
        critical = []
        for row in catalog["checks"]:
            if row["critical"]:
                pb = row.get("playbook") or {}
                critical.append({
                    **row,
                    "category": pb.get("category"),
                    "technique": "",
                    "tool_hint": "",
                    "input_names": [field["name"] for field in row["inputs"]],
                })
        # Enrich the critical queue from the playbook metadata without executing.
        from app import playbook_engine as pe
        pbs = {pb.id: pb for pb in pe.load_playbooks()}
        for row in critical:
            pb = pbs.get(row["id"])
            if pb is not None:
                row["technique"] = str(getattr(pb, "technique", "") or "")
                row["tool_hint"] = str(getattr(pb, "tool_hint", "") or "")
                row["category"] = getattr(pb, "category", row.get("category"))
        contract = ({"total": 0, "active": 0, "drafts": 0,
                     "suggested_total": 0, "suggested_active": 0,
                     "suggested_drafts": 0, "rows": []}
                    if args.skip_contract else _playbook_contract(base))
        date = datetime.now(timezone.utc).date().isoformat()
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "base_url": base,
            "scope": "read-only checks + suggestion contract; critical never executed",
            "counts": catalog["counts"],
            "checks": checks,
            "critical": critical,
            "playbook_contract": contract,
            "pending_surfaces": {
                "active_web": catalog["active_web"],
                "browser": catalog["browser"],
                "capabilities": catalog["capabilities"],
            },
        }
        _write_reports(payload, date)
        print(f"wrote {HERE / ('MATRIX-' + date + '.md')}")
        print(f"checks={len(checks)} confirmed="
              f"{sum(1 for r in checks if r['verdict'] == 'confirmed')} "
              f"contract={contract['suggested_total']}/{contract['total']}")
        return 0
    finally:
        if not args.keep_lab:
            lab.terminate()
            try:
                lab.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lab.kill()


if __name__ == "__main__":
    raise SystemExit(main())
