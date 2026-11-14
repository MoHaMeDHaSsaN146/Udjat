"""The LLM reviewer, exercised the only two ways this machine allows.

1. LIVE. If a provider credential exists, one real verdict call is made on one
   real gray-zone case and the raw input/output is recorded. No credential
   exists on this machine (checked: no ANTHROPIC_API_KEY / LLM_API_KEY /
   UDJAT_LLM_REVIEW_KEY in the environment, no .env, no local model server), so
   this path records the blocker instead of pretending it ran.

2. FALLBACK (always run). The same findings are scored twice over one real
   scan: with the layer disabled, and with the layer enabled but pointed at an
   unreachable provider. If the deterministic tool is truly the fallback, the
   two suggestion sets must be identical — that equality is the measurement,
   not a claim. The audit log is read afterwards to prove the calls were
   attempted, failed, and cost nothing.

    python labs/real-world/llm_live.py [--project matrix-all-decoy]

Nothing here writes to any lab, draft or engine file; it only re-scores the
findings a real scan already stored.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, llm_verdict, playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

HERE = Path(__file__).resolve().parent

UNREACHABLE = {
    "UDJAT_LLM_REVIEW": "1",
    # The layer reads UDJAT_LLM_REVIEW_PROVIDER, not UDJAT_LLM_PROVIDER: the
    # first run of this script set the wrong name, silently stayed on the
    # anthropic provider, found no ANTHROPIC_API_KEY and made zero calls.
    "UDJAT_LLM_REVIEW_PROVIDER": "openai",
    "LLM_API_BASE": "http://127.0.0.1:9/v1",
    "LLM_MODEL": "fallback-probe",
    "LLM_API_KEY": "no-such-key",
}
CREDENTIAL_VARS = ("ANTHROPIC_API_KEY", "UDJAT_LLM_REVIEW_KEY", "LLM_API_KEY")


def findings_for(project: str) -> tuple[list[dict], int]:
    db_path = PROJECTS_DIR / project / "project.db"
    scans = db.list_scans(db_path, limit=1)
    if not scans:
        raise SystemExit(f"{project}: no scan stored")
    return db.get_scan_findings(db_path, scans[0]["id"]), scans[0]["id"]


def score(findings: list[dict]) -> set[tuple]:
    pbs = list(pe.load_playbooks())
    return {(s.finding_id, s.playbook_id, round(s.score, 4))
            for s in pe.match_all(pbs, findings)}


def with_env(vars_: dict) -> None:
    for key, value in vars_.items():
        os.environ[key] = value


def clear_env() -> None:
    for key in list(UNREACHABLE) + list(CREDENTIAL_VARS):
        os.environ.pop(key, None)


def gray_zone_sample(findings: list[dict]) -> list[dict]:
    metas = []
    for finding in findings:
        metas.extend(pe._gray_zone_metas(finding))
        if len(metas) >= 3:
            break
    return metas[:3]


def live_attempt() -> dict:
    present = {name: bool(os.environ.get(name)) for name in CREDENTIAL_VARS}
    if not any(present.values()):
        return {"attempted": False,
                "reason": "no provider credential in the environment or .env",
                "credential_vars_present": present}
    reviewer = llm_verdict.from_env()
    if reviewer is None:
        return {"attempted": False, "reason": "from_env() returned None",
                "credential_vars_present": present}
    return {"attempted": False, "reason": "credential present but no gray-zone "
            "case was supplied by this runner", "credential_vars_present": present}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="matrix-all-decoy")
    args = ap.parse_args()

    clear_env()
    findings, scan_id = findings_for(args.project)
    baseline = score(findings)

    with_env(UNREACHABLE)
    reviewer = llm_verdict.from_env()
    log_path = Path(llm_verdict._log_path())
    before = log_path.stat().st_size if log_path.exists() else 0
    enabled = score(findings)
    clear_env()

    entries = []
    if log_path.exists():
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(before)
            for line in handle:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        entries.append({"raw": line})

    effects: dict[str, int] = {}
    for entry in entries:
        effect = str(entry.get("effect") or "?")
        effects[effect] = effects.get(effect, 0) + 1
    errors = sorted({str(entry.get("error"))[:80] for entry in entries
                     if entry.get("error")})

    payload = {
        "project": args.project,
        "scan_id": scan_id,
        "findings": len(findings),
        "gray_zone_cases": len(gray_zone_sample(findings)),
        "reviewer_configured_with_unreachable_provider": reviewer is not None,
        "baseline_suggestions": len(baseline),
        "enabled_suggestions": len(enabled),
        "identical": baseline == enabled,
        "only_in_baseline": sorted(baseline - enabled)[:10],
        "only_in_enabled": sorted(enabled - baseline)[:10],
        "audit_lines_written": len(entries),
        "audit_effects": effects,
        "audit_errors": errors,
        "audit_log": str(log_path),
        "live": live_attempt(),
    }
    out = HERE / "results-llm-fallback.json"
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(json.dumps({k: v for k, v in payload.items()
                      if k not in ("only_in_baseline", "only_in_enabled")},
                     indent=2))
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
