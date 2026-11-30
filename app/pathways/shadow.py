"""Shadow mode: discover chains, run only through a no-network runner.

Phase 1 of the approved migration.  The old verdict still decides; this module
does not send a request and returns no Finding.  `execute()` is called for every
chain the engine marks executable, with a runner that always answers
``blocked: no-role-bound-site``.  That keeps the execution path live and honest:
a chain cannot be reported as confirmed until a real role binder replaces the
runner.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from app.pathways.engine import Chain, execute
from app.pathways.loader import TREES, discover_chains

MODE = "shadow"
REPORT_NAME = "pathways-shadow.json"
MAX_REPORTED = 100


@dataclass(frozen=True)
class SegmentObservation:
    verdict: str
    emitted: dict
    reason: str = ""


def _no_role_runner(tree, facts) -> SegmentObservation:
    """Execution is wired but deliberately cannot bind a site in shadow mode."""
    return SegmentObservation("blocked", {}, "no-role-bound-site")


def _chain_row(chain: Chain) -> dict:
    row = {
        "ids": list(chain.ids),
        "links": list(chain.links),
        "required": list(chain.required),
        "requests": chain.requests,
        "safety": chain.safety_class,
        "executable": chain.executable,
        "blockers": list(chain.blockers),
    }
    if chain.executable:
        result = execute(chain, _no_role_runner)
        row["execution"] = {
            "verdict": result.verdict,
            "reason": result.reason,
            "trail": [list(item) for item in result.trail],
        }
    else:
        row["execution"] = {
            "verdict": "withheld",
            "reason": ", ".join(chain.blockers) or "not executable",
            "trail": [],
        }
    return row


def build_report() -> dict:
    chains = discover_chains()
    executable = [chain for chain in chains if chain.executable]
    rows = [_chain_row(chain) for chain in chains[:MAX_REPORTED]]
    return {
        "mode": MODE,
        "trees": len(TREES),
        "chains_total": len(chains),
        "chains_executable": len(executable),
        "chains_withheld": len(chains) - len(executable),
        "reported": len(rows),
        "runs": rows,
        "live_requests": 0,
        "findings_changed": False,
    }


def write_report(workdir: str | Path) -> tuple[Path, dict]:
    report = build_report()
    path = Path(workdir) / REPORT_NAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path, report
