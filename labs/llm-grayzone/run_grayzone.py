"""First real-provider measurement of the gray-zone reviewer.

The matrix produces zero gray-zone candidates (HTML media is skipped by
design), so the layer was never exercised by a real scan. This runner feeds it
the shapes it exists for — machine documents on documentation routes whose
grammar is ambiguous — through a real loopback scan, then measures three things:

  1. how many formats the deterministic guard refuses (the gray zone),
  2. what a REAL provider answers for each, and what that changes in the
     suggestion set,
  3. that a second pass is served entirely from cache, and that an unreachable
     provider falls back to the deterministic decision with no lost suggestion.

Provider: any OpenAI-compatible `/chat/completions` (keyless allowed). The
session used `https://text.pollinations.ai/openai` + `openai-fast`, which needs
no credential; `--offline` skips the live half and records the fallback only.

    python labs/llm-grayzone/run_grayzone.py [--port 8089] [--offline]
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
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db, llm_verdict, playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402
from app.scan import ensure_project  # noqa: E402

HERE = Path(__file__).resolve().parent
PROJECT = "llm-grayzone"
PROVIDER = {
    "UDJAT_LLM_REVIEW": "1",
    "UDJAT_LLM_REVIEW_PROVIDER": "openai",
    "UDJAT_LLM_REVIEW_URL": "https://text.pollinations.ai/openai",
    "UDJAT_LLM_REVIEW_MODEL": "openai-fast",
}
UNREACHABLE = {
    "UDJAT_LLM_REVIEW": "1",
    "UDJAT_LLM_REVIEW_PROVIDER": "openai",
    "LLM_API_BASE": "http://127.0.0.1:9/v1",
    "LLM_MODEL": "fallback-probe",
}
ENV_KEYS = set(PROVIDER) | set(UNREACHABLE) | {
    "ANTHROPIC_API_KEY", "UDJAT_LLM_REVIEW_KEY", "LLM_API_KEY",
    "UDJAT_LLM_REVIEW_CACHE", "UDJAT_LLM_REVIEW_LOG"}


def port_free() -> bool:
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", 0))
            return True
        except OSError:
            return False


def wait_ready(port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/__lab_id__", timeout=2) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("lab did not start")


def prepare(port: int) -> str:
    # A port in the scope line is not the same rule as the bare host: the
    # first run used 127.0.0.1:8089 and live_hosts filtered the stored
    # hostname "127.0.0.1" out of scope (0 alive of 0 probed). On port 80 the
    # target is the bare host, which is the shape every other lab scans.
    target = "127.0.0.1" if port == 80 else f"127.0.0.1:{port}"
    project_dir = PROJECTS_DIR / PROJECT
    if project_dir.exists():
        shutil.rmtree(project_dir)
    proj = ensure_project(target, PROJECT)
    (proj.project_dir / ".scope").write_text(
        target + "\n", encoding="utf-8")
    argv = ["--target", target, "--project", PROJECT,
            "--collectors", "live_hosts,crawler,crawl_modes,tech_fingerprint",
            "--perf-profile", "low"]
    import tempfile
    from unittest.mock import patch
    from app import budget, cli
    with tempfile.TemporaryDirectory(prefix="udjat-grayzone-") as tmp, \
            patch.object(budget, "store_path",
                         return_value=Path(tmp) / "b.sqlite3"):
        rc = cli.main(argv)
    if rc != 0:
        raise RuntimeError(f"scan rc={rc}")
    db_path = proj.db_path
    scans = db.list_scans(db_path, limit=1)
    return scans[0]["id"]


def score(findings: list[dict]) -> set[tuple]:
    pbs = list(pe.load_playbooks())
    return {(s.finding_id, s.playbook_id, round(s.score, 4))
            for s in pe.match_all(pbs, findings)}


def apply_env(env: dict) -> None:
    for key in ENV_KEYS:
        os.environ.pop(key, None)
    os.environ.update(env)


def audit_entries(path: Path, offset: int) -> list[dict]:
    """Audit lines written after the first `offset` lines.

    The first version seeked a byte offset in text mode; on Windows that lands
    mid-line and json.loads raised. Counting lines is exact here because the
    log is append-only within one run.
    """
    if not path.exists():
        return []
    lines = [line for line in path.read_text(encoding="utf-8", errors="replace")
             .splitlines() if line.strip()]
    return [json.loads(line) for line in lines[offset:]]


def summarise(entries: list[dict]) -> dict:
    effects: dict[str, int] = {}
    for entry in entries:
        effect = str(entry.get("effect") or "?")
        effects[effect] = effects.get(effect, 0) + 1
    return {
        "calls": len(entries),
        "effects": effects,
        "cached": sum(1 for e in entries if e.get("cached")),
        "errors": sorted({str(e.get("output", {}).get("error"))[:120]
                          for e in entries
                          if e.get("output", {}).get("error")}),
        "verdicts": [
            {"format": e["input"].get("format"),
             "route": e["input"].get("route"),
             "colon_records": e["input"].get("colon_records"),
             "doc_route": e["input"].get("doc_route"),
             "label": e["output"].get("label"),
             "confidence": e["output"].get("confidence"),
             "reason": e["output"].get("reason"),
             "cached": e.get("cached"),
             "effect": e.get("effect")}
            for e in entries],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--passes", type=int, default=3)
    args = ap.parse_args()
    if not port_free():
        raise SystemExit("another server owns the default port; pass --port")

    lab = subprocess.Popen(
        [sys.executable, str(HERE / "lab_app.py"), "--port", str(args.port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_ready(args.port)
        scan_id = prepare(args.port)
        db_path = PROJECTS_DIR / PROJECT / "project.db"
        findings = db.get_scan_findings(db_path, scan_id)

        metas = []
        for finding in findings:
            for meta in pe._gray_zone_metas(finding):
                meta = dict(meta)
                meta["finding"] = str(finding.get("endpoint_path"))
                metas.append(meta)

        apply_env({})
        baseline = score(findings)

        live: dict = {"attempted": False}
        with_provider = baseline
        entries: list[dict] = []
        if not args.offline:
            cache_path = HERE / "cache-live.json"
            log_path = HERE / "audit-live.jsonl"
            for path in (cache_path, log_path):
                if path.exists():
                    path.unlink()
            apply_env({**PROVIDER,
                       "UDJAT_LLM_REVIEW_CACHE": str(cache_path),
                       "UDJAT_LLM_REVIEW_LOG": str(log_path)})
            reviewer = llm_verdict.from_env()
            passes = []
            offset = 0
            suggestion_set = baseline
            for index in range(args.passes):
                started = time.time()
                suggestion_set = score(findings)
                entries = audit_entries(log_path, offset)
                offset += len(entries)
                summary = summarise(entries)
                summary.update({
                    "pass": index + 1,
                    "seconds": round(time.time() - started, 1),
                    "suggestions": len(suggestion_set),
                    "changed_from_baseline": suggestion_set != baseline,
                })
                passes.append(summary)
                # A free provider allows one reply per 30 s; spacing the scan
                # re-runs is what lets the warm-up progress instead of
                # collecting 402s. Cached signatures make later passes free.
                if index + 1 < args.passes and any(
                        not verdict.get("cached") for verdict in summary["verdicts"]):
                    time.sleep(31)
            with_provider = suggestion_set
            live = {
                "attempted": reviewer is not None,
                "provider": PROVIDER["UDJAT_LLM_REVIEW_URL"],
                "model": PROVIDER["UDJAT_LLM_REVIEW_MODEL"],
                "cache_path": str(cache_path),
                "audit_log": str(log_path),
                "passes": passes,
            }
            apply_env({})

        # Fallback: enabled but the provider is unreachable.
        apply_env(UNREACHABLE)
        fallback = score(findings)
        apply_env({})

        payload = {
            "scan_id": scan_id,
            "findings": len(findings),
            "gray_zone_metas": len(metas),
            "gray_zone": metas,
            "baseline_suggestions": len(baseline),
            "with_reviewer_suggestions": len(with_provider),
            "reviewer_changed": baseline != with_provider,
            "only_in_baseline": sorted(baseline - with_provider)[:12],
            "only_in_with_reviewer": sorted(with_provider - baseline)[:12],
            "fallback_identical": fallback == baseline,
            "fallback_only_in_baseline": sorted(baseline - fallback)[:12],
            "live": live,
        }
        out = HERE / ("results-offline.json" if args.offline
                      else "results-live.json")
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps({k: v for k, v in payload.items()
                          if k != "gray_zone"}, indent=2)[:4000])
        print(f"\nwrote {out}")
        return 0
    finally:
        lab.terminate()
        lab.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
