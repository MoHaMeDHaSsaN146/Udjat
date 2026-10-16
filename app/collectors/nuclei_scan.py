"""nuclei_scan: nuclei + nuclei-templates as-is (separate collector, opt-in).

NOT in DEFAULT_ORDER on purpose: nuclei sends active probes, so it only runs
when the operator explicitly asks (--collectors nuclei_scan), and every host
is checked against .scope first (Hard Rule 1) — out-of-scope hosts are
refused AND logged, never skipped silently.

Phase 12: two severity waves (critical,high first — persisted immediately so
a wave-2 crash can't lose them — then medium,low,info), plus operator
toggles (project_meta nuclei_dast / nuclei_headless, both off by default)
for DAST template categories and headless JS-rendered detection. The DAST
flag name is auto-detected from `nuclei -h` at runtime (exact `-dast`, else
`-tags dast`, else skip with a log line) — never assumed from training
data. Headless without a Chromium/Chrome binary is skipped with a log line.

Hits land in `findings` (kind=nuclei_hit, category=INFO — raw scanner output
needing triage, not yet WSTG-classified) so the playbook engine can match
against them like any other collector's output.

Operator keeps templates fresh themselves: `nuclei -ut`.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
from pathlib import Path

from app import db, scope
from app.collectors import _shell
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_HOSTS = 50

# 14.6: explicit nuclei rate limit (requests/second). nuclei's own default
# concurrency applies when -rl is unset — this floor makes the choice
# deliberate (Hard Rule 4 spirit). Conservative default; the operator can
# raise it per project (nuclei_rate meta / --nuclei-rate), never "unlimited".
NUCLEI_DEFAULT_RL = 50
NUCLEI_MIN_RL = 1
NUCLEI_MAX_RL = 1000


def _opt(project: Project, key: str) -> bool:
    try:
        return (db.get_meta(project.db_path, key) or "0").strip() == "1"
    except (OSError, ValueError):
        return False


def _rate_limit(project: Project) -> int:
    """Per-project nuclei -rl (meta nuclei_rate), else the conservative default."""
    try:
        raw = (db.get_meta(project.db_path, "nuclei_rate") or "").strip()
        if raw:
            return max(NUCLEI_MIN_RL, min(NUCLEI_MAX_RL, int(raw)))
    except (OSError, ValueError, TypeError):
        pass
    return NUCLEI_DEFAULT_RL


def _dast_flags() -> list[str] | None:
    """Pick the DAST flag the INSTALLED nuclei actually supports.

    Exact `-dast` preferred; else `-tags dast` when `-tags` exists; else
    None (caller skips DAST with a log line). Pure function of help text
    in _dast_flags_from_help() for testability.
    """
    res = _shell.run(["nuclei", "-h"], timeout=60)
    if res.missing_binary:
        return None
    return _dast_flags_from_help(res.stdout + res.stderr)


def _dast_flags_from_help(help_text: str) -> list[str] | None:
    import re

    if re.search(r"(?m)^\s*-dast(?:\s|,|$)", help_text):
        return ["-dast"]
    if "-tags" in help_text:
        return ["-tags", "dast"]
    return None


def _chrome_available() -> bool:
    candidates = ["google-chrome", "chromium", "chromium-browser", "chrome"]
    if any(shutil.which(c) for c in candidates):
        return True
    local_app = os.environ.get("LOCALAPPDATA", "")
    prog_files = os.environ.get("PROGRAMFILES", "")
    for base in (local_app, prog_files):
        if base and Path(base, "Google", "Chrome", "Application",
                         "chrome.exe").exists():
            return True
    return False


def _parse_lines(text: str) -> list[dict]:
    """Tolerate JSON-lines (-jsonl) and a single JSON array (-json)."""
    text = text.strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            data = json.loads(text)
            return [o for o in data if isinstance(o, dict)]
        except ValueError:
            return []
    out: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _wave_cmd(targets_file: Path, out_file: Path, severities: str,
              extra: list[str], rate: int, legacy_json: bool = False) -> list[str]:
    """One builder for both output modes so -rl can never be dropped by a retry."""
    base = ["nuclei", "-l", str(targets_file), "-silent",
            "-severity", severities, "-rl", str(int(rate))] + list(extra)
    if legacy_json:
        return base + ["-json", "-o", str(out_file)]
    return base + ["-jsonl", "-o", str(out_file)]


def _run_wave(targets_file: Path, out_file: Path, severities: str,
              extra: list[str], rate: int = NUCLEI_DEFAULT_RL) -> list[dict]:
    """One severity wave. Returns parsed hits (possibly partial on timeout)."""
    res = _shell.run(_wave_cmd(targets_file, out_file, severities, extra, rate),
                     timeout=1500)
    if res.missing_binary:
        log.warning("nuclei not on PATH — %s", res.stderr)
        return []
    if res.returncode != 0 and "unknown flag" in (res.stdout + res.stderr).lower():
        log.info("nuclei rejected -jsonl, retrying with -json (rate limit kept)")
        res = _shell.run(_wave_cmd(targets_file, out_file, severities, extra,
                                   rate, legacy_json=True), timeout=1500)
    if res.timed_out:
        log.warning("nuclei wave [%s] timed out — parsing partial output if any",
                    severities)
    if res.returncode != 0:
        log.warning("nuclei wave [%s] exited %d: %s", severities,
                    res.returncode, res.stderr[:500])
    try:
        return _parse_lines(out_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("could not read nuclei output: %s", exc)
        return []


def _to_findings(hits: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    for h in hits:
        try:
            host = str(h.get("host", "") or h.get("input", "")).lower()
            template = str(h.get("template-id", h.get("templateID", "unknown")))
            severity = str(h.get("info", {}).get("severity", "unknown")
                           if isinstance(h.get("info"), dict)
                           else h.get("severity", "unknown"))
            name = ""
            if isinstance(h.get("info"), dict):
                name = str(h["info"].get("name", ""))
        except (AttributeError, TypeError, ValueError) as exc:
            log.debug("skipping malformed nuclei hit: %s", exc)
            continue
        if not host:
            continue
        try:
            host = scope.target_host(host)
        except ValueError:
            continue
        value = f"[{severity}] {template} on {host}" + (f" — {name}" if name else "")
        findings.append(
            Finding(
                hostname=host, category="INFO", kind="nuclei_hit",
                value=value[:500], raw_json=json.dumps(h)[:4000],
            )
        )
    return findings


def _persist_wave1(project: Project, scan_id: int, hits: list[dict]) -> int:
    """Persist critical/high hits IMMEDIATELY so a wave-2 crash or timeout
    can never lose them (same direct-write precedent as cdn_bypass/js_analysis
    and the fuzzer's _record_hits). Returns rows written."""
    n = 0
    for f in _to_findings(hits):
        try:
            host_id = db.upsert_host(project.db_path, f.hostname, f.hostname,
                                     scan_id)
            db.add_finding(project.db_path, scan_id, host_id, None,
                           f.category, f.kind, f.value, f.raw_json)
            n += 1
        except (OSError, ValueError) as exc:
            log.warning("wave-1 persist failed for %s (continuing): %s",
                        f.hostname, exc)
    log.info("nuclei_scan: wave 1 (critical,high) persisted %d findings", n)
    return n


def run(project: Project, workdir: Path) -> list[Finding]:
    hosts = db.list_hostnames(project.db_path) or [project.root_target]
    in_scope: list[str] = []
    for h in hosts[:MAX_HOSTS]:
        try:
            scope.check_or_raise(h, project.project_dir)
        except PermissionError as exc:
            log.warning("nuclei refusing out-of-scope host: %s", exc)
            continue
        in_scope.append(h)
    if not in_scope:
        log.info("nuclei_scan: no in-scope hosts, nothing to do")
        return []

    targets_file = workdir / "nuclei_targets.txt"
    targets_file.write_text("\n".join(in_scope) + "\n", encoding="utf-8")
    log.info("nuclei_scan: scanning %d in-scope hosts", len(in_scope))

    extra: list[str] = []
    if _opt(project, "nuclei_dast"):
        dast = _dast_flags()
        if dast is None:
            log.warning("nuclei_scan: DAST requested but this nuclei build has "
                        "no dast flag — DAST wave skipped")
        else:
            extra.extend(dast)
            log.info("nuclei_scan: DAST enabled via %s", " ".join(dast))
    if _opt(project, "nuclei_headless"):
        if _chrome_available():
            extra.append("-headless")
            log.info("nuclei_scan: headless mode on")
        else:
            log.warning("nuclei_scan: headless requested but no Chromium/Chrome "
                        "binary found — headless templates skipped")

    wave1 = _run_wave(targets_file, workdir / "nuclei_wave1.json",
                       "critical,high", extra, _rate_limit(project))
    log.info("nuclei_scan: wave 1 (critical,high): %d hits", len(wave1))
    scan_id = db.current_scan_id(project.db_path)
    if scan_id is not None:
        _persist_wave1(project, scan_id, wave1)
        wave1_return: list[Finding] = []
    else:
        # Standalone/direct call outside a scan: nothing to persist into,
        # so return everything normally instead of dropping wave 1.
        wave1_return = _to_findings(wave1)

    wave2 = _run_wave(targets_file, workdir / "nuclei_out.json",
                       "medium,low,info", extra, _rate_limit(project))
    log.info("nuclei_scan: wave 2 (medium,low,info): %d hits", len(wave2))
    return wave1_return + _to_findings(wave2)
