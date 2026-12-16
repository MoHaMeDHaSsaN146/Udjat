"""github_actions_audit: GitHub Actions attack-surface audit (gato-equivalent).

Uses `gato` (free, open-source) as a subprocess — same pattern as every
other external-tool collector. Reuses the SAME `GITHUB_TOKEN` already
required for Phase 11's osint_dorks/github code search (read here, passed
to gato as GH_TOKEN in the subprocess env — no second token, no second
Prerequisites entry). Missing token -> skip with a clear log line, same as
the code-search tier. Missing `gato` binary -> warn-and-skip.

Repo discovery reuses github_recon._repo_search (imported, not duplicated),
capped at 5 repos like the gitleaks pass. Per repo: `gato enumerate -r
<owner/repo>`; an unrecognized-flag failure (rc==2/usage text) is treated
as a per-repo skip, never a scan-killer — the exact flag name is verified
on the installed version at Kali time, not assumed here.

Signals extracted (tolerant text+JSON parsing — gato's output shape varies
by version, so both are attempted):
- pull_request_target / workflow_run triggers (injection-prone entry points)
- ${{ github.event.* }} interpolation inside run: steps (script injection)
- secrets.* exposure in logs/outputs, ACTIONS_ALLOW_UNSECURE_COMMANDS
- overly broad permissions (write-all / contents: write)
- self-hosted runners (runs-on: self-hosted)

Findings: category=CONFIG, kind=github_actions_risk, evidence-capped.
Passive (GitHub API only, never touches target infra) -> no scope check,
same class as github_recon/osint_dorks. Detection only — never attempts
default-credential login or workflow exploitation.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

from app.collectors import _shell, github_recon
from app.models import Finding, Project

log = logging.getLogger(__name__)

MAX_REPOS = 5
MAX_RISKS_PER_REPO = 10

# (signal-id, regex, human note) — detection patterns only, no payloads.
RISK_SIGNALS: list[tuple[str, re.Pattern, str]] = [
    ("pull_request_target",
     re.compile(r"pull_request_target", re.IGNORECASE),
     "injection-prone trigger: runs in base-repo context with secrets access"),
    ("workflow_run_trigger",
     re.compile(r"workflow_run\s*:", re.IGNORECASE),
     "triggered by another workflow's completion — review what it inherits"),
    ("script_injection",
     re.compile(r"run\s*:\s*[^\n]*\$\{\{\s*github\.event", re.IGNORECASE),
     "untrusted event data interpolated into a run: step"),
    ("secrets_exposure",
     re.compile(r"secrets\.[A-Za-z0-9_]+", re.IGNORECASE),
     "secret referenced — confirm it never reaches logs/artifacts"),
    ("unsecure_commands",
     re.compile(r"ACTIONS_ALLOW_UNSECURE_COMMANDS", re.IGNORECASE),
     "legacy unsecure-commands flag enabled"),
    ("broad_permissions",
     re.compile(r"permissions\s*:\s*write-all|contents\s*:\s*write", re.IGNORECASE),
     "overly broad GITHUB_TOKEN permissions"),
    ("self_hosted_runner",
     re.compile(r"runs-on\s*:\s*[^\n]*self-hosted", re.IGNORECASE),
     "self-hosted runner — compromise impact extends beyond the repo"),
]


def _token() -> str:
    """The SAME token as Phase 11's GitHub tiers — no second credential."""
    return os.environ.get("GITHUB_TOKEN", "").strip()


def _gato_cmd(repo: str) -> list[str]:
    return ["gato", "enumerate", "-r", repo]


def parse_gato_output(text: str) -> list[dict]:
    """Tolerant parser (unit-testable): gato stdout -> risk dicts.

    Tries a JSON shape first ({risks/findings/matches: [...]} with signal +
    evidence keys), then falls back to RISK_SIGNALS regexes over raw text
    (one hit per signal, first match as evidence). Unknown shapes yield [],
    never an exception.
    """
    risks: list[dict] = []
    try:
        data = json.loads(text) if text.strip().startswith(("{", "[")) else None
    except ValueError:
        data = None
    if isinstance(data, dict):
        items = data.get("risks", data.get("findings", data.get("matches", [])))
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                sig = str(it.get("signal", it.get("type", it.get("rule", ""))))
                ev = str(it.get("evidence", it.get("detail", it.get("file", ""))))
                if sig:
                    risks.append({"signal": sig, "evidence": ev[:300],
                                  "note": str(it.get("note", ""))})
            return risks[:MAX_RISKS_PER_REPO]
    for sig, rx, note in RISK_SIGNALS:
        m = rx.search(text)
        if m:
            start = max(0, m.start() - 120)
            risks.append({"signal": sig,
                          "evidence": text[start:m.end() + 120].strip()[:300],
                          "note": note})
            if len(risks) >= MAX_RISKS_PER_REPO:
                break
    return risks


def _audit_repo(repo: str, token: str) -> list[Finding]:
    env = {"GH_TOKEN": token, "GITHUB_TOKEN": token}
    res = _shell.run(_gato_cmd(repo), timeout=600, env=env)
    if res.missing_binary:
        log.warning("github_actions_audit: gato not on PATH (pip/binary release) "
                    "— repo %s skipped", repo)
        return []
    blob = (res.stdout or "") + "\n" + (res.stderr or "")
    if res.returncode == 2 or "unknown option" in blob.lower() or "usage:" in blob.lower()[:500]:
        log.warning("github_actions_audit: gato rejected flags for %s "
                    "(verify flag names on this build) — skipped", repo)
        return []
    if res.returncode not in (0, 1):
        log.debug("github_actions_audit: gato rc=%d for %s", res.returncode, repo)
        return []
    findings: list[Finding] = []
    for risk in parse_gato_output(res.stdout or ""):
        note = risk.get("note") or next(
            (n for s, _, n in RISK_SIGNALS if s == risk["signal"]), "")
        findings.append(Finding(
            hostname=repo, category="CONFIG", kind="github_actions_risk",
            value=(f"github actions risk in {repo}: {risk['signal']} — "
                   f"{note} [{risk['evidence'][:160]}]")[:500],
            raw_json=json.dumps({"repo": repo, "signal": risk["signal"],
                                 "note": note,
                                 "evidence": risk["evidence"][:300]})))
    return findings


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    token = _token()
    if not token:
        log.info("github_actions_audit: GITHUB_TOKEN unset — skipped "
                 "(same token as github code search, no second credential)")
        return []
    if _shell.which("gato") is None:
        log.warning("github_actions_audit: gato not on PATH — skipped "
                    "(API-search tiers in github_recon still ran)")
        return []
    findings: list[Finding] = []
    try:
        repos = [str(it.get("full_name", "")) for it in
                 github_recon._repo_search(root, token)[:20]]
    except (OSError, ValueError, AttributeError) as exc:
        log.warning("github_actions_audit: repo discovery failed: %s", exc)
        return []
    repos = [r for r in repos if "/" in r][:MAX_REPOS]
    if not repos:
        log.info("github_actions_audit: no plausibly-related repos for %s", root)
        return []
    for repo in repos:
        try:
            findings.extend(_audit_repo(repo, token))
        except (OSError, ValueError) as exc:
            log.warning("github_actions_audit: repo %s failed (rest continue): %s",
                        repo, exc)
    (workdir / "github_actions_audit.txt").write_text(
        f"repos={len(repos)} risks={len(findings)}\n", encoding="utf-8")
    log.info("github_actions_audit: %d risks across %d repos", len(findings),
             len(repos))
    return findings
