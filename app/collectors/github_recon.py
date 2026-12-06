"""github_recon: GitHub-surface recon for the target (API search + gitleaks).

Three tiers:
1. Repository search (NO token needed, 10 req/min): repos whose name,
   description, or topics mention the target. Always runs.
2. Code search (needs GITHUB_TOKEN): file hits mentioning the target domain.
   Without a token the collector logs exactly that and skips this tier.
3. gitleaks pass (needs `git` + `gitleaks` binaries): for each plausibly
   related repo found above (cap 5), a shallow --depth 1 clone into a temp
   dir under workdir, `gitleaks detect` against it, hits parsed into
   kind=github_secret findings with secrets REDACTED (reuses checks._redact —
   raw secret strings are never stored), then the clone is deleted. Missing
   either binary -> warn-and-skip this half; the API-search halves still run.
4. noseyparker second pass (needs `noseyparker` binary): runs over the SAME
   clone from tier 3 before it is deleted — never cloned twice. Findings
   carry detection_source=gitleaks|noseyparker so engine overlap is
   visible, never silently deduplicated. Missing binary -> skip this pass
   with a log line; the gitleaks half still runs.
5. trufflehog third pass (needs `trufflehog` binary) over the SAME clone.
   Verification is OFF by default (`--no-verification`): it would send
   candidate secrets to third-party APIs, so it stays an explicit operator
   choice. Findings carry detection_source=trufflehog.
Findings: kind=github_hit (INFO); kind=github_secret (CONFIG, redacted).
"""

from __future__ import annotations
from app.budget_http import provider_urlopen

import json
import logging
import os
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from app import db
from app.checks import _redact
from app.collectors import _jsparse
from app.models import Finding, Project

log = logging.getLogger(__name__)

API = "https://api.github.com"
UA = "Udjat gapfill9"
TIMEOUT = 20
MAX_REPOS = 20
MAX_GITLEAKS_REPOS = 5
SAFE_NAME = re.compile(r"[^a-z0-9_.-]+")


def _api_get(path: str, token: str) -> tuple[int, dict | list | None]:
    req = urllib.request.Request(
        API + path,
        headers={"User-Agent": UA, "Accept": "application/vnd.github+json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with provider_urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, json.loads(resp.read(500_000).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (OSError, ValueError, TimeoutError):
        return -1, None


def _repo_search(root: str, token: str) -> list[dict]:
    q = urllib.parse.quote(f"{root} in:name,description,readme", safe="")
    code, data = _api_get(f"/search/repositories?q={q}&per_page=20", token)
    if code == 403:
        log.warning("github_recon: rate-limited (10 req/min unauthenticated)")
        return []
    if code != 200 or not isinstance(data, dict):
        log.debug("github_recon: repo search -> %s", code)
        return []
    return data.get("items", []) if isinstance(data.get("items"), list) else []


def _code_search(root: str, token: str) -> list[dict]:
    q = urllib.parse.quote(f'"{root}"', safe="")
    code, data = _api_get(f"/search/code?q={q}&per_page=30", token)
    if code == 401:
        log.warning("github_recon: code search needs GITHUB_TOKEN — tier skipped "
                    "(set it to enable)")
        return []
    if code != 200 or not isinstance(data, dict):
        log.debug("github_recon: code search -> %s", code)
        return []
    return data.get("items", []) if isinstance(data.get("items"), list) else []


def parse_gitleaks_report(data: object) -> list[dict]:
    """Pure parser (unit-testable): gitleaks JSON array -> hit dicts with
    the raw secret value KEPT SEPARATE for redaction (never stored raw)."""
    if not isinstance(data, list):
        return []
    out: list[dict] = []
    for hit in data:
        if not isinstance(hit, dict):
            continue
        secret = str(hit.get("Secret", "") or "")
        if not secret:
            continue
        out.append({
            "rule": str(hit.get("RuleID", hit.get("Description", "rule"))),
            "file": str(hit.get("File", "")),
            "line": hit.get("StartLine", ""),
            "secret": secret,
            "match_preview": secret[:4] + "…" + secret[-2:] if len(secret) > 8 else "****",
        })
    return out


def _gitleaks_scan(root: str, repos: list[str], workdir: Path) -> list[Finding]:
    """Shallow-clone up to MAX_GITLEAKS_REPOS + gitleaks detect + noseyparker
    second pass over the SAME clone (never cloned twice). [] if the
    binaries are missing (logged) or nothing found. Clones always deleted."""
    from app.collectors import _shell

    if _shell.which("git") is None or _shell.which("gitleaks") is None:
        log.warning("github_recon: gitleaks pass skipped — need `git` + "
                    "`gitleaks` on PATH (API-search halves still ran)")
        return []
    findings: list[Finding] = []
    clone_base = workdir / "gitleaks-clones"
    clone_base.mkdir(parents=True, exist_ok=True)
    for repo in repos[:MAX_GITLEAKS_REPOS]:
        if "/" not in repo:
            continue
        dest = clone_base / SAFE_NAME.sub("-", repo.lower())
        url = f"https://github.com/{repo}.git"
        try:
            clone = _shell.run(["git", "clone", "--depth", "1", url, str(dest)],
                               timeout=300)
            if clone.returncode != 0 or not dest.exists():
                log.debug("github_recon: clone failed for %s", repo)
                continue
            report = dest / "gitleaks.json"
            res = _shell.run(["gitleaks", "detect", "--source", str(dest),
                              "--no-git", "--report-format", "json",
                              "--report-path", str(report)], timeout=600)
            # gitleaks exits 1 when it FINDS leaks — output still valid.
            hits: list[dict] = []
            if report.exists():
                try:
                    hits = parse_gitleaks_report(
                        json.loads(report.read_text(encoding="utf-8")))
                except (OSError, ValueError, UnicodeDecodeError) as exc:
                    log.debug("github_recon: gitleaks report unreadable: %s", exc)
            elif res.returncode not in (0, 1):
                log.debug("github_recon: gitleaks rc=%d for %s", res.returncode, repo)
            for hit in hits:
                redacted_value = (
                    f"possible secret ({hit['rule']}) in {repo}:{hit['file']} "
                    f"[{hit['match_preview']}]")
                findings.append(Finding(
                    hostname=root, category="CONFIG", kind="github_secret",
                    value=_redact(redacted_value, [hit["secret"]])[:300],
                    raw_json=json.dumps({"repo": repo, "file": hit["file"],
                                         "rule": hit["rule"],
                                         "preview": hit["match_preview"],
                                         "detection_source": "gitleaks"})))
            # Second and third engines, same clone, before finally deletes it.
            findings.extend(_noseyparker_scan(dest, repo))
            findings.extend(_trufflehog_scan(dest, repo))
        except (OSError, ValueError) as exc:
            log.warning("github_recon: gitleaks repo %s failed (rest continue): %s",
                        repo, exc)
        finally:
            shutil.rmtree(dest, ignore_errors=True)
    return findings


def parse_noseyparker_report(data: object) -> list[dict]:
    """Pure parser (unit-testable): noseyparker JSON report -> hit dicts.

    Schema tolerance is deliberate: the binary isn't installable on every
    box (verified live here: absent -> clean skip), so the parser accepts
    both {"matches": [...]} and bare-list shapes, and per-hit rule/file/
    snippet under several plausible keys. Unknown shapes are ignored,
    never crash. Raw secret values are kept separate for redaction.
    """
    if isinstance(data, dict):
        items = data.get("matches", data.get("findings", []))
    elif isinstance(data, list):
        items = data
    else:
        return []
    if not isinstance(items, list):
        return []
    out: list[dict] = []
    for hit in items:
        if not isinstance(hit, dict):
            continue
        rule = str(hit.get("rule_name", hit.get("rule", hit.get("RuleID", "rule"))))
        loc = hit.get("location", {})
        if not isinstance(loc, dict):
            loc = {}
        blob = hit.get("source_blob", {})
        if not isinstance(blob, dict):
            blob = {}
        filename = str(hit.get("filename", loc.get("path",
                         blob.get("path", hit.get("File", "")))))
        secret = str(hit.get("match_content", hit.get("snippet",
                         hit.get("Secret", ""))) or "")
        if not secret:
            continue
        out.append({
            "rule": rule,
            "file": filename,
            "line": str(loc.get("line", hit.get("StartLine", ""))),
            "secret": secret,
            "match_preview": secret[:4] + "…" + secret[-2:] if len(secret) > 8 else "****",
        })
    return out


def _noseyparker_scan(dest: Path, repo: str) -> list[Finding]:
    """Second leak-engine pass over an ALREADY-CLONED repo (never clones).

    Returns [] with a logged line when `noseyparker` is missing (the
    gitleaks half still runs regardless). Findings carry
    detection_source=noseyparker so engine overlap stays visible.
    """
    from app.collectors import _shell

    if _shell.which("noseyparker") is None:
        log.debug("github_recon: noseyparker absent — gitleaks-only pass")
        return []
    findings: list[Finding] = []
    store = dest.parent / (dest.name + ".np-store")
    try:
        scan = _shell.run(["noseyparker", "scan", "--datastore", str(store),
                           str(dest)], timeout=600)
        # exit 1 with matches is normal (same convention as gitleaks).
        if scan.returncode not in (0, 1):
            log.debug("github_recon: noseyparker scan rc=%d for %s",
                      scan.returncode, repo)
            return []
        rep = _shell.run(["noseyparker", "report", "--datastore", str(store),
                          "--format", "json"], timeout=300)
        if rep.returncode not in (0, 1):
            log.debug("github_recon: noseyparker report rc=%d for %s",
                      rep.returncode, repo)
            return []
        try:
            hits = parse_noseyparker_report(json.loads(rep.stdout or "[]"))
        except ValueError as exc:
            log.debug("github_recon: noseyparker report unparsable: %s", exc)
            return []
        for hit in hits:
            redacted_value = (
                f"possible secret ({hit['rule']}) in {repo}:{hit['file']} "
                f"[{hit['match_preview']}]")
            findings.append(Finding(
                hostname=dest.name, category="CONFIG", kind="github_secret",
                value=_redact(redacted_value, [hit["secret"]])[:300],
                raw_json=json.dumps({"repo": repo, "file": hit["file"],
                                     "rule": hit["rule"],
                                     "preview": hit["match_preview"],
                                     "detection_source": "noseyparker"})))
    except (OSError, ValueError) as exc:
        log.warning("github_recon: noseyparker repo %s failed: %s", repo, exc)
    finally:
        shutil.rmtree(store, ignore_errors=True)
    return findings


def parse_trufflehog_report(data: object) -> list[dict]:
    """Pure parser for trufflehog NDJSON (str, list of lines, or list of dicts).

    Raw values stay separate for redaction; malformed lines are skipped.
    """
    if isinstance(data, str):
        lines: list[object] = data.splitlines()
    elif isinstance(data, list):
        lines = data
    else:
        return []
    out: list[dict] = []
    for line in lines:
        if isinstance(line, dict):
            hit = line
        else:
            try:
                hit = json.loads(line)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                continue
        if not isinstance(hit, dict):
            continue
        raw = str(hit.get("Raw") or "")
        if not raw:
            continue
        filename = ""
        meta = hit.get("SourceMetadata")
        if isinstance(meta, dict):
            data_meta = meta.get("Data")
            if isinstance(data_meta, dict):
                for source in data_meta.values():
                    if not isinstance(source, dict):
                        continue
                    for key in ("file", "path", "link"):
                        if source.get(key):
                            filename = str(source[key])
                            break
                    if filename:
                        break
        out.append({
            "rule": str(hit.get("DetectorName")
                        or hit.get("DetectorType") or "secret"),
            "file": filename,
            "secret": raw,
            "verified": bool(hit.get("Verified")),
            "match_preview": raw[:4] + "…" + raw[-2:] if len(raw) > 8 else "****",
        })
    return out


def _trufflehog_scan(dest: Path, repo: str) -> list[Finding]:
    """Third leak engine over an ALREADY-CLONED repo (never clones).

    Verification is deliberately disabled: it would ship candidate secrets to
    third-party verification APIs. An operator can flip that in a future
    explicit opt-in; the default stays local.
    """
    from app.collectors import _shell

    if _shell.which("trufflehog") is None:
        log.debug("github_recon: trufflehog absent — two-engine pass")
        return []
    findings: list[Finding] = []
    try:
        res = _shell.run(["trufflehog", "filesystem", str(dest), "--json",
                          "--no-update", "--no-verification",
                          "--concurrency=2"], timeout=600)
        if res.returncode not in (0, 1):
            log.debug("github_recon: trufflehog rc=%d for %s",
                      res.returncode, repo)
            return []
        hits = parse_trufflehog_report(res.stdout or "")
        for hit in hits[:200]:
            redacted_value = (
                f"possible secret ({hit['rule']}) in {repo}:{hit['file']} "
                f"[{hit['match_preview']}]")
            findings.append(Finding(
                hostname=dest.name, category="CONFIG", kind="github_secret",
                value=_redact(redacted_value, [hit["secret"]])[:300],
                raw_json=json.dumps({"repo": repo, "file": hit["file"],
                                     "rule": hit["rule"],
                                     "preview": hit["match_preview"],
                                     "verified": hit["verified"],
                                     "detection_source": "trufflehog"})))
    except (OSError, ValueError) as exc:
        log.warning("github_recon: trufflehog repo %s failed: %s", repo, exc)
    return findings


def parse_repo_item(item: dict, root: str) -> Finding | None:
    """Pure constructor (unit-testable): repo hit -> Finding or None."""
    try:
        full = str(item.get("full_name", ""))
        url = str(item.get("html_url", ""))
        desc = str(item.get("description") or "")[:200]
    except (AttributeError, TypeError, ValueError):
        return None
    if not full:
        return None
    return Finding(
        hostname=root, category="INFO", kind="github_hit",
        value=f"github repo {full} — {desc}" if desc else f"github repo {full}",
        raw_json=json.dumps({"repo": full, "url": url,
                             "stars": item.get("stargazers_count", 0)}))


def run(project: Project, workdir: Path) -> list[Finding]:
    root = project.root_target.lower()
    token = os.environ.get("GITHUB_TOKEN", "")
    findings: list[Finding] = []
    seen: set[str] = set()
    related_repos: list[str] = []

    for item in _repo_search(root, token)[:MAX_REPOS]:
        f = parse_repo_item(item, root)
        if f and f.value not in seen:
            seen.add(f.value)
            findings.append(f)
        try:
            full = str(item.get("full_name", ""))
        except (AttributeError, TypeError, ValueError):
            full = ""
        if full and full not in related_repos:
            related_repos.append(full)

    if token:
        for item in _code_search(root, token):
            try:
                repo = str(item.get("repository", {}).get("full_name", ""))
                path = str(item.get("path", ""))
                url = str(item.get("html_url", ""))
            except (AttributeError, TypeError):
                continue
            if not repo or not path:
                continue
            key = f"{repo}:{path}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                hostname=root, category="INFO", kind="github_hit",
                value=f"github code {key}",
                raw_json=json.dumps({"repo": repo, "path": path, "url": url})))
            for secret in _jsparse.extract_secrets(path + " " + repo):
                findings.append(Finding(
                    hostname=root, category="CONFIG", kind="js_secret",
                    value=f"possible {secret.label} in github path {key[:120]}",
                    raw_json=json.dumps({"label": secret.label,
                                         "preview": secret.preview})))
    else:
        log.info("github_recon: GITHUB_TOKEN unset — code-search tier skipped")

    findings.extend(_gitleaks_scan(root, related_repos, workdir))

    (workdir / "github_recon.txt").write_text(
        f"repos={len([f for f in findings if f.kind == 'github_hit'])} "
        f"github_secrets={len([f for f in findings if f.kind == 'github_secret'])} "
        f"token={'yes' if token else 'no'}\n", encoding="utf-8")
    log.info("github_recon: %d findings for %s", len(findings), root)
    return findings
