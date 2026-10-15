"""Playbook engine (Phase 2): fixed-schema YAML, hot-reload loader, keyword matcher.

Hard Rules honored here:
- `auto_try` defaults to False on every playbook (Pydantic default). The only
  other path to execution is the operator deliberately flipping it to true in
  the file itself — that case is logged loudly at load time.
- The engine only SUGGESTS: it writes rows with status='suggested' and never
  executes anything. Approval + execution + scope enforcement live in later
  phases (Phase 3 wires approve/reject to scope.py).

Matcher design (deliberately simple, works for future operator playbooks too):
- keywords are taken from trigger.indicator (weight 1) and trigger.context
  (weight 0.5), after dropping glue words and tokens shorter than 3 chars.
- score = matched_weight / total_weight against the finding's
  kind + value + endpoint_path + category + raw_json.
- suggest when score >= SUGGEST_THRESHOLD. Precision over recall: a terse
  finding may miss a suggestion; a rich finding matches. The reason string
  (matched keywords + score) is stored in the match row's `result` column so
  the operator can see WHY it was suggested; a later execution overwrites it.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from app import db
from app.config import PLAYBOOKS_DIR, WSTG_CATEGORIES
from app.models import Project

log = logging.getLogger(__name__)

SUGGEST_THRESHOLD = 0.35

# Pure glue words + write-up meta-verbs ("found", "observed", ...) that describe
# the write-up rather than the target system. Domain verbs (serves, responds,
# header, token, ...) are KEPT — they carry signal.
STOPWORDS = frozenset(
    {
        "and", "the", "for", "with", "without", "any", "whether", "that",
        "this", "these", "those", "from", "into", "via", "when", "where",
        "which", "what", "how", "than", "then", "found", "observed",
        "present", "contains", "contain", "discovered", "set", "before",
        "after", "such", "other", "each", "per", "across", "using", "used",
        "may", "can", "also", "between", "over", "under", "while",
        "during", "within", "along", "among", "there", "here", "still",
        "just", "even", "ever", "never", "always", "much", "many",
        "more", "most", "own", "same", "new", "old", "known", "unknown",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


class Trigger(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str
    context: Optional[str] = None


class Playbook(BaseModel):
    """Fixed schema — field names must never be renamed (see AGENTS.md)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    category: str
    trigger: Trigger
    technique: Optional[str] = None
    tool_hint: Optional[str] = None
    confidence: Optional[Literal["low", "medium", "high"]] = None
    severity: Optional[Literal["info", "low", "medium", "high", "critical"]] = None
    auto_try: bool = False
    requires_second_confirmation: bool = False
    source: Optional[str] = None
    notes: Optional[str] = None

    @field_validator("id")
    @classmethod
    def _kebab(cls, v: str) -> str:
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", v):
            raise ValueError(f"playbook id must be kebab-case, got {v!r}")
        return v

    @field_validator("category")
    @classmethod
    def _wstg(cls, v: str) -> str:
        if v not in WSTG_CATEGORIES:
            raise ValueError(f"bad category {v!r}, must be one of {WSTG_CATEGORIES}")
        return v


class Suggestion(BaseModel):
    finding_id: int
    hostname: str
    finding_value: str
    playbook_id: str
    severity: Optional[str] = None
    score: float
    matched: list[str] = []
    reason: str = ""
    tool_hint: Optional[str] = None


def keywords_of(text: str | None) -> list[str]:
    if not text:
        return []
    out: list[str] = []
    for tok in _TOKEN_RE.findall(text.lower()):
        if len(tok) < 3:
            continue
        if tok in STOPWORDS:
            continue
        if tok not in out:
            out.append(tok)
    return out


def match_score(playbook: Playbook, finding: dict) -> tuple[float, list[str]]:
    ind_kws = keywords_of(playbook.trigger.indicator)
    ctx_kws = keywords_of(playbook.trigger.context)
    if not ind_kws and not ctx_kws:
        return 0.0, []
    haystack = " ".join(
        [
            str(finding.get("kind", "")),
            str(finding.get("value", "")),
            str(finding.get("endpoint_path") or ""),
            str(finding.get("category", "")),
            str(finding.get("raw_json") or ""),
        ]
    ).lower()
    m_ind = [k for k in ind_kws if k in haystack]
    m_ctx = [k for k in ctx_kws if k in haystack]
    denom = len(ind_kws) + 0.5 * len(ctx_kws)
    score = (len(m_ind) + 0.5 * len(m_ctx)) / denom if denom else 0.0
    matched = list(m_ind) + [f"{c} (context)" for c in m_ctx]
    return score, matched


def _load_one(path: Path) -> tuple[Playbook | None, str | None]:
    """Returns (playbook, None) on success or (None, error message)."""
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"unreadable: {exc}"
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        return None, f"bad YAML: {exc}"
    if not isinstance(data, dict):
        return None, "not a YAML mapping"
    try:
        pb = Playbook.model_validate(data)
    except ValidationError as exc:
        errs = exc.errors()
        detail = "; ".join(f"{e['loc']}: {e['msg']}" for e in errs[:3])
        return None, f"schema failure: {detail}" if detail else "schema failure"
    if pb.auto_try:
        log.info(
            "playbook %s sets auto_try=true — operator override, honored", pb.id
        )
    return pb, None


def load_playbooks(playbooks_dir: Path | None = None) -> list[Playbook]:
    """Hot-reload: read every *.yaml fresh. Invalid files are skipped + warned."""
    valid, invalid = load_playbooks_with_errors(playbooks_dir)
    for name, err in invalid:
        log.warning("playbook %s skipped: %s", name, err)
    return valid


def load_playbooks_with_errors(
    playbooks_dir: Path | None = None,
) -> tuple[list[Playbook], list[tuple[str, str]]]:
    """Like load_playbooks, but also returns [(filename, error)] for bad files
    so the library page can show them for operator repair."""
    d = playbooks_dir or PLAYBOOKS_DIR
    if not d.exists():
        log.warning("playbooks dir %s missing — no suggestions", d)
        return [], []
    loaded: list[Playbook] = []
    bad: list[tuple[str, str]] = []
    for path in sorted(d.glob("*.yaml")):
        pb, err = _load_one(path)
        if pb is not None:
            loaded.append(pb)
        else:
            bad.append((path.name, err or "unknown error"))
    log.info("playbook loader: %d valid, %d invalid from %s", len(loaded), len(bad), d)
    return loaded, bad


def match_all(
    playbooks: list[Playbook], findings: list[dict]
) -> list[Suggestion]:
    suggestions: list[Suggestion] = []
    for f in findings:
        for pb in playbooks:
            score, matched = match_score(pb, f)
            if score >= SUGGEST_THRESHOLD:
                reason = (
                    f"matched {len(matched)} keyword(s) "
                    f"[{', '.join(matched)}] (score {score:.2f})"
                )
                suggestions.append(
                    Suggestion(
                        finding_id=int(f["id"]),
                        hostname=str(f.get("hostname", "")),
                        finding_value=str(f.get("value", "")),
                        playbook_id=pb.id,
                        severity=pb.severity,
                        score=score,
                        matched=matched,
                        reason=reason,
                        tool_hint=pb.tool_hint,
                    )
                )
    return suggestions


def match_and_record(
    project: Project, scan_id: int, playbooks_dir: Path | None = None
) -> list[Suggestion]:
    """Load (hot), match this scan's findings, record status='suggested' rows."""
    playbooks = load_playbooks(playbooks_dir)
    if not playbooks:
        return []
    findings = db.get_scan_findings(project.db_path, scan_id)
    suggestions = match_all(playbooks, findings)
    seen: set[tuple[int, str]] = set()
    recorded = 0
    for s in suggestions:
        key = (s.finding_id, s.playbook_id)
        if key in seen:
            continue
        seen.add(key)
        try:
            db.add_match(
                project.db_path, s.finding_id, s.playbook_id,
                status="suggested", result=s.reason,
            )
            recorded += 1
        except (OSError, ValueError) as exc:
            log.error("could not record match %s: %s", key, exc)
    log.info(
        "playbook engine: %d suggestions recorded for scan %d "
        "(%d findings x %d playbooks)",
        recorded, scan_id, len(findings), len(playbooks),
    )
    return suggestions
