"""Playbook engine (Phase 2): fixed-schema YAML, hot-reload loader, keyword matcher.

Hard Rules honored here:
- `auto_try` defaults to False on every playbook (Pydantic default). The only
  other path to execution is the operator deliberately flipping it to true in
  the file itself — that case is logged loudly at load time.
- The engine only SUGGESTS: it writes rows with status='suggested' and never
  executes anything. Approval + execution + scope enforcement live in later
  phases (Phase 3 wires approve/reject to scope.py).

Matcher design — 2026-10-22 evidence scoring (replaces count-ratio):
- every playbook exposes typed evidence: prose tokens from trigger.indicator
  (weight 1), trigger.context (0.5) and declared `keywords` (1), PLUS
  structured units — path segments, CVE ids, header names, query parameter
  names, numeric-id path shapes — from those fields and from the documented
  request path in technique/steps/tool_hint (weight 0.85).
- the finding side exposes the same typed evidence from value, endpoint_path
  and (at 0.25) raw_json; finding kind/category contribute only their
  non-protocol words. Lead-only kinds (dork_suggestion, github_hit) never
  keyword-match: they are OSINT pointers, not target assets.
- a token's specificity is corpus-derived twice: how many playbooks could
  claim it, and how many findings in THIS scan carry it. Ubiquitous terms
  (`https`, `host`, `example`, `test`, `api`, `index`, extensions) therefore
  carry almost no weight without a hand-maintained stopword list.
- score = 1 - PROD(1 - p) over matched evidence, with
  p = EVIDENCE_BASE * specificity**1.5 * field_weight * class_multiplier.
  It is accumulated evidence, not "fraction of the playbook's words seen":
  one distinctive anchor (a documented path, product name, header or CVE)
  clears SUGGEST_THRESHOLD; generic vocabulary overlap alone cannot. The
  exponent is convex for every class, so a token claimed by half the library
  ("api", "admin", "login") is worth far less than half an anchor.
- precision over recall is unchanged in intent: a terse finding may still
  miss; coincidental shared words no longer count. The reason string lists
  the matched evidence and the score, so the operator can see WHY.
- evidence tiers (2026-10-24): a suggestion needs >=1 Tier B structural
  signal (header, CVE, path shape, parameter, named file, response status
  with corroboration) OR >=2 distinct Tier A tokens (prose/route words)
  observed in DIFFERENT finding fields. A lone route word can never be
  suggested, however high its accumulated score — see _tier_gate for the
  enforced rule and _score_with for where it is applied.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import shutil
import threading
import urllib.parse
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from app import db
from app.config import PLAYBOOKS_DIR, PLAYBOOKS_DRAFTS_DIR, WSTG_CATEGORIES
from app.models import Project

log = logging.getLogger(__name__)

SUGGEST_THRESHOLD = 0.35

# --- Deterministic signal overrides (operator directive, 2026-10-21) ---------
# A bounded, auditable table of live machine-checkable signals that admit ONE
# target playbook past the keyword gate. This runs ALONGSIDE the keyword
# matcher: SUGGEST_THRESHOLD and every score stay untouched, and every use is
# written into the match `result` as "[signal-override: <rule>]". It is the
# live-signal counterpart of the operator force-list (db.approved_playbook_kinds),
# not a second scoring system. Safety suppression (applies_to/exclude) still
# wins, and the output is only ever a 'suggested' row (auto_try remains false).
FUZZ_CLASS_PLAYBOOKS = {"lfi": "lfi-traversal-probe",
                        "xss": "dalfox-xss-probe",
                        "sqli": "sqlmap-injection-probe"}
_PASSWORD_RESET_PLAYBOOK_RE = re.compile(
    r"(?:password|passwd|forgot)[-_ ]?reset|reset[-_ ]?password", re.I)
_OVERRIDE_KINDS = frozenset({"fuzz_hit", "endpoint", "discovered_param"})

# raw_json is metadata around the finding, not the finding — matches there
# count at a quarter of the field weight.
RAW_JSON_WEIGHT = 0.25

# 16.2 skill-feedback constants (all configurable here, none inline).
PRIOR_ALPHA = 1
PRIOR_BETA = 1
SUCCESS_CONFIRMS_FOR_TRUSTED = 3
REJECTS_FOR_EXCLUDE_PROMPT = 3
# A-23: a prior may FILTER only after this many executions (ordering is
# allowed earlier); 0/1 not_found from a WAF misread must not hide a
# correct playbook.
PRIOR_MIN_EXECUTIONS = 2
# A-28: KEV/EPSS ordering-only multiplier — bounded, never admits anything
# below SUGGEST_THRESHOLD and never changes the reported score.
EXPLOIT_BOOST_MAX = 1.5
_TIER_RANK = {"draft": 0, "tested": 1, "trusted": 2}
_VERDICT_RE = re.compile(r"verdict=(confirmed|not_found|inconclusive|error)")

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

# --- 2026-10-22 evidence scoring constants ---------------------------------
# p = EVIDENCE_BASE * specificity * field_weight * class_multiplier, capped at
# EVIDENCE_MAX so no single match reaches SUGGEST_THRESHOLD on its own: the
# weakest admissible suggestion is one strong structural anchor.
EVIDENCE_BASE = 0.55
EVIDENCE_MAX = 0.55
FIELD_BODY_WEIGHT = 0.85
EVIDENCE_CLASS_MULTIPLIER = {
    "prose": 1.0,      # trigger words / declared keywords
    "seg": 1.25,       # path segment ("actuator", "ztp_gate")
    "file": 1.25,      # documented filename (".env", "web.config")
    "hdr": 1.25,       # header name ("x-forwarded-vdom")
    "cve": 1.30,       # a CVE id is the most specific identifier there is
    "tmpl": 1.30,      # numeric-id path shape ("api/*/#")
    "param": 0.75,     # a parameter NAME alone is weak evidence
    "status": 1.25,    # a documented response status ("HTTP 200")
    "tech": 1.25,      # fingerprint token from a tech/version finding
}
# Evidence tiers (operator directive 2026-10-24, known-class recall bar):
# a single generic route/path word must NEVER suffice for a suggestion.
# Tier A (weak): prose words and bare route segments — "login", "admin",
#   "root", "api". A token claimed by half the library is not half an
#   anchor; the vulnweb review showed 21/100 drafts firing on exactly this.
# Tier B (structural): header names, CVE ids, numeric-id path shapes,
#   parameter names, and documented filenames. These name the mechanism,
#   not a word that happens to appear on the route.
TIER_B_CLASSES = frozenset({"hdr", "cve", "tmpl", "param", "file",
                              "status", "tech", "body"})
TIER_A_CLASSES = frozenset({"prose", "seg"})
# Specificity is convex for EVERY class, not just prose: a token claimed by half
# the library is not half an anchor, it is a generic word. Without this, one
# ubiquitous route segment ("api", "admin", "login", "search") reaches
# 0.55 * 0.55 * 1.25 = 0.38 and suggests every playbook that ever documented
# /api -- the exposure-library lab measured 115 suggestions on 55 findings, most
# of them that single word. 1.5 keeps documented anchors (specificity >= 0.75)
# above SUGGEST_THRESHOLD on their own and drops half-specific vocabulary below
# it.
SPECIFICITY_EXPONENT = 1.5
# A bare parameter name is the prose echo of a `param:` token: it proves the
# parameter exists, not that the weakness does. Triggers legitimately name
# parameters in prose (open-redirect-probe: "next, url, return, continue,
# redirect"; ssrf-oob-probe: "url, redirect, next, callback, webhook"), and
# for a finding exposing only `?next=` this alias is the ONLY bridge. So the
# alias must corroborate and never decide — with a derivable bound, worst
# case the most permissive one-playbook corpus (specificity 1.0 there):
#   alone:             EVIDENCE_BASE * w                    = 0.041
#   + one soft word:   1-(1-0.041)(1-EVIDENCE_BASE * 0.5)   = 0.305 < threshold
#   + one strong token:1-(1-0.041)(1-EVIDENCE_MAX)          = 0.568 >= threshold
# At the old 0.6 a LONE alias scored 0.33 — 94% of SUGGEST_THRESHOLD — so any
# single corroborating token admitted a suggestion. 0.10 keeps the bridge and
# closes that door; tests/test_matcher_evidence.py pins all three bounds.
PARAM_ALIAS_WEIGHT = 0.10
# OSINT pointers are leads, not target assets; matching an endpoint playbook
# against "https://www.google.com/search?q=..." is a category error.
_LEAD_KINDS = frozenset({"dork_suggestion", "github_hit"})
# Only asset-shaped kind names contribute their words as evidence. Taxonomy
# labels (tech, waf, mail_hygiene, saas_tool) are collector bookkeeping; their
# words must never satisfy a trigger ("tech" matching "tech_fingerprint").
_KIND_WORDS = frozenset({"live_host", "fuzz_hit", "endpoint"})
# Protocol/markup vocabulary: describes HTTP itself, never a weakness.
_WEB_VOCAB = frozenset({
    "http", "https", "www", "html", "url", "uri", "endpoint", "request",
    "response", "parameter", "params", "field", "form", "page", "body",
    "status", "type", "content",
})
# Downloaded artifacts are not routes: "/admin.bak" is a file, not the admin
# page, so its stem must not count as path evidence.
_ARTIFACT_EXT = frozenset({
    "bak", "old", "backup", "tar", "tgz", "gz", "zip", "sql", "log", "tmp",
    "swp", "orig", "save", "pem", "key", "csv", "xls", "xlsx", "pdf",
})
# Extension / default-document vocabulary: structurally ubiquitous.
_NOT_EVIDENCE = frozenset({
    "html", "htm", "php", "asp", "aspx", "jsp", "js", "css", "json", "xml",
    "txt", "jpg", "jpeg", "png", "gif", "ico", "svg", "woff", "index",
    "default",
})
_ESCAPED_SLASH = chr(92) + "/"
_CVE_RE = re.compile(r"\bcve-\d{4}-\d{4,}\b", re.I)
_URL_RE = re.compile(
    r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+", re.I)
_PATH_RE = re.compile(r"(?<![A-Za-z0-9._])/(?:[A-Za-z0-9._%~/-]+)")
_HEADER_RE = re.compile(
    r"\b(?:x-[a-z0-9]+(?:-[a-z0-9]+)*|content-type|set-cookie|cache-control|"
    r"strict-transport-security|access-control-allow-origin|"
    r"access-control-allow-credentials|access-control-allow-methods|"
    r"www-authenticate|docker-distribution-api-version|"
    r"user-agent|forwarded|referer|origin|allow|location|authorization)\b"
    # "Host: <value>" names the header; "host:9200" names a port and
    # "host" alone is ordinary prose — the colon with a non-port,
    # non-path follower is what separates them.
    r"|\bhost\s*:(?![\d/])",
    re.I)
_PARAM_RE = re.compile(r"[?&]([a-z][a-z0-9_]{1,30})=", re.I)
# Response-status patterns ("HTTP 200", "status 401", "`200`", "(401/403)",
# "a 3xx"): a documented status the target must return is structural — it
# names the mechanism's observable, not a route word. Both sides mine the
# same "status:NNN" namespace, plus the class token "status:Nxx" so a
# drafted "3xx" matches a finding that recorded 302 (and vice versa).
# Bare digits are deliberately NOT mined: ports, lengths and counts would
# drown the namespace. Backtick-quoting is the author's explicit "this is a
# code" marker; HTTP/status-word forms and parenthesised slash-lists cover
# the rest of the drafted conventions.
_STATUS_RE = re.compile(
    r"\bhttp(?:/\d(?:\.\d)?)?\s+(\d{3})\b"
    r"|\bstatus(?:\s+code)?\s*[\"']?\s*[:=]?\s*[\"']?(\d{3})\b"
    r"|`(\d{3})`"
    r"|\b(\d{3}(?:\s*/\s*\d{3})+)\b"
    r"|\b(?:response\s+is|returns?)\s+(\d{3})\b"
    r"|\[(\d{3})\]"                      # live_hosts value: "host [200] title"
    r"|\b([1-5]xx)\b", re.I)
# Quoted identifiers ("`email`", '"cluster_name"'): a detection step that
# names a field in quotes means the field — a form field, a JSON key, a
# header value label. Both sides share the "param:" namespace (Tier B).
# Unquoted prose and multiword quotes stay out: charset is identifier-only.
# The crawler's own envelope key ("url") is excluded: it names the record,
# never the target.
_QUOTED_IDENT_RE = re.compile(r"[`\"']([A-Za-z_][A-Za-z0-9_]{1,30})[`\"']")
_QUOTED_SKIP = frozenset({"url"})
# A scheme glued straight onto a path character ("/resourceshttps://host/")
# is a scrape artifact, not a URL a target actually served.
_GLUED_SCHEME_RE = re.compile(r"(?<=[A-Za-z0-9._%-])https?://", re.I)


class Trigger(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str
    context: Optional[str] = None


class AppliesTo(BaseModel):
    """16.1 hard filter: which stacks/kinds this playbook may fire on.

    Empty list = no constraint on that axis; the whole field absent =
    today's behavior (fires anywhere the keywords match).
    """

    model_config = ConfigDict(extra="forbid")

    tech: list[str] = []
    kind: list[str] = []


class Verification(BaseModel):
    """16.1 explicit pass/fail criteria — the most valuable new field:
    shown prominently wherever the operator decides (Suggestions queue,
    approve page) so confirm-vs-dismiss is a reading task, not recall."""

    model_config = ConfigDict(extra="forbid")

    true_positive: Optional[str] = None
    false_positive: Optional[str] = None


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
    # 16.1 skill fields — ALL optional, so every existing file loads with
    # byte-identical behavior (model default `tested` preserves it).
    applies_to: Optional[AppliesTo] = None
    exclude: list[str] = []
    steps: Optional[list[str]] = None
    verification: Optional[Verification] = None
    references: list[str] = []
    tier: Literal["draft", "tested", "trusted"] = "tested"
    # A-24: declared short tokens ("s3", "db", "ci", "ip") that the global
    # 3-char tokenizer floor would drop. Weighted like indicator keywords;
    # the floor stays untouched for free-text trigger writing.
    keywords: list[str] = []
    # Evidence-tier audit flag: True = this draft's trigger carries no Tier B
    # structural signal (header, CVE, param, path shape, distinctive filename)
    # because the source material genuinely has none to draft. Such drafts
    # can only ever match Tier A route words and are gated accordingly.
    needs_structural_signal: bool = False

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

    @field_validator("steps")
    @classmethod
    def _steps_capped(cls, v: Optional[list[str]]) -> Optional[list[str]]:
        if v is None:
            return v
        cleaned = [str(s or "").strip() for s in v if str(s or "").strip()]
        if len(cleaned) > 20:
            raise ValueError(f"at most 20 steps, got {len(cleaned)}")
        for s in cleaned:
            if len(s) > 2000:
                raise ValueError("a step is over 2000 chars")
        return cleaned

    @field_validator("references")
    @classmethod
    def _refs_http(cls, v: list[str]) -> list[str]:
        if len(v) > 10:
            raise ValueError(f"at most 10 references, got {len(v)}")
        for ref in v:
            try:
                parts = urllib.parse.urlsplit(str(ref or "").strip())
            except ValueError as exc:
                raise ValueError(f"bad reference {ref!r}: {exc}")
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError(f"reference must be absolute http(s): {ref!r}")
        return v

    @field_validator("keywords")
    @classmethod
    def _declared_keywords(cls, v: list[str]) -> list[str]:
        """Operator-declared tokens: lowercase, 1-40 chars, token charset.

        This is the A-24 escape hatch for tokens shorter than the free-text
        tokenizer floor (len>=3) — deliberately explicit, never implicit.
        """
        cleaned: list[str] = []
        for entry in v:
            tok = str(entry or "").strip().lower()
            if not tok:
                continue
            if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,39}", tok):
                raise ValueError(f"bad declared keyword {entry!r}")
            if tok not in cleaned:
                cleaned.append(tok)
        if len(cleaned) > 20:
            raise ValueError(f"at most 20 declared keywords, got {len(cleaned)}")
        return cleaned

    @field_validator("exclude")
    @classmethod
    def _exclude_capped(cls, v: list[str]) -> list[str]:
        cleaned = [str(e or "").strip()[:200] for e in v if str(e or "").strip()]
        if len(cleaned) > 50:
            raise ValueError(f"at most 50 exclude patterns, got {len(cleaned)}")
        return cleaned

    @model_validator(mode="after")
    def _body_present(self) -> "Playbook":
        if not (self.technique or "").strip() and not self.steps:
            raise ValueError("need technique or steps (at least one body)")
        return self


class Suggestion(BaseModel):
    service_id: Optional[int] = None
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


def _prose_tokens(text: str | None) -> list[str]:
    """Prose tokens only — URLs, paths and query strings are structural.

    Keeping them out of the prose bucket is what stops a placeholder such as
    "https://host/actuator" from matching "https" or "host" in a finding.
    """
    if not text:
        return []
    text = text.replace(_ESCAPED_SLASH, "/")
    rest = _URL_RE.sub(" ", text)
    rest = _PATH_RE.sub(" ", rest)
    rest = re.sub(r"[?&][^\s]*", " ", rest)
    return [tok for tok in keywords_of(rest)
            if tok not in _WEB_VOCAB and tok not in _NOT_EVIDENCE]


def _finding_tokens(text: str | None) -> list[str]:
    """Finding-side prose tokens with NO 3-char floor.

    A-24 exists so operators can declare short tokens ("s3", "ip", "db"); those
    can only ever match if the finding side exposes them, so the shortest
    tokens are kept here. Playbook free text keeps the floor (keywords_of).
    """
    if not text:
        return []
    if _GLUED_SCHEME_RE.search(text):
        return []      # scrape artifact: not a route any target served
    text = text.replace(_ESCAPED_SLASH, "/")
    rest = _URL_RE.sub(" ", text)
    rest = _PATH_RE.sub(" ", rest)
    rest = re.sub(r"[?&][^\s]*", " ", rest)
    out: list[str] = []
    for tok in _TOKEN_RE.findall(rest.lower()):
        if tok in STOPWORDS or tok in _WEB_VOCAB or tok in _NOT_EVIDENCE:
            continue
        if tok not in out:
            out.append(tok)
    return out


def _path_segments(span: str) -> list[str]:
    raw = span
    if "://" in raw:
        raw = urllib.parse.urlsplit(raw).path
    else:
        raw = raw.split("?")[0]
    raw = urllib.parse.unquote(raw).replace("\r", "/").replace("\n", "/")
    return [seg.strip(".,;:'\"{}()[]").lower() for seg in raw.split("/")
            if seg.strip(".,;:'\"{}()[]") not in ("", ".", "..")]


def _add_path_evidence(out: dict[str, str], span: str) -> None:
    # NOTE: the leading-dot test runs on the RAW segment, not the stripped
    # one — _path_segments strips dots, so ".env" arrives as "env" and the
    # dotfile branch below would otherwise be dead code.
    raw = span
    if "://" in raw:
        raw = urllib.parse.urlsplit(raw).path
    else:
        raw = raw.split("?")[0]
    raw = urllib.parse.unquote(raw).replace("\r", "/").replace("\n", "/")
    segs = []
    for rseg in raw.split("/"):
        seg = rseg.strip(".,;:'\"{}()[]").lower()
        if seg in ("", ".", ".."):
            continue
        segs.append(seg)
        if seg.isdigit():
            continue
        cls = "seg"
        dotfile = rseg.strip().startswith(".")
        base, dot, ext = seg.rpartition(".")
        if dotfile:                             # dotfile: .env, .git
            cls = "file"
        elif dot and ext.lower() in _ARTIFACT_EXT:
            # An artifact path is a FILE, not a route: "/admin.bak" must not
            # feed the "/admin" route, but the whole filename is kept so a
            # playbook documenting "/debug.log" still matches the file it
            # names (no stem is emitted either way).
            cls = "file"
        elif dot and ext.lower() in _NOT_EVIDENCE:
            # A named file with a generic extension (phpinfo.php,
            # web.xml, package.json, crossdomain.xml) is still an artifact
            # the draft names, so the WHOLE filename is the structural
            # signal. Default documents carry no evidence at all: index.php
            # is every site's home page, and emitting its stem would make
            # "index" a suggestion every scan.
            if base.lower() in _NOT_EVIDENCE:
                continue
            cls = "file"
        elif dot:
            # Any other dotted segment ("web.config", "app.js.map") keeps
            # its whole name AND its file class: stripping a non-extension
            # suffix turned "web.config" into the ubiquitous word "web"
            # and lost the file that mattered. A documented filename is a
            # Tier B structural signal, not a route word.
            cls = "file"
        if len(seg) >= 3 and seg not in _NOT_EVIDENCE:
            out.setdefault(seg, cls)
    if len(segs) >= 2 and segs[-1].isdigit():
        # One concrete shape, not a matcher: an API resource addressed by a
        # numeric id (the IDOR reachability case).
        out.setdefault("tmpl:" + segs[0] + "/*/#", "tmpl")


def structural_tokens(text: str | None) -> dict[str, str]:
    """token -> class for each structured unit in `text`.

    Structured units live in their own namespaces (param:/hdr:/cve:/tmpl:) so
    a prose word can never match a parameter name, and path segments share the
    prose namespace on purpose (a documented "/admin" should match a finding
    whose path is /admin).
    """
    out: dict[str, str] = {}
    if not text:
        return out
    text = text.replace(_ESCAPED_SLASH, "/")
    for m in _CVE_RE.finditer(text):
        out.setdefault("cve:" + m.group(0).lower(), "cve")
    for m in _HEADER_RE.finditer(text):
        # The Host alternative carries its disambiguating colon with it;
        # the namespace holds bare header names only.
        out.setdefault("hdr:" + m.group(0).lower().rstrip(":"), "hdr")
    for m in _PARAM_RE.finditer(text):
        name = m.group(1).lower()
        if name not in _WEB_VOCAB:
            out.setdefault("param:" + name, "param")
    for m in _STATUS_RE.finditer(text):
        if m.group(7):
            out.setdefault("status:" + m.group(7).lower(), "status")
            continue
        code = (m.group(1) or m.group(2) or m.group(3) or m.group(5)
                or m.group(6))
        if code:
            out.setdefault("status:" + code, "status")
            out.setdefault("status:" + code[0] + "xx", "status")
            continue
        codes = m.group(4)
        if codes:
            for c in re.split(r"\s*/\s*", codes):
                out.setdefault("status:" + c, "status")
                out.setdefault("status:" + c[0] + "xx", "status")
    for m in _QUOTED_IDENT_RE.finditer(text):
        name = m.group(1).lower()
        if name not in _WEB_VOCAB and name not in _QUOTED_SKIP:
            out.setdefault("param:" + name, "param")
    if _GLUED_SCHEME_RE.search(text):
        # Keep the identifier classes mined above, drop the path evidence: the
        # leftover prefix is not a route and the embedded links are third-party.
        return out
    for m in _URL_RE.finditer(text):
        _add_path_evidence(out, m.group(0))
    rest = _URL_RE.sub(" ", text)
    rest = re.sub(r"[?&][^\s]*", " ", rest)   # query values are not paths
    for m in _PATH_RE.finditer(rest):
        _add_path_evidence(out, m.group(0))
    return out


# ---- response BODY formats (curated, mechanism-level) -------------------
#
# A 200 says a route exists; it says nothing about WHAT the route served.
# These detectors name a served FORMAT, which is the mechanism a draft talks
# about ("directory listing", "Prometheus exposition", "git config"). Both
# sides share this table: the collector calls ``detect_body_formats`` on the
# bytes it fetched and stores only the resulting ids (never the body), and
# ``_playbook_evidence`` claims ``body:<id>`` when the draft's own wording
# names that format. A token therefore means "draft describes format X" AND
# "target really served format X" — the same both-sides rule the header and
# path-shape evidence already follow.
#
# `markers` are groups; a format is detected when ANY group is fully present
# in the lowercased body text. They are structural markers of the format, not
# vulnerability words: none of them can be true of an unrelated HTML page.
BODY_FORMATS: dict[str, dict] = {
    "autoindex": {
        "phrases": ("index of /", "directory listing", "directory index",
                    "parent directory", "autoindex"),
        "markers": (("index of /",), ("parent directory", "<pre>")),
    },
    "apache-status": {
        "phrases": ("apache server status", "server-status", "server status for"),
        "markers": (("apache server status",), ("server-status", "server version")),
    },
    "spring-actuator": {
        "phrases": ("actuator", "heapdump", "actuator/env", "_links"),
        "markers": (("\"_links\"", "heapdump"), ("\"_links\"", "actuator/env")),
    },
    "prometheus": {
        "phrases": ("prometheus", "exposition format", "# help", "# type"),
        "markers": (("# help", "# type"),),
    },
    "git-config": {
        "phrases": ("git config", ".git/config", "repositoryformatversion"),
        "markers": (("repositoryformatversion",), ("[core]", "[remote")),
    },
    "passwd-file": {
        "phrases": ("passwd", "root:x:0:0", "/etc/passwd"),
        "markers": (("root:x:0:0",),),
    },
    "phpinfo": {
        "phrases": ("phpinfo", "php version", "php information"),
        "markers": (("php version", "phpinfo"), ("php version", "configuration")),
    },
    "grafana-dashboard": {
        "phrases": ("grafana", "dashboard json", "anonymous dashboards",
                    "api/dashboards", "/api/dashboards/home"),
        "markers": ((chr(34) + "dashboard" + chr(34),
                     chr(34) + "cansave" + chr(34)),
                    ("grafana", chr(34) + "panels" + chr(34))),
    },
    "rabbitmq-overview": {
        "phrases": ("rabbitmq", "management_version"),
        "markers": (("management_version", "rabbitmq_version"),),
    },
    "solr-admin": {
        "phrases": ("solr admin", "solr"),
        "markers": (("solr admin",), ("solr", "admin")),
    },
    "tomcat-manager": {
        "phrases": ("tomcat manager", "tomcat web application manager"),
        "markers": (("tomcat web application manager",), ("tomcat", "manager")),
    },
    "jenkins-script": {
        "phrases": ("script console", "jenkins script"),
        "markers": (("script console", "groovy"),),
    },
    "win-ini": {
        "phrases": ("win.ini", "[extensions]"),
        "markers": (("[extensions]", "[fonts]"),),
    },
}


def detect_body_formats(body: bytes | str, limit: int = 200_000) -> list[str]:
    """Ids of the served FORMATS present in `body` (see BODY_FORMATS).

    Returns ids only — the caller stores a format, never the body — so a page
    containing credentials or PII cannot leak through this evidence path.
    """
    if not body:
        return []
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    text = text[:limit].lower()
    found = []
    for name, spec in BODY_FORMATS.items():
        if any(all(marker in text for marker in group)
               for group in spec["markers"]):
            found.append(name)
    return found


def _playbook_body_formats(playbook: "Playbook") -> set[str]:
    """Format ids whose wording this playbook uses, over ALL its text."""
    text = " ".join(
        str(part or "") for part in (
            playbook.trigger.indicator, playbook.trigger.context,
            playbook.technique, playbook.tool_hint,
            *(playbook.steps or []))
    ).lower()
    if not text:
        return set()
    return {name for name, spec in BODY_FORMATS.items()
            if any(phrase in text for phrase in spec["phrases"])}


def _playbook_evidence(playbook: "Playbook") -> dict[str, tuple[float, str]]:
    """token -> (field_weight, class) for one playbook, built ONCE per load."""
    ev: dict[str, tuple[float, str]] = {}

    def add(tok: str, weight: float, cls: str) -> None:
        # Weight is max-wins, but class prefers the structural reading: a
        # token that is BOTH an ordinary word and a structural unit (a
        # filename, header, CVE, path shape, parameter, status) names the
        # mechanism, so the inventory keeps the structural class even when
        # a prose mention outranks it on weight. Without this, prose "git"
        # @1.0 shadowed file "git" @0.85 and a /.git/HEAD draft inventoried
        # as having no structural evidence at all.
        cur = ev.get(tok)
        if cur is None:
            ev[tok] = (weight, cls)
            return
        w, c = cur
        best_cls = cls if cls != "prose" else c
        ev[tok] = (max(w, weight), best_cls)

    for text, weight in ((playbook.trigger.indicator, 1.0),
                         (playbook.trigger.context, 0.5)):
        for tok in _prose_tokens(text):
            add(tok, weight, "prose")
        for tok, cls in structural_tokens(text or "").items():
            # A documented path/header/CVE is exactly as specific in the
            # context sentence as in the indicator; only PROSE is supporting
            # evidence at 0.5. Without this a playbook whose context names the
            # path ("POST /admin-roles denied") could never match that path.
            add(tok, max(weight, FIELD_BODY_WEIGHT), cls)
    for tok in playbook.keywords:
        add(str(tok).lower(), 1.0, "prose")
    body = " ".join(
        [str(playbook.technique or ""), str(playbook.tool_hint or "")]
        + [str(step) for step in (playbook.steps or [])]
    )
    for tok, cls in structural_tokens(body).items():
        add(tok, FIELD_BODY_WEIGHT, cls)
    for name in _playbook_body_formats(playbook):
        add(f"body:{name}", FIELD_BODY_WEIGHT, "body")
    return ev


def build_corpus_model(playbooks: list["Playbook"]) -> dict:
    """Corpus model: per-playbook evidence + document frequency of each token.

    Specificity is corpus-relative by design: the same token can be specific in
    a five-playbook library and generic in a two-hundred-playbook one. The
    per-scan finding population is added by match_all (see finding_df).
    """
    inventory = {pb.id: _playbook_evidence(pb) for pb in playbooks}
    df: dict[str, int] = {}
    for ev in inventory.values():
        for tok in ev:
            df[tok] = df.get(tok, 0) + 1
    return {"df": df, "n": max(1, len(playbooks)), "inventory": inventory,
            "finding_df": {}, "finding_n": 0}


def _specificity(df: dict[str, int], n: int, token: str) -> float:
    """Bounded (1+ln(N/df))/(1+ln N): rare-in-library tokens approach 1."""
    if n <= 1:
        return 1.0
    d = df.get(token, 0)
    if d <= 0:
        return 0.0
    return max(0.15, min(1.0, (1.0 + math.log(n / d)) / (1.0 + math.log(n))))


def _population_specificity(df: dict[str, int], n: int, token: str) -> float:
    """1/(1+0.5*ln df) over THIS scan: common in findings = not evidence."""
    if n <= 1:
        return 1.0
    d = df.get(token, 0)
    if d <= 0:
        return 1.0
    return max(0.15, min(1.0, 1.0 / (1.0 + 0.5 * math.log(d))))


def _live_host_value(value: str) -> str:
    """Drop a live_host page title; keep the host and the bracketed status.

    live_hosts writes "host [200] Page Title". The title is page text, not a
    route: matching a playbook on the word "home" in "Recall Lab Home" is
    the same category error as matching it in a DNS record, and it was the
    last surviving path for the old single-word false signal.
    """
    return re.sub(r"\[\d{3}\].*$", "", value or "").strip()


# Headers that are true of nearly every response carry the NAME only as
# prose; they are observed, but they must not admit a pair on their own. A
# draft that names one still scores from it (raw weight), it just cannot use
# it as the Tier B signal the gate requires.
_WEAK_RESPONSE_HEADERS = frozenset({
    "content-type", "content-length", "cache-control", "server", "date",
    "last-modified", "etag", "vary", "connection", "transfer-encoding",
    "content-encoding", "expires", "pragma",
    # A 401 challenge is true of every Basic/Bearer-protected route; it names
    # "something needs auth", never WHICH mechanism. Keep it out of Tier B.
    "www-authenticate",
})

# JSON field names too generic to name a mechanism: they appear in almost every
# API response, so promoting them would recreate the one-word failure in a new
# namespace. Structural, uncommon names (`chosen_discount`, `_links`,
# `management_version`) are the ones worth promoting.
_GENERIC_JSON_KEYS = frozenset({
    "id", "ids", "name", "names", "title", "type", "code", "status", "error",
    "errors", "message", "messages", "data", "result", "results", "success",
    "ok", "version", "count", "total", "items", "item", "list", "page",
    "pages", "next", "prev", "previous", "url", "uri", "path", "host", "email",
    "user", "username", "role", "roles", "created_at", "updated_at", "meta",
    "links", "self", "href", "value", "values", "key", "keys", "enabled",
})


def _response_tokens(finding: dict) -> dict[str, tuple[float, str]]:
    """token -> (weight, class) from a captured anon/auth response block.

    WHY THIS EXISTS (dual-mode crawl rule). Route/path words are Tier A and can
    never admit a suggestion alone; what admits is a structural observation of
    the mechanism. The crawler now observes each route twice — anonymous and
    as the bound session — and stores the first-hop status, ``Location`` and
    response headers in ``raw_json['response']``. Those are FIRST-HAND
    observations of the target (not text scraped from a page), so they carry
    full evidence weight (1.0) instead of the RAW_JSON_WEIGHT reserved for
    metadata blobs. Only structural classes are promoted: status codes (which
    the gate still refuses to accept alone, see ``_tier_gate``), header
    NAMES (Tier B) and served body FORMAT ids (Tier B, see BODY_FORMATS).
    2xx statuses are deliberately NOT promoted: the route being reachable is
    what the crawl already proved, so it cannot corroborate the content.
    Path segments
    mined out of a ``Location`` value are deliberately dropped: the route's
    own path already carries that evidence, and re-mining it would let a login
    redirect smuggle route words in as if they were structural.
    """
    raw = finding.get("raw_json")
    if not raw:
        return {}
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return {}
    block = data.get("response") if isinstance(data, dict) else None
    if not isinstance(block, dict):
        return {}
    out: dict[str, tuple[float, str]] = {}
    for side in ("anon", "auth"):
        entry = block.get(side)
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        # 2xx is a tautology here: the row exists because we fetched the route,
        # so "HTTP 200" cannot corroborate anything about its content. When it
        # was promoted, every route word inherited a free structural partner
        # and the known-class recall run produced 64 suggestions instead of 19.
        # A denial/redirect/server-error IS informative and stays.
        if isinstance(status, int) and 100 <= status <= 599 and status >= 300:
            out.setdefault(f"status:{status}", (1.0, "status"))
            out.setdefault(f"status:{str(status)[0]}xx", (1.0, "status"))
        for name in entry.get("formats") or ():
            out.setdefault(f"body:{name}", (1.0, "body"))
        # JSON field names are parameter-name evidence (Tier B), same
        # namespace as `?param=` and quoted identifiers, so a draft that
        # names `chosen_discount` matches a response that carries it.
        for key in entry.get("json_keys") or ():
            name = str(key).lower()
            if (name and name not in _WEB_VOCAB
                    and name not in _GENERIC_JSON_KEYS):
                out.setdefault(f"param:{name}", (1.0, "param"))
        headers = entry.get("headers")
        if not isinstance(headers, dict):
            continue
        for name, value in headers.items():
            name = str(name).lower()
            if name in _WEAK_RESPONSE_HEADERS:
                continue
            if name == "location":
                # A relative Location is navigation inside the app; only an
                # absolute target proves a redirect OFF this origin, which is
                # what redirect drafts actually describe. The relative value
                # is still recorded for the operator, just not promoted.
                if not str(value or "").lower().startswith(("http://",
                                                            "https://", "//")):
                    continue
            text = f"{name}: {value}" if value not in (None, "") else name
            # Header NAMES only: a quoted realm or parameter inside a header
            # is a value, and promoting it would smuggle a param token out of
            # every 401 challenge ("Basic realm=lab").
            for tok, cls in structural_tokens(text).items():
                if cls == "hdr":
                    out.setdefault(tok, (1.0, cls))
    return out


def _raw_for_generic_tokens(finding: dict) -> str:
    """raw_json text WITHOUT the captured response block.

    The response block is mined by ``_response_tokens`` with explicit
    weights/classes. Letting the generic raw pass see it would also mine the
    block's own envelope keys — ``"location": ""`` alone produced
    ``hdr:location`` on every probed route, which is exactly the kind of
    accidental structural partner this redesign exists to remove.
    """
    raw = finding.get("raw_json") or ""
    if not isinstance(raw, str) or '"response"' not in raw:
        return str(raw)
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return raw
    if isinstance(data, dict) and "response" in data:
        return json.dumps({k: v for k, v in data.items() if k != "response"},
                          sort_keys=True)
    return raw


def _finding_evidence(finding: dict) -> dict[str, float]:
    """token -> finding-side multiplier (1.0 direct, 0.25 raw_json)."""
    value = str(finding.get("value") or "")
    kind_name = str(finding.get("kind") or "").lower()
    if kind_name == "live_host":
        value = _live_host_value(value)
    path = str(finding.get("endpoint_path") or "")
    raw = _raw_for_generic_tokens(finding)
    out: dict[str, float] = {}
    head, tail = _value_parts(value)
    for tok in _finding_tokens(head):
        out[tok] = 1.0
    for tok in structural_tokens(tail):
        out[tok] = 1.0
    for tok in _finding_tokens(path):
        out[tok] = 1.0
    for tok in structural_tokens(path):
        out[tok] = 1.0
    for tok in _finding_tokens(raw):
        out.setdefault(tok, RAW_JSON_WEIGHT)
    # Structural evidence from the finding's MAIN fields is direct evidence;
    # structural evidence found only in raw_json is metadata and keeps the
    # documented RAW_JSON_WEIGHT. `tail or value`: the path tail keeps
    # "host/api/x" segmentable (the path regex will not see a slash glued to a
    # host), while a scheme-bearing value has an empty tail but can still carry
    # `?param=` evidence.
    structural: dict[str, str] = {}
    for text in (tail or value, path):
        for tok, cls in structural_tokens(text).items():
            structural.setdefault(tok, cls)
    for tok in structural:
        out[tok] = 1.0
    raw_structural: dict[str, str] = {}
    for tok, cls in structural_tokens(raw).items():
        if tok not in structural:
            raw_structural.setdefault(tok, cls)
    for tok in raw_structural:
        out.setdefault(tok, RAW_JSON_WEIGHT)
    # A finding parameter also exposes its bare name, because triggers
    # legitimately name parameters in prose ("next, url, return, continue").
    # The alias is weak on purpose (PARAM_ALIAS_WEIGHT): it corroborates, it
    # does not decide — never overrides a token already at full weight. An
    # alias seen only in raw_json is weaker still.
    for tok, cls in structural.items():
        if cls == "param":
            out.setdefault(tok.partition(":")[2], PARAM_ALIAS_WEIGHT)
    for tok, cls in raw_structural.items():
        if cls == "param":
            bare = tok.partition(":")[2]
            out.setdefault(bare, PARAM_ALIAS_WEIGHT * RAW_JSON_WEIGHT)
    kind = str(finding.get("kind") or "").lower()
    if kind in _KIND_WORDS:
        for part in _TOKEN_RE.findall(kind):
            if part not in _WEB_VOCAB:
                out[part] = 1.0
    for tok, (weight, _cls) in _response_tokens(finding).items():
        out[tok] = max(out.get(tok, 0.0), weight)
    return out


def _finding_evidence_fields(finding: dict) -> dict[str, set[str]]:
    """token -> finding-field groups where it appeared.

    Groups are finding FIELDS ("value", "path" = endpoint_path, "kind",
    "raw" = raw_json), mirroring _finding_evidence source-for-source so the
    two can never disagree. Used only by the Tier A independence check: two
    Tier A tokens count as independent only if their field sets differ — the
    same path string echoed in value AND endpoint_path (or raw_json) is one
    signal written twice, not two signals.
    """
    out: dict[str, set[str]] = {}

    def tag(tokens, group: str) -> None:
        for tok in tokens:
            out.setdefault(tok, set()).add(group)

    value = str(finding.get("value") or "")
    if str(finding.get("kind") or "").lower() == "live_host":
        value = _live_host_value(value)
    path = str(finding.get("endpoint_path") or "")
    raw = _raw_for_generic_tokens(finding)
    head, tail = _value_parts(value)
    tag(_finding_tokens(head), "value")
    tag(structural_tokens(tail).keys(), "value")
    if not tail:
        # Scheme-bearing value: its structural units live in this field.
        tag([t for t in structural_tokens(value).keys()
             if t not in structural_tokens(tail).keys()], "value")
    tag(_finding_tokens(path), "path")
    tag(structural_tokens(path).keys(), "path")
    tag(_finding_tokens(raw), "raw")
    tag(structural_tokens(raw).keys(), "raw")
    for text, group in ((tail or value, "value"), (path, "path"),
                        (raw, "raw")):
        for tok, cls in structural_tokens(text).items():
            if cls == "param":
                out.setdefault(tok.partition(":")[2], set()).add(group)
    kind = str(finding.get("kind") or "").lower()
    if kind in _KIND_WORDS:
        for part in _TOKEN_RE.findall(kind):
            if part not in _WEB_VOCAB:
                out.setdefault(part, set()).add("kind")
    for tok in _response_tokens(finding):
        out.setdefault(tok, set()).add("response")
    return out


def _value_parts(value: str) -> tuple[str, str]:
    """Split the "host/path" value convention into (prose head, path tail).

    Endpoint findings are written "192.168.1.2/api/users/1" without a scheme;
    tokenizing that as prose leaks "api"/"users"/"web" as if they were words.
    """
    value = value or ""
    if "://" in value:
        return value, ""
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._:\[\]-]*)(/.*)$", value)
    if m and (m.group(1).islower() or "." in m.group(1) or ":" in m.group(1)):
        return m.group(1), m.group(2)
    return value, ""


def _finding_population_df(findings: list[dict]) -> dict[str, int]:
    """Document frequency of each evidence token across one scan's findings.

    Diagnostic entry point (labs harnesses). match_all builds the same table
    inline from the evidence dicts it already computed, so a token can never
    be "unknown to the population" (and therefore treated as maximally
    specific) simply because this builder and the scorer disagree — both are
    the pure function _finding_evidence over the same findings.
    """
    df: dict[str, int] = {}
    for f in findings:
        if str(f.get("kind") or "").lower() in _LEAD_KINDS:
            continue
        for tok in _finding_evidence(f):
            df[tok] = df.get(tok, 0) + 1
    return df


def _evidence_label(token: str, cls: str) -> str:
    if ":" not in token:
        return token
    _, _, bare = token.partition(":")
    suffix = {"hdr": "header", "param": "parameter", "cve": "cve",
              "tmpl": "path shape", "status": "status",
              "file": "file", "body": "body format"}.get(cls, cls)
    return f"{bare} ({suffix})"


def _leading_kind(finding: dict) -> bool:
    return str(finding.get("kind") or "").lower() in _LEAD_KINDS


def _main_tokens(finding: dict) -> set[str]:
    """Token set of the finding's MAIN fields (never raw_json)."""
    return set(_TOKEN_RE.findall(" ".join(
        [
            str(finding.get("kind", "")),
            str(finding.get("value", "")),
            str(finding.get("endpoint_path") or ""),
            str(finding.get("category", "")),
        ]
    ).lower()))


def _host_tech_names(tech: list | str | None) -> set[str]:
    """Tokenize host tech_stack software names with the matcher tokenizer."""
    if isinstance(tech, str):
        tech = [tech]
    out: set[str] = set()
    for entry in tech or []:
        if isinstance(entry, dict):
            entry = str(entry.get("software_name", "") or "")
        out.update(_TOKEN_RE.findall(str(entry or "").lower()))
    return out


def _applies(playbook: Playbook, kind: str, tech) -> bool:
    """16.1 hard filter. True = may fire; False = score 0, no suggestion.

    Tech entries match by exact token against the host's tech tokens
    (same tokenizer as the main matcher — never substring). Unknown-tech
    policy (deliberate precision-first design): a declared applies_to
    constraint with NO host tech data at all suppresses the suggestion.
    """
    app = playbook.applies_to
    if app is None:
        return True
    kinds = [str(k or "").strip().lower() for k in (app.kind or []) if str(k or "").strip()]
    if kinds and str(kind or "").lower() not in kinds:
        return False
    want = [str(t or "").strip().lower() for t in (app.tech or []) if str(t or "").strip()]
    if not want:
        return True
    if not tech:
        return False
    have = _host_tech_names(tech)
    for entry in want:
        need = [t for t in _TOKEN_RE.findall(entry) if len(t) >= 2]
        if need and all(t in have for t in need):
            return True
    return False


def _excluded(playbook: Playbook, main_tokens: set[str]) -> str | None:
    """16.1 negative triggers. Returns the killing entry or None.

    One entry suppresses when ALL of its tokens (len>=3, stopwords kept —
    the operator wrote them deliberately) sit in the finding's MAIN
    tokens. raw_json never participates (noise discipline).
    """
    for entry in playbook.exclude or []:
        toks = [t for t in _TOKEN_RE.findall(str(entry or "").lower()) if len(t) >= 3]
        if toks and all(t in main_tokens for t in toks):
            return str(entry)
    return None


def _suppressed(playbook: Playbook, finding: dict) -> bool:
    tech = finding.get("tech_stack")
    return _suppressed_tok(playbook, str(finding.get("kind", "")), tech,
                           _main_tokens(finding))


def _suppressed_tok(playbook: Playbook, kind: str, tech,
                    main_tokens: set[str]) -> bool:
    """Suppression with precomputed tokens (16.4 token cache path)."""
    if not _applies(playbook, kind, tech):
        return True
    return _excluded(playbook, main_tokens) is not None


# ---------------------------------------------------------------- 16.2 skill feedback
# "The model doesn't get trained — the repo does": counters, experience
# fingerprints, tiers and priors below are computed from data this project
# already collects (verdicts + approve/reject rows). Per-project only.

def tech_key(kind: str, tech_names) -> str:
    """Stats bucket for one finding: <kind>::<first-software-or-unknown>.

    Deterministic (alphabetically first software) so the same stack always
    lands in the same bucket. Capped — it is a KEY, not evidence.
    """
    if isinstance(tech_names, str):
        tech_names = [tech_names]
    names = sorted({str(t or "").strip().lower() for t in (tech_names or [])
                    if str(t or "").strip()})[:5]
    first = names[0] if names else "unknown"
    return f"{str(kind or '').lower() or 'unknown'}::{first}"[:100]


def tech_signature(tech_names) -> str:
    """Lowercase sorted 'name version' tokens for dedup snapshots (≤500)."""
    if isinstance(tech_names, str):
        tech_names = [tech_names]
    toks: set[str] = set()
    for entry in tech_names or []:
        if isinstance(entry, dict):
            name = str(entry.get("software_name", "") or "")
            ver = str(entry.get("version", "") or "")
            toks.add(f"{name} {ver}".strip().lower())
        else:
            toks.update(_TOKEN_RE.findall(str(entry or "").lower()))
    return " ".join(sorted(toks))[:500]


def host_tech_names(db_path: Path, hostname: str) -> list[str]:
    """Software names for one host (for stats keys + snapshots)."""
    try:
        rows = db.tech_for_host(db_path, hostname)
    except (OSError, ValueError):
        return []
    return [str(r.get("software_name", "") or "") for r in rows
            if str(r.get("software_name", "") or "")]


def tech_snapshot_for(db_path: Path, hostname: str) -> str:
    """Dedup snapshot: full name+version rows (never names-only — the
    reader compares against full rows, and the two must agree)."""
    try:
        rows = db.tech_for_host(db_path, hostname) if hostname else []
    except (OSError, ValueError):
        rows = []
    return tech_signature(rows)


def success_prior(confirmed: int, executed: int) -> float:
    """Beta-mean prior. Small-sample sensitivity is EXPECTED (documented in
    AGENTS.md 16.2): one failure on a tech visibly suppresses that tech."""
    return (confirmed + PRIOR_ALPHA) / (executed + PRIOR_ALPHA + PRIOR_BETA)


def effective_tier(yaml_tier: str, overall: dict | None) -> str:
    """max(YAML floor, stats-derived tier) — pure computation, zero writes."""
    base = _TIER_RANK.get(str(yaml_tier or "tested"), 1)
    stats_rank = 0
    if overall:
        if overall.get("confirmed", 0) >= SUCCESS_CONFIRMS_FOR_TRUSTED:
            stats_rank = 2
        elif overall.get("executed", 0) >= 1:
            stats_rank = 1
    rank = max(base, stats_rank)
    return {0: "draft", 1: "tested", 2: "trusted"}[rank]


def record_suggested(db_path: Path, playbook_id: str, kind: str, tech_names) -> None:
    """suggested++ on overall + tech-specific rows (called per suggestion)."""
    try:
        db.bump_playbook_stat(db_path, playbook_id, "overall", "suggested")
        key = tech_key(kind, tech_names)
        if key != "overall":
            db.bump_playbook_stat(db_path, playbook_id, key, "suggested")
    except (OSError, ValueError) as exc:
        log.warning("stat record failed for %s: %s", playbook_id, exc)


def record_executed(db_path: Path, playbook_id: str, kind: str, tech_names,
                    verdict: str, redacted_evidence: str, service_id=None, event_id=None) -> None:
    """A unique event changes overall exactly once; service stats are a dimension."""
    from app import services
    import uuid
    key = tech_key(kind, tech_names)
    inserted = services.record_execution(db_path,event_id or uuid.uuid4().hex,
                                         playbook_id,service_id,key,verdict)
    if inserted and verdict == "confirmed":
        marker = f"{key} :: {(redacted_evidence or '')[:200]}"
        db.add_playbook_experience(db_path,playbook_id,key,marker)


def record_rejected(db_path: Path, playbook_id: str, kind: str, tech_names) -> None:
    """rejected++ on overall + tech-specific rows (called per rejection)."""
    try:
        db.bump_playbook_stat(db_path, playbook_id, "overall", "rejected")
        key = tech_key(kind, tech_names)
        if key != "overall":
            db.bump_playbook_stat(db_path, playbook_id, key, "rejected")
    except (OSError, ValueError) as exc:
        log.warning("stat record failed for %s: %s", playbook_id, exc)


def _deduped(project: Project, hostname: str, playbook_id: str, service_id=None) -> bool:
    """True when a prior CONFIRMED/NOT_FOUND execution covers current tech.

    inconclusive/error rows never dedup (re-trying after a fix is
    legitimate). Tech change since execution re-opens the suggestion.
    """
    current = ""
    try:
        if hostname:
            current = tech_signature(db.tech_for_host(project.db_path, hostname))
        if service_id is not None:
            from app.services import snapshot
            current = snapshot(project.db_path,service_id)
        priors = db.prior_executions(project.db_path, hostname, playbook_id,service_id)
    except (OSError, ValueError):
        return False
    for row in priors:
        m = _VERDICT_RE.search(str(row.get("result") or ""))
        if not m or m.group(1) not in ("confirmed", "not_found"):
            continue
        if (str(row.get("tech_snapshot") or "") == current):
            return True
    return False


def exclude_prompt_for(project: Project, match: dict) -> str | None:
    """Pattern proposal when (playbook × tech/kind) was rejected 3x, else None.

    The proposal defaults to the finding kind (narrow, safe) — the operator
    edits or dismisses it; approval writes via append_exclude_pattern().
    """
    try:
        stats = db.get_playbook_stats(project.db_path, match["playbook_id"])
    except (OSError, ValueError, KeyError):
        return None
    tech_names = host_tech_names(project.db_path, match.get("hostname", ""))
    key = tech_key(match.get("kind", ""), tech_names)
    row = stats.get(key, {})
    if row.get("rejected", 0) < REJECTS_FOR_EXCLUDE_PROMPT:
        return None
    return str(match.get("kind", "")).strip() or None


def match_score(playbook: Playbook, finding: dict) -> tuple[float, list[str]]:
    """One pair, scored with a one-playbook corpus (no scan population).

    Diagnostic/test entry point: specificity is the playbook-corpus one and
    every token is equally rare, so this is the most permissive form of the
    same evidence score. Production matching goes through match_all, which
    also weighs tokens against the scan's finding population.
    """
    model = build_corpus_model([playbook])
    ind_kws = keywords_of(playbook.trigger.indicator)
    for tok in playbook.keywords:
        if tok not in ind_kws:
            ind_kws.append(tok)
    ctx_kws = keywords_of(playbook.trigger.context)
    if not ind_kws and not ctx_kws:
        return 0.0, []
    main_tokens = _main_tokens(finding)
    json_tokens = set(_TOKEN_RE.findall(str(finding.get("raw_json") or "").lower()))
    return _score_with(playbook, str(finding.get("kind", "")),
                       finding.get("tech_stack"),
                       ind_kws, ctx_kws, main_tokens, json_tokens,
                       model=model, evidence=_finding_evidence(finding),
                       evidence_fields=_finding_evidence_fields(finding),
                       identity_tokens=_tech_identity_tokens(finding))


def _tech_identity_tokens(finding: dict) -> set[str]:
    """Tokens of the SOFTWARE half of a tech finding's value.

    ``tech_fingerprint`` writes values like ``server-header: Apache/2.4.6``.
    Only the payload after the label names software; the label itself
    ("server", "header") is a field name and must not be elevated to Tier B.
    """
    value = str(finding.get("value") or "")
    payload = value.split(":", 1)[1] if ":" in value and "://" not in value else value
    return set(_TOKEN_RE.findall(payload.lower()))


def _tier_gate(matched: list[tuple[str, str, set[str]]]) -> bool:
    """True = this pair may be suggested. THE threshold (2026-10-24):

    `matched` is (token, tier-class, finding-field-groups) per evidence hit.
    - Tier B (hdr/cve/tmpl/param/file/status — the mechanism, not a word):
      ONE hit suffices, from any field.
    - Tier A (prose/seg — route words): needs TWO DISTINCT tokens whose
      field sets DIFFER. The same path string echoed in value AND
      endpoint_path (or raw_json) is one signal written twice, so identical
      field sets never pass however many fields repeat the token.
    A lone route word ("login", "admin", "root" in one field) therefore
    scores 0.0 no matter what the accumulated score would have been: the
    gate runs after scoring and zeroes failing pairs. Score >= threshold is
    still required separately — the gate is necessary, not sufficient.
    Signal overrides and the operator force-list bypass this gate (an
    override IS a live Tier B signal; a force-list entry is the operator's
    own decision). Suppression still wins over everything.
    """
    strong_b = [(tok, frozenset(fields)) for tok, cls, fields in matched
                if cls in TIER_B_CLASSES and cls != "status"]
    if strong_b:
        return True
    # A status code alone is NOT a Tier B admission: "HTTP 200" is true of
    # almost every live page, so it can corroborate but never decide. It
    # admits only with another token observed in a DIFFERENT field group —
    # "[200]" from live_hosts is evidence about the host root, never about a
    # route whose title merely contains a trigger word.
    status_hits = [(tok, frozenset(fields)) for tok, cls, fields in matched
                   if cls == "status"]
    # Corroboration requires a NON-status structural hit. A live_host's "[200]"
    # plus a route word used to pass because "any other class" included Tier A,
    # which is the same single-generic-word failure the 2026-10-23 review found
    # (21/100 drafts firing on one word). Status now only ever supports real
    # structural evidence.
    if status_hits and any(cls in TIER_B_CLASSES and cls != "status"
                           for _, cls, _ in matched):
        return True
    tier_a = []
    for tok, cls, fields in matched:
        if cls not in TIER_A_CLASSES:
            continue
        # The finding's KIND is shared by every finding of that kind, so it
        # cannot independently corroborate anything: "tech_fingerprint" gives
        # both "tech" and "fingerprint" to every tech finding. Drop that group
        # before counting independent evidence.
        fieldset = frozenset(fields) - {"kind"}
        if fieldset:
            tier_a.append((tok, fieldset))
    seen: dict[str, set[frozenset]] = {}
    for tok, fieldset in tier_a:
        seen.setdefault(tok, set()).add(fieldset)
    tokens = list(seen)
    if len(tokens) < 2:
        return False
    fieldsets = {fs for sets in seen.values() for fs in sets}
    return len(fieldsets) >= 2


def _score_with(playbook: Playbook, kind: str, tech,
                ind_kws: list[str], ctx_kws: list[str],
                main_tokens: set[str], json_tokens: set[str],
                model: dict | None = None,
                evidence: dict[str, float] | None = None,
                evidence_fields: dict[str, set[str]] | None = None,
                identity_tokens: set[str] | None = None
                ) -> tuple[float, list[str]]:
    """Evidence score for one playbook x finding pair.

    16.4 keeps the per-finding/per-playbook work out of this function: the
    corpus model (playbook inventories) and the finding's evidence dict are
    built once per load / once per finding and passed in.

    model=None keeps the legacy count-ratio for callers that have no corpus
    (it is still what the 7-argument tests measure); every production path
    passes a model and gets the evidence score.

    Evidence-tier threshold (enforced, not described): after scoring, the
    pair must pass _tier_gate — >=1 Tier B hit, or >=2 distinct Tier A
    tokens in differing field sets — or the score is zeroed and nothing is
    suggested. See _tier_gate for the exact rule.
    """
    if _suppressed_tok(playbook, kind, tech, main_tokens):
        return 0.0, []

    if model is None or evidence is None:
        def weight(kws, field_weight):
            main = [k for k in kws if k in main_tokens]
            rest = [k for k in kws if k not in main_tokens and k in json_tokens]
            return (field_weight * (len(main) + RAW_JSON_WEIGHT * len(rest)),
                    main, rest)

        ind_score, ind_main, ind_json = weight(ind_kws, 1.0)
        ctx_score, ctx_main, ctx_json = weight(ctx_kws, 0.5)
        denom = len(ind_kws) + 0.5 * len(ctx_kws)
        score = (ind_score + ctx_score) / denom if denom else 0.0
        matched = (list(ind_main) + [f"{c} (context)" for c in ctx_main]
                   + [f"{k} (raw_json)" for k in ind_json]
                   + [f"{c} (context, raw_json)" for c in ctx_json])
        return score, matched

    if _leading_kind({"kind": kind}):
        return 0.0, []
    inventory = model["inventory"].get(playbook.id)
    if not inventory:
        return 0.0, []
    df, n = model["df"], model["n"]
    fdf, nf = model["finding_df"], model["finding_n"]
    keep = 1.0
    matched: list[tuple[float, str, str, str]] = []
    for token, (field_weight, cls) in inventory.items():
        find_mult = evidence.get(token)
        if find_mult is None:
            continue
        specificity = min(_specificity(df, n, token),
                          _population_specificity(fdf, nf, token))
        # One convex curve for every class (see SPECIFICITY_EXPONENT): rare
        # tokens stay strong, ubiquitous ones collapse faster. The class
        # multiplier below this line is what still separates a path segment
        # from the same word in prose.
        specificity **= SPECIFICITY_EXPONENT
        p = min(EVIDENCE_MAX, EVIDENCE_BASE * specificity * field_weight
                * EVIDENCE_CLASS_MULTIPLIER.get(cls, 1.0) * find_mult)
        if p <= 0:
            continue
        keep *= (1.0 - p)
        matched.append((p, token, cls, _evidence_label(token, cls)))
    if evidence_fields is None:
        evidence_fields = {}
    # A fingerprint/version finding (kind=tech) is structural evidence for
    # the software identity it names: the tech name is a Tier B signal, not
    # a route word. Only tokens actually present in the finding's own main
    # fields are elevated.
    tier_hits = []
    identity = identity_tokens or set()
    for _, token, cls, _ in matched:
        if cls in TIER_A_CLASSES and token in main_tokens:
            # `server-header: Apache/2.4.6` names software ("apache",
            # "2.4.6"): structural. The label half ("server", "header") is a
            # field name, so it stays prose — otherwise every tech banner
            # would make "server" and "header" look like mechanisms.
            if token == kind.lower() or (kind.lower() == "tech" and identity
                                         and token in identity):
                cls = "tech"
        tier_hits.append((token, cls, evidence_fields.get(token, set())))
    if not _tier_gate(tier_hits):
        return 0.0, []
    matched.sort(key=lambda item: -item[0])
    out = []
    for _, token, cls, label in matched:
        tier = "Tier B" if cls in TIER_B_CLASSES else "Tier A"
        out.append(f"{label} [{tier}]")
    return 1.0 - keep, out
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
            "playbook %s sets auto_try=true — operator override recorded; execution still requires approval (auto execution not implemented)", pb.id
        )
    return pb, None


def load_playbooks(playbooks_dir: Path | None = None) -> list[Playbook]:
    """Hot-reload: read every *.yaml fresh. Invalid files are skipped + warned."""
    valid, invalid = load_playbooks_with_errors(playbooks_dir)
    for name, err in invalid:
        log.warning("playbook %s skipped: %s", name, err)
    return valid


def _library_dirs(base: Path | None = None) -> list[Path]:
    """Library dirs in load order. Explicit base = that dir only (tests);
    default = shipped library + machine-owned drafts (16.1)."""
    if base is not None:
        return [base]
    return [PLAYBOOKS_DIR, PLAYBOOKS_DRAFTS_DIR]


def load_playbooks_with_errors(
    playbooks_dir: Path | None = None,
) -> tuple[list[Playbook], list[tuple[str, str]]]:
    """Like load_playbooks, but also returns [(filename, error)] for bad files
    so the library page can show them for operator repair."""
    loaded: list[Playbook] = []
    bad: list[tuple[str, str]] = []
    seen_ids: set[str] = set()
    for d in _library_dirs(playbooks_dir):
        if not d.exists():
            continue
        for path in sorted(d.glob("*.yaml")):
            pb, err = _load_one(path)
            if pb is None:
                bad.append((f"{d.name}/{path.name}", err or "unknown error"))
                continue
            if pb.id in seen_ids:
                bad.append((f"{d.name}/{path.name}",
                            f"duplicate id {pb.id!r} — first file wins"))
                continue
            seen_ids.add(pb.id)
            loaded.append(pb)
    if not loaded and playbooks_dir is None:
        log.warning("no playbooks loaded — no suggestions")
    log.info("playbook loader: %d valid, %d invalid", len(loaded), len(bad))
    return loaded, bad


def host_tech_map(db_path: Path, hostnames) -> dict[str, list[str]]:
    """hostname(lower) -> [software names] for applies_to filtering.

    One tech_for_host call per host; hosts with no rows map to [] (unknown
    — applies_to declares fail-closed on that).
    """
    out: dict[str, list[str]] = {}
    for host in dict.fromkeys(str(h or "").lower() for h in hostnames):
        if not host:
            continue
        try:
            rows = db.tech_for_host(db_path, host)
        except (OSError, ValueError):
            rows = []
        out[host] = [str(r.get("software_name", "") or "") for r in rows
                     if str(r.get("software_name", "") or "")]
    return out


def service_tech_map(db_path, findings):
    from app.services import tech_for_service
    result=host_tech_map(db_path,[f.get("hostname","") for f in findings])
    for sid in {f.get("service_id") for f in findings if f.get("service_id") is not None}:
        result[f"service:{sid}"]=[row["software_name"] for row in tech_for_service(db_path,sid)]
    return result


def _raw_obj(finding: dict) -> dict:
    try:
        raw = json.loads(finding.get("raw_json") or "{}")
    except (ValueError, TypeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _password_reset_path(finding: dict, raw: dict) -> bool:
    """Structural password-reset endpoint shape (forgot/reset + password)."""
    path = str(raw.get("path") or finding.get("endpoint_path")
               or finding.get("value") or "")
    words = {w for w in _TOKEN_RE.findall(path.split("?", 1)[0].lower()) if w}
    return bool(words & {"forgot", "reset"}) and bool(
        words & {"password", "passwd", "forgot", "reset"})


def _fuzz_anomaly(raw: dict) -> str | None:
    """One measurable response anomaly, or None. No timing data exists in the
    fuzz pipeline, so this deliberately checks only stored signals."""
    if str(raw.get("evidence") or "").strip():
        return "content-signature"
    try:
        status = int(raw.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    if 500 <= status <= 599:
        return "server-error"
    base = raw.get("baseline") if isinstance(raw.get("baseline"), dict) else {}
    try:
        if base.get("status") is not None and int(base["status"]) != status:
            return "status-change"
        if base.get("length") is not None and int(base["length"]) != int(
                raw.get("length")):
            return "length-delta"
    except (TypeError, ValueError):
        pass
    return None


def signal_override(playbook_id: str, finding: dict) -> str | None:
    """Return the matching override-rule name, or None.

    Two bounded rules:
    - fuzz_hit carrying ``vuln_class`` PLUS a stored anomaly (verified content
      signature, 5xx, or a status/length delta from the calibration baseline)
      -> that class's playbook.
    - endpoint/discovered_param on a password-reset-shaped path -> any playbook
      whose id names password/forgot-reset poisoning (e.g. the host-header
      reset draft).
    """
    kind = str(finding.get("kind") or "")
    if kind not in _OVERRIDE_KINDS:
        return None
    raw = _raw_obj(finding)
    if kind == "fuzz_hit":
        cls = str(raw.get("vuln_class") or "").lower()
        if cls and FUZZ_CLASS_PLAYBOOKS.get(cls) == playbook_id:
            anomaly = _fuzz_anomaly(raw)
            if anomaly:
                return f"fuzz-class-anomaly:{cls}:{anomaly}"
        return None
    if (_PASSWORD_RESET_PLAYBOOK_RE.search(playbook_id or "")
            and _password_reset_path(finding, raw)):
        return "password-reset-endpoint"
    return None


def match_all(
    playbooks: list[Playbook], findings: list[dict],
    tech_map: dict[str, list[str]] | None = None,
    stats: dict[tuple[str, str], dict] | None = None,
    boosts: dict[str, tuple[float, str]] | None = None,
    forced: set[tuple[str, str]] | None = None,
) -> list[Suggestion]:
    """Match with optional per-host tech (applies_to) and priors (16.2).

    tech_map=None preserves legacy behavior exactly (unknown tech for all —
    harmless today since every shipped applies_to is explicit).
    stats=None (or rows below the A-23 execution gate) keeps scores
    identical to match_score (neutral prior 1.0).
    boosts: hostname -> (multiplier, note); A-28 ordering ONLY — the
    reported score never changes and the threshold filter runs first.
    forced: (playbook_id, kind) pairs already operator-approved on this
    project (A-23 force-list) — bypass the keyword gate and prior filter.
    Signal overrides (``signal_override``) bypass the same two gates for one
    explicit live signal and mark the reason; suppression is never bypassed.
    Rank: tier desc, then A-29 order key (prior x dismiss x boost) desc —
    tier NEVER hides, only orders (Hard Rules).

    16.4: each finding's token sets AND each playbook's keyword lists are
    computed ONCE here (not once per comparison) — the >10k-library path.
    A-24 declared `keywords:` ride the indicator bucket (explicit short
    tokens); A-31: offline.miners keyword dicts stay OUT of matching by
    design — kind/value/endpoint_path/category (plus raw_json at 0.25).
    """
    pbkws: list[tuple] = []
    for pb in playbooks:
        ind_kws = keywords_of(pb.trigger.indicator)
        for tok in pb.keywords:
            if tok not in ind_kws:
                ind_kws.append(tok)
        ctx_kws = keywords_of(pb.trigger.context)
        if ind_kws or ctx_kws:
            pbkws.append((pb, ind_kws, ctx_kws))
    forced = forced or set()
    boosts = boosts or {}
    # 2026-10-22: build the corpus model and the scan's finding population
    # ONCE. Every score below is evidence accumulated against both.
    model = build_corpus_model(playbooks)
    # One evidence dict per finding — NEVER per playbook x finding pair
    # (16.4). The population df and every pair comparison below read the SAME
    # dicts, so the two can never disagree about what a finding exposed.
    # Lead-kind findings can only ever score 0.0, so they are not tokenized.
    # Dicts are released as their finding is scored (evidence_list[i] = None).
    evidence_list: list[dict[str, float] | None] = [
        None if _leading_kind(f) else _finding_evidence(f) for f in findings]
    fields_list: list[dict[str, set[str]]] = [
        {} if _leading_kind(f) else _finding_evidence_fields(f)
        for f in findings]
    fdf: dict[str, int] = {}
    for ev in evidence_list:
        for tok in ev or ():
            fdf[tok] = fdf.get(tok, 0) + 1
    model["finding_df"] = fdf
    model["finding_n"] = sum(1 for ev in evidence_list if ev is not None)
    scored_all: list[tuple[int, float, Suggestion, Playbook]] = []
    for i, f in enumerate(findings):
        host = str(f.get("hostname", "")).lower()
        kind = str(f.get("kind", ""))
        service_id = f.get("service_id")
        lookup = f"service:{service_id}" if service_id is not None else host
        tech = tech_map.get(lookup, []) if tech_map is not None else None
        main_tokens = _main_tokens(f)
        json_tokens = set(_TOKEN_RE.findall(str(f.get("raw_json") or "").lower()))
        evidence = evidence_list[i] or {}
        evidence_list[i] = None
        ev_fields = fields_list[i]
        fields_list[i] = {}
        boost, boost_note = boosts.get(host, (1.0, ""))
        for pb, ind_kws, ctx_kws in pbkws:
            # Safety suppression (applies_to / exclude) is NEVER bypassed by
            # the force-list — only the keyword threshold and the prior.
            if _suppressed_tok(pb, kind, tech, main_tokens):
                continue
            force = (pb.id, kind) in forced
            override = signal_override(pb.id, f)
            score, matched = _score_with(pb, kind, tech, ind_kws, ctx_kws,
                                         main_tokens, json_tokens,
                                         model=model, evidence=evidence,
                                         evidence_fields=ev_fields,
                                         identity_tokens=_tech_identity_tokens(f))
            if score < SUGGEST_THRESHOLD and not force and not override:
                continue
            prior, prior_note = _prior_for(stats, pb.id, kind, tech, service_id)
            effective = score * prior
            if effective < SUGGEST_THRESHOLD and not force and not override:
                log.debug("suppressed by prior: %s on %s kind=%s "
                          "(score %.2f x prior %.2f)", pb.id, host, kind,
                          score, prior)
                continue
            dismiss, dismiss_note = _dismiss_factor(
                stats, pb.id, kind, tech, service_id)
            order = effective * dismiss * boost
            prefix = "force-listed (operator-approved here); " if force else ""
            if override:
                prefix += f"[signal-override: {override}] "
            reason = (
                f"{prefix}matched {len(matched)} keyword(s) "
                f"[{', '.join(matched)}] (score {score:.2f}"
                f" x prior {prior:.2f}{prior_note}{dismiss_note}{boost_note}"
                f" = {order:.2f})"
            )
            tier = effective_tier(pb.tier, (stats or {}).get((pb.id, "overall")))
            scored_all.append((_TIER_RANK[tier], order, Suggestion(
                finding_id=int(f["id"]), service_id=service_id,
                hostname=str(f.get("hostname", "")),
                finding_value=str(f.get("value", "")),
                playbook_id=pb.id,
                severity=pb.severity,
                score=round(effective, 4),
                matched=matched,
                reason=reason,
                tool_hint=pb.tool_hint,
            ), pb))
    scored_all.sort(key=lambda t: (-t[0], -t[1]))
    return [s for _, _, s, _ in scored_all]


def _stat_row(stats: dict[tuple[str, str], dict] | None, playbook_id: str,
              kind: str, tech: list[str] | None, service_id=None
              ) -> tuple[dict | None, str]:
    """Most specific stat row with any signal (executions or dismissals)."""
    if not stats:
        return None, ""
    key = tech_key(kind, tech or [])
    if service_id is not None:
        row = stats.get((playbook_id, f"service:{service_id}:{key}"))
        if row and row.get("executed", 0) + row.get("rejected", 0) > 0:
            return row, f" [service {service_id} {key}]"
    row = stats.get((playbook_id, key))
    if row and row.get("executed", 0) + row.get("rejected", 0) > 0:
        return row, f" [{key}]"
    row = stats.get((playbook_id, "overall"))
    if row and row.get("executed", 0) + row.get("rejected", 0) > 0:
        return row, " [overall]"
    return None, ""


def _prior_for(stats: dict[tuple[str, str], dict] | None, playbook_id: str,
               kind: str, tech: list[str] | None, service_id=None) -> tuple[float, str]:
    """(prior, note). Tech-specific row wins, else overall, else neutral.

    A-23 execution gate: a prior may FILTER only once the row has at least
    PRIOR_MIN_EXECUTIONS executions. One not_found (e.g. a WAF 403 read as
    "not vulnerable") must not hide a correct playbook.
    """
    row, note = _stat_row(stats, playbook_id, kind, tech, service_id)
    if not row:
        return 1.0, ""
    executed = int(row.get("executed", 0) or 0)
    confirmed = int(row.get("confirmed", 0) or 0)
    if executed < PRIOR_MIN_EXECUTIONS:
        return 1.0, (f"{note} ({confirmed}/{executed} — below the "
                     f"{PRIOR_MIN_EXECUTIONS}-execution gate)")
    return success_prior(confirmed, executed), f"{note} {confirmed}/{executed}"


def _dismiss_factor(stats: dict[tuple[str, str], dict] | None,
                    playbook_id: str, kind: str, tech: list[str] | None,
                    service_id=None) -> tuple[float, str]:
    """A-29: operator dismissals downweight ORDERING only (never the score,
    never the threshold). Beta-style factor with rejections as failures."""
    row, note = _stat_row(stats, playbook_id, kind, tech, service_id)
    if not row:
        return 1.0, ""
    rejected = int(row.get("rejected", 0) or 0)
    if rejected <= 0:
        return 1.0, ""
    confirmed = int(row.get("confirmed", 0) or 0)
    factor = ((confirmed + PRIOR_ALPHA)
              / (confirmed + rejected + PRIOR_ALPHA + PRIOR_BETA))
    return factor, f" x dismiss {factor:.2f}{note} ({rejected} rejected)"


def exploit_ordering_boost(project_name: str, software_names,
                           watchlist_path: Path | None = None
                           ) -> tuple[float, str]:
    """A-28: KEV / EPSS ordering-only boost, bounded by EXPLOIT_BOOST_MAX.

    Reads the global watchlist for THIS project's software names; any
    unacknowledged KEV alert → the cap, else 1 + 0.5*EPSS. No data or any
    error → neutral 1.0. This never changes a score and never admits a
    suggestion below SUGGEST_THRESHOLD (filter runs before ordering).
    """
    names = sorted({str(n or "").strip().lower()
                    for n in (software_names or []) if str(n or "").strip()})
    if not names or not str(project_name or "").strip():
        return 1.0, ""
    try:
        from app.watchlist import store

        signal = store.software_exploit_signal(project_name, names,
                                               db_path=watchlist_path)
    except (ImportError, OSError, ValueError) as exc:
        log.debug("watchlist boost unavailable: %s", exc)
        return 1.0, ""
    if signal.get("kev"):
        return EXPLOIT_BOOST_MAX, f" [KEV ordering x{EXPLOIT_BOOST_MAX:.2f}]"
    epss = float(signal.get("epss") or 0.0)
    if epss <= 0:
        return 1.0, ""
    boost = min(EXPLOIT_BOOST_MAX,
                1.0 + (EXPLOIT_BOOST_MAX - 1.0) * min(epss, 1.0))
    return boost, f" [EPSS {epss:.2f} ordering x{boost:.2f}]"


def _suggestion_endpoint_key(finding: dict) -> tuple[str, str, str, str]:
    """GLM 5.4 canonical key: (scheme, host, lower(path-without-query), param).

    endpoint_path keeps case and query variants, so one collector run can
    match the same real endpoint repeatedly under distinct raw paths; this
    key folds those into one suggestion slot without touching displayed
    values. Empty-host keys are ignored by the caller (unrelated findings).
    """
    raw: dict = {}
    try:
        raw = json.loads(finding.get("raw_json") or "{}")
    except (ValueError, TypeError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    host = str(raw.get("host") or finding.get("hostname") or "").lower()
    path = str(raw.get("path") or finding.get("endpoint_path") or "")
    path = path.split("?", 1)[0].lower()
    param = str(raw.get("param") or "").strip().lower()
    scheme = str(raw.get("scheme") or "").lower()
    return (scheme, host, path, param)


def match_and_record(
    project: Project, scan_id: int, playbooks_dir: Path | None = None
) -> list[Suggestion]:
    """Load (hot), match this scan's findings, record status='suggested' rows."""
    playbooks = load_playbooks(playbooks_dir)
    if not playbooks:
        return []
    findings = db.get_scan_findings(project.db_path, scan_id)
    by_id = {f.get("id"): f for f in findings}
    tech_map = service_tech_map(project.db_path, findings)
    try:
        stats = db.get_all_playbook_stats(project.db_path)
    except (OSError, ValueError):
        stats = {}
    try:
        forced = db.approved_playbook_kinds(project.db_path)
    except (OSError, ValueError):
        forced = set()
    boosts: dict[str, tuple[float, str]] = {}
    for host, names in tech_map.items():
        if host.startswith("service:") or not names:
            continue
        boosts[host] = exploit_ordering_boost(project.name, names)
    suggestions = match_all(playbooks, findings, tech_map, stats,
                            boosts=boosts, forced=forced)
    seen: set[tuple[int, str]] = set()
    seen_canonical: set[tuple[str, tuple[str, str, str, str]]] = set()
    recorded = 0
    kept: list[Suggestion] = []
    for s in suggestions:
        key = (s.finding_id, s.playbook_id)
        if key in seen:
            continue
        seen.add(key)
        # A-26 canonical dedup (GLM 5.4): the best-scored match for one real
        # endpoint (scheme+host+lower(path)+param) wins; path/case/query
        # variants of the same endpoint do not re-enter the review queue.
        # Suggestions are score-ordered, so the first hit is the strongest.
        canon = _suggestion_endpoint_key(by_id.get(s.finding_id, {}))
        if canon[1] and canon[2]:  # host + recorded path — a real endpoint
            dedup_key = (s.playbook_id, canon)
            if dedup_key in seen_canonical:
                log.info("dedup: skipping %s on %s (canonical endpoint already "
                         "suggested this run)", s.playbook_id, s.hostname)
                continue
            seen_canonical.add(dedup_key)
        # 16.2 dedup: a prior confirmed/not_found execution on unchanged
        # tech already answered this — do not re-suggest it.
        if _deduped(project, s.hostname, s.playbook_id,s.service_id):
            log.info("dedup: skipping %s on %s (prior verdict, tech unchanged)",
                     s.playbook_id, s.hostname)
            continue
        kept.append(s)
        try:
            is_new = not db.match_exists(project.db_path, s.finding_id,
                                         s.playbook_id)
            db.add_match(
                project.db_path, s.finding_id, s.playbook_id,
                status="suggested", result=s.reason,
            )
            recorded += 1
            if not is_new:
                continue  # repeat run: row already there, do not recount
            finding = by_id.get(s.finding_id, {})
            record_suggested(project.db_path, s.playbook_id,
                             finding.get("kind", ""),
                             tech_map.get(f"service:{s.service_id}" if s.service_id is not None else s.hostname.lower(), []))
        except (OSError, ValueError) as exc:
            log.error("could not record match %s: %s", key, exc)
    log.info(
        "playbook engine: %d suggestions recorded for scan %d "
        "(%d findings x %d playbooks)",
        recorded, scan_id, len(findings), len(playbooks),
    )
    return kept


_YAML_WRITE_LOCK = threading.Lock()


def find_playbook_file(playbook_id: str) -> Path | None:
    """Locate the YAML file behind an id across both library dirs."""
    if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", playbook_id or ""):
        return None
    for d in _library_dirs(None):
        try:
            candidate = (d / f"{playbook_id}.yaml").resolve()
        except (OSError, ValueError):
            continue
        try:
            if candidate.parent != d.resolve() or not candidate.is_file():
                continue
        except (OSError, ValueError):
            continue
        return candidate
    return None


def append_exclude_pattern(playbook_id: str, pattern: str) -> Path:
    """16.2 negative memory: THE ONLY runtime YAML-write path in Udjat.

    Preconditions enforced here (never trust the caller): non-empty
    tokenizable pattern, lock held for the whole read-modify-write, FULL
    Pydantic validation of the new content IN MEMORY before touching
    disk, atomic temp-file + os.replace, one .bak kept, reload +
    re-validate after the replace with .bak RESTORE on any failure.
    Raises ValueError/OSError with operator-readable messages.
    """
    toks = [t for t in _TOKEN_RE.findall(str(pattern or "").lower()) if len(t) >= 3]
    if not toks:
        raise ValueError("pattern must contain at least one 3+ char token")
    if len(str(pattern)) > 200:
        raise ValueError("pattern is over 200 chars")
    with _YAML_WRITE_LOCK:
        path = find_playbook_file(playbook_id)
        if path is None:
            raise ValueError(f"unknown playbook {playbook_id!r}")
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ValueError(f"cannot re-read {path.name}: {exc}")
        if not isinstance(data, dict):
            raise ValueError(f"{path.name} is not a YAML mapping")
        existing = [str(e or "").strip() for e in (data.get("exclude") or [])
                    if str(e or "").strip()]
        if str(pattern).strip() not in existing:
            existing.append(str(pattern).strip())
        data["exclude"] = existing[:50]
        try:
            Playbook.model_validate(data)  # in-memory gate before disk
        except ValidationError as exc:
            raise ValueError(f"would invalidate {path.name}: {exc.errors()[0]['msg']}"
                             if exc.errors() else f"would invalidate {path.name}")
        bak = path.parent / (path.name + ".bak")
        tmp = path.parent / f"{path.name}.tmp-{os.getpid()}"
        try:
            tmp.write_text(yaml.safe_dump(data, sort_keys=False,
                                           allow_unicode=True), encoding="utf-8")
            shutil.copy2(path, bak)
            os.replace(tmp, path)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        pb, err = _load_one(path)
        if pb is None or pb.id != playbook_id:
            try:
                shutil.copy2(bak, path)
            except OSError:
                pass
            raise ValueError(f"post-write validation failed ({err}) — restored backup")
        log.info("exclude pattern saved to %s (+.bak kept)", path.name)
        return path
