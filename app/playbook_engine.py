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
- strong body formats (2026-10-25): a complete document fingerprint
  (phpinfo table, git-config file, Prometheus exposition, directory listing,
  /etc/passwd row, ...) is sufficient ALONE and floors the score at
  SUGGEST_THRESHOLD. Weak formats and every non-body signal keep the normal
  combination rule. See STRONG_BODY_FORMATS and _score_with.
"""

from __future__ import annotations

from functools import lru_cache

import binascii
import base64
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
from app.inputs import GENERIC_FORM_NAMES as _GENERIC_FORM_NAMES
from app.inputs import STRONG_FORM_PARAMS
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
# A software version (2.4.49, 1.2, 10.0.19041). Kept whole on the finding side
# because the tokenizer above splits it into parts the floor then discards.
_VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}")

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
    "form": 0.90,      # a field inside a <form> (name + input type)
    "cookie": 1.25,    # cookie attribute flag ("cookie:no-samesite")
    "capability": 1.30,  # a module's first-hand capability observation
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
                              "status", "tech", "body", "form", "cookie",
                              "hdr-absent", "robots", "cache", "capability"})
TIER_A_CLASSES = frozenset({"prose", "seg"})
# Structural tokens that are true of almost every response and therefore can
# corroborate but never decide a match. `status` was the first (a bare 200 says
# nothing about a route). `hdr:location` is the second, for the same reason:
# every session-gated app answers 302 + Location, so "this route redirects" is
# not evidence that a *feature* (2FA, OAuth, SSO) exists. Measured on
# PracticeC.shop 2026-10-28: `/login` + one redirect header admitted
# opencode2-2fa-simple-bypass at 0.4985 (+0.1485 over threshold) on a shop with
# no second factor anywhere. `hdr:set-cookie` was already refused at the
# tokenizer for the same reason.
# Status tokens are spelled `status:200` / `status:2xx`, so class membership —
# not this set — is what excludes them (see _tier_gate). The entry "status" is
# kept because a bare literal can still arrive from a finding value.
_NON_DECIDING_TOKENS = frozenset({"status", "hdr:location"})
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
# Inventory findings describe what a page CONTAINS (a DOM sink), not a weakness
# of the route. They can never match, and they must not enter the corpus
# population either: a sink name counted as a finding would move the specificity
# of unrelated tokens and shift suggestions elsewhere by mere presence. Kept
# separate from _LEAD_KINDS because the reason is different (not an OSINT lead,
# just not evidence), while the treatment is identical.
_INVENTORY_KINDS = frozenset({"js_sink"})
# Only asset-shaped kind names contribute their words as evidence. Taxonomy
# labels (tech, waf, mail_hygiene, saas_tool) are collector bookkeeping; their
# words must never satisfy a trigger ("tech" matching "tech_fingerprint").
_KIND_WORDS = frozenset({"live_host", "fuzz_hit", "endpoint"})
# Protocol/markup vocabulary: describes HTTP itself, never a weakness.
# --- draft identity gate (2026-11-07) ---------------------------------------
# A draft is untested, so its trigger must name something the finding actually
# shows. These words appear in the prose of almost every finding and therefore
# cannot identify a product or a technique. Measured on PracticeC: 40 of 48
# suggestions came from drafts matching words like "access", "check" and "api"
# inside the human-readable value — a Joomla CVE was suggested on the finding
# "Access log is downloadable" because its trigger contained "access" and
# "check", and an Ivanti CVE on "Administrative application configuration is
# public" because of "configuration"/"authentication".
_DRAFT_GENERIC = frozenset({
    "api", "get", "post", "put", "delete", "head", "options", "http", "https",
    "user", "users", "access", "check", "checks", "key", "keys", "policy",
    "config", "configuration", "server", "public", "private", "error",
    "errors", "exposed", "exposure", "enabled", "disabled", "missing",
    "present", "found", "value", "values", "data", "path", "paths", "host",
    "hosts", "service", "services", "endpoint", "endpoints", "request",
    "response", "test", "tests", "probe", "scan", "detect", "detection",
    "vulnerability", "vulnerable", "security", "application", "web", "site",
    "admin", "login", "session", "token", "content", "page", "form", "file",
    "files", "information", "disclosure", "list", "listing", "directory",
    "source", "code", "string", "input", "output", "name", "names", "id",
    "ids", "number", "type", "types", "status", "header", "headers",
    "cookie", "cookies", "method", "methods", "version", "default", "custom",
    "based", "using", "allow", "allowed", "reports", "report", "leak",
    "rest", "broad", "wp", "docs", "doc",
    # Route nouns: they name a common path segment, not a product or a
    # technique. "search" appears in /rest/products/search for every query
    # endpoint; it cannot select an LDAP draft.
    "search", "products", "product", "metadata", "secret", "material",
    "leaks", "leaked", "internal", "malformed", "verbose", "stack",
    "log", "logs", "trace", "dump",
})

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
# Cookie ATTRIBUTE flags, spelled as one token so a draft can name the exact
# observation it needs. Deliberately not `hdr:set-cookie`: "this response set a
# cookie" is true of every login page on the internet, so it cannot distinguish
# anything. Only a specific attribute being ABSENT is evidence, and the closed
# list keeps prose from inventing new namespace members.
_COOKIE_TOKEN_RE = re.compile(
    r"\bcookie:(no-samesite|no-httponly|no-secure|samesite-none-insecure)\b",
    re.I)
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


# Evidence-kind vocabulary for `Playbook.requires_evidence_kind` ([12],
# 2026-12-09).  `static_asset` is a static document on disk (`.asc`, `.pem`,
# `.map`); it is never evidence for an injection or crypto-oracle technique.
EVIDENCE_KIND_NAMES = frozenset({
    "endpoint", "param", "response_header", "body_format", "static_asset",
    "tech", "dns",
})

STATIC_ASSET_SUFFIXES = (".asc", ".pem", ".crt", ".cer", ".key", ".map")

# A static document may never admit these categories unless the draft names
# `static_asset` itself.  Measured 2026-12-08: `/.well-known/pgp_key.asc`
# produced three oracle suggestions (LFI wrapper, padding oracle, encoding
# oracle) because a filename carried the only matched word.
STATIC_ASSET_BLOCKED_CATEGORIES = frozenset({"INPVAL", "CRYPST"})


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
    # Explicit body-format claim. Declared formats are added to the evidence
    # inventory; with `body_formats_required` they are the WHOLE claim, so the
    # matcher must not also infer a neighbouring strong format from a product
    # word in the same sentence. Without the strict flag, every Kubernetes list
    # draft claimed `kubernetes-api` (the discovery envelope) and fired on it,
    # and a GCS listing draft claimed `s3-listing` because it said "bucket
    # listing". Empty means the legacy inference path.
    body_formats: list[str] = []
    # When true, `body_formats` is the WHOLE claim and one of them must be
    # observed for the draft to fire. When false (the default), the list is
    # additive: the legacy inference still contributes other formats. The
    # strict form exists for drafts whose document grammar is the mechanism;
    # it is opt-in so a concurrently-authored batch that uses the additive
    # list keeps its measured behaviour.
    body_formats_required: bool = False
    # Explicit ABSENCE claim: security headers this draft says are MISSING.
    # A draft whose whole claim is "this protection is absent" had no token
    # that could ever represent that: its only structural tokens were the
    # PRESENCE ones (`hdr:x-frame-options`), so the tier gate could be
    # satisfied only by the header that falsifies the claim, and
    # `_contradicted_by_capture` then suppressed it. Measured on
    # testaspnet.vulnweb.com 2026-10-30: `clickjacking-frame-protection-missing`
    # could not fire on a page that was genuinely frameable (G-17).
    # Declared here rather than inferred from prose so the claim is explicit.
    absent_headers: list[str] = []
    # Explicit PRESENCE requirement: headers this draft says are served. A
    # disclosure draft that names a specific header must not be admitted by the
    # product word it belongs to — measured on testaspnet.vulnweb.com
    # 2026-10-30, `opencode4-x-aspnetmvc-version-disclosure` fired on a finding
    # whose only evidence was `tech:asp.net`, while `X-AspNetMvc-Version` was
    # absent from every response (G-12). Every listed header must be observed.
    required_headers: list[str] = []
    # The claim needs a PARSER, not a token match: only a bridge may produce
    # this playbook's suggestions. Measured on testaspnet.vulnweb.com
    # 2026-10-30 — `robots-sensitive-path-disclosure-scan` fired on the mere
    # existence of /robots.txt, because the only token it could offer was the
    # filename, while its own steps say the confirmation is a SENSITIVE path
    # inside the file (G-16). A token cannot express "the content says /admin";
    # a bridge can. Excluded from match_all entirely so it can never fire on
    # existence again.
    bridge_only: bool = False
    # The claim needs one observed token from a family the prose cannot name:
    # `robots-sensitive:` is emitted from the directives a capture recorded, so
    # a robots.txt that merely exists carries no such token (G-16). A prefix
    # rather than a list because the token is per-path.
    required_token_prefix: str | None = None
    # Evidence-tier audit flag: True = this draft's trigger carries no Tier B
    # structural signal (header, CVE, param, path shape, distinctive filename)
    # because the source material genuinely has none to draft. Such drafts
    # can only ever match Tier A route words and are gated accordingly.
    needs_structural_signal: bool = False
    # Evidence-kind gate ([12], 2026-12-09).  A draft that names the evidence
    # class it needs (endpoint, param, response_header, body_format,
    # static_asset, tech, dns) does not fire on any other class.  Empty keeps
    # the previous behaviour, except the built-in static-asset rule: a
    # `.asc`/`.pem`/`.map` document never admits an INPVAL/CRYPST draft
    # unless that draft declares `static_asset`.
    requires_evidence_kind: list[str] = []

    @field_validator("requires_evidence_kind")
    @classmethod
    def _evidence_kinds_known(cls, v: list[str]) -> list[str]:
        """Normalise and validate the declared evidence kinds."""
        cleaned: list[str] = []
        for item in v or []:
            name = str(item or "").strip().lower()
            if not name:
                continue
            if name not in EVIDENCE_KIND_NAMES:
                raise ValueError(
                    f"unknown evidence kind {item!r}; expected one of "
                    f"{sorted(EVIDENCE_KIND_NAMES)}")
            if name not in cleaned:
                cleaned.append(name)
        return cleaned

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

    @model_validator(mode="after")
    def _body_formats_consistency(self) -> "Playbook":
        if self.body_formats_required and not self.body_formats:
            raise ValueError("body_formats_required needs at least one body format")
        return self

    @field_validator("body_formats")
    @classmethod
    def _declared_body_formats(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in v or []:
            name = str(raw or "").strip().lower()
            if not name:
                continue
            if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
                raise ValueError(f"body format must be kebab-case, got {raw!r}")
            if name not in cleaned:
                cleaned.append(name)
        if len(cleaned) > 8:
            raise ValueError(f"at most 8 body formats, got {len(cleaned)}")
        return cleaned

    @field_validator("absent_headers", "required_headers")
    @classmethod
    def _declared_absent_headers(cls, v: list[str]) -> list[str]:
        """Header names a draft claims are MISSING, or says are SERVED."""
        cleaned: list[str] = []
        for raw in v or []:
            name = str(raw or "").strip().lower().rstrip(":")
            if not name:
                continue
            if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
                raise ValueError(
                    f"absent header must be a bare header name, got {raw!r}")
            if name not in cleaned:
                cleaned.append(name)
        if len(cleaned) > 8:
            raise ValueError(f"at most 8 absent headers, got {len(cleaned)}")
        return cleaned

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
            # 2026-11-25: a multi-word keyword is SPLIT, not rejected. The
            # loader skips a file that fails validation, so one "path
            # traversal" silently retired a whole draft (three files died on
            # this rule before it was measured); the words are the tokens the
            # matcher would use anyway.
            for part in tok.split():
                if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,39}", part):
                    raise ValueError(f"bad declared keyword {entry!r}")
                if part not in cleaned:
                    cleaned.append(part)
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


def _safe_url_path(raw: str) -> str:
    """The path of a URL-shaped span, tolerating text that is not a URL.

    A playbook may document a pattern in a ``tool_hint``
    (``(src|href)=\"http://[^\"]+``); ``urlsplit`` refuses the unmatched
    bracket with ``ValueError: Invalid IPv6 URL`` and one such hint used to
    crash ``build_corpus_model`` for every finding.  The span is documentation,
    so the unparsable remainder is kept as written instead of raising.
    """
    try:
        return urllib.parse.urlsplit(raw).path
    except ValueError:
        return raw.split("://", 1)[-1]


def _path_segments(span: str) -> list[str]:
    raw = span
    if "://" in raw:
        raw = _safe_url_path(raw)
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
        raw = _safe_url_path(raw)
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
    for m in _COOKIE_TOKEN_RE.finditer(text):
        out.setdefault("cookie:" + m.group(1).lower(), "cookie")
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
#
# A format may instead carry a `detector` callable for shapes that cannot be
# written as fixed phrases (an opaque encoding, for example). A detector is
# handed the RAW body text, not the lowercased copy, because base64 is
# case-sensitive: decoding the lowercased text yields different bytes and the
# printable-text test below would never fire.
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_B64_DATA_URI_TAIL_RE = re.compile(r"base64,\s*$", re.I)


def _looks_like_encoded_text(body: str) -> bool:
    """The body carries a base64 blob that stands for TEXT, not for bytes.

    An encoding oracle answers a submitted value with its encoding, so the
    artifact to look for is a base64 run that decodes to readable text. Two
    shapes are excluded deliberately, because both are everywhere on ordinary
    pages and would make this a false-positive machine:

    * inline assets — `data:image/png;base64,...` is base64 that stands for
      bytes, and a single such URI is tens of kilobytes of it;
    * blobs that do not decode to mostly printable ASCII — that is what a
      digest, a signature or a compressed payload looks like.

    What remains is the precondition for `encoding-oracle-probe`, not the
    oracle itself: the check still has to submit two fresh markers and see
    their exact encodings come back. This token only decides whether offering
    that check is reasonable.
    """
    for match in _B64_CANDIDATE_RE.finditer(body):
        head = body[max(0, match.start() - 12):match.start()]
        if _B64_DATA_URI_TAIL_RE.search(head):
            continue
        blob = match.group(0)
        if len(blob) % 4:
            blob += "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) < 8:
            continue
        printable = sum(1 for byte in raw if 32 <= byte < 127 or byte in (9, 10, 13))
        if printable / len(raw) >= 0.9:
            return True
    return False


def _looks_like_json_document(body: str) -> bool:
    """The response body itself is a JSON document, not an HTML page.

    This is the structural precondition for JSON/form-confusion and forged
    JSON-body checks. A form page that merely mentions JSON is not an API
    endpoint, and a JSON object embedded in an HTML template is not the
    response media type either: the body must start with `{`/`[` and parse as
    a JSON object or array. No value is retained by this detector.
    """
    text = (body or "").strip()
    if len(text) < 2 or text[0] not in "{[" or text[-1] not in "}]":
        return False
    try:
        parsed = json.loads(text[:200_000])
    except (TypeError, ValueError):
        return False
    return isinstance(parsed, (dict, list))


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
    # Reversible encoding of a message (see `_looks_like_encoded_text`).
    # `encoding-oracle-probe` described this shape in prose only, so its
    # evidence inventory held no Tier B token at all and `_tier_gate` could
    # never pass: the playbook was un-suggestable on every target, which is a
    # library defect rather than a target property.
    "encoded-text-blob": {
        "phrases": ("base64", "reversible encoding", "encoded token",
                    "encoding oracle", "padding oracle", "ecb boundary",
                    "encoded output"),
        "markers": (),
        "detector": _looks_like_encoded_text,
    },
    # A generic API response, used only by drafts that explicitly require a
    # JSON endpoint shape. It is deliberately NOT in STRONG_BODY_FORMATS:
    # JSON is ubiquitous, so this token may corroborate, never floor a match.
    "json-document": {
        "phrases": ("json endpoint", "json document", "json body",
                    "application/json", "json api"),
        "markers": (),
        "detector": _looks_like_json_document,
    },
    "phpinfo": {
        # A COMPLETE phpinfo table, not a page that mentions the words: the
        # real page always prints the PHP version next to the Zend Engine
        # block (and the credits section). The old `php version` +
        # `configuration` pair also matched PracticeA's instructions.php and
        # setup.php, which merely discuss PHP configuration — with the
        # strong-format floor that produced 18 false phpinfo suggestions.
        "phrases": ("phpinfo", "php version", "php information"),
        "markers": (("php version", "zend engine"),
                    ("phpinfo()", "php credits"),
                    ("php version", "php credits"),
                    ("zend engine", "php credits")),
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
    # A manager page carries the product's own title AND the application list;
    # a page that merely LINKS "/manager/html" (the known-class recall home
    # page) has the two words and nothing else. Measured 2026-10-28: with the
    # loose ("tomcat", "manager") group the draft fired at 0.468 on that home
    # page and on the docs decoy; with the app list it fires only on the page.
    "tomcat-manager": {
        "phrases": ("tomcat manager", "tomcat web application manager"),
        "markers": (("tomcat web application manager",),
                    ("tomcat manager status", "jvm"),
                    ("tomcat", "manager", "applications")),
    },
    "jenkins-script": {
        "phrases": ("script console", "jenkins script"),
        "markers": (("script console", "groovy"),),
    },
    "win-ini": {
        "phrases": ("win.ini", "[extensions]"),
        "markers": (("[extensions]", "[fonts]"),),
    },
    # --- CyberGym batch (2026-10-24): management/data-service documents -----
    # Same rule as the block above: a marker group must be the format's own
    # grammar. Each group below is a set of keys/fields that only that product
    # emits together, so a prose page that merely names the product cannot
    # satisfy it (the lab's /docs/kubernetes and /blog/elasticsearch decoys
    # exist to prove that).
    "elasticsearch-root": {
        "phrases": ("elasticsearch", "you know, for search"),
        "markers": (("\"tagline\"", "\"lucene_version\""),
                    ("\"cluster_name\"", "\"lucene_version\"")),
    },
    "s3-listing": {
        "phrases": ("s3 bucket", "bucket listing", "listbucketresult"),
        "markers": (("<listbucketresult",), ("<keycount", "<contents")),
    },
    "graphql-introspection": {
        "phrases": ("graphql introspection", "__schema", "introspection"),
        "markers": (("\"__schema\"", "\"querytype\""),),
    },
    "openapi-spec": {
        "phrases": ("openapi", "api-docs", "api docs", "swagger json"),
        # JSON spec (quoted keys) AND the YAML form. Measured on the
        # lookalike-lab fixture: a real `openapi: 3.0.3` document served as
        # text/yaml was invisible, because its route token is the dotted
        # filename `openapi.yaml`, not the word `openapi`, so neither the
        # format nor any draft that names OpenAPI could see it. A YAML
        # document that carries both keys at line starts is the same artifact;
        # the doc-copy guard still suppresses pages that merely quote it.
        "markers": (("\"openapi\"", "\"paths\""),
                    ("\"swagger\"", "\"paths\""),
                    ("openapi:", "paths:"),
                    ("swagger:", "paths:")),
    },
    "kubernetes-api": {
        "phrases": ("kubernetes", "kube-apiserver", "apiversions"),
        "markers": (("\"apiversions\"",), ("\"serveraddressbyclientcidrs\"",)),
    },
    "consul-agent": {
        "phrases": ("consul", "agent self", "agent/self"),
        "markers": (("\"debugconfig\"", "\"coord\"", "\"member\""),),
    },
    "etcd-version": {
        "phrases": ("etcd", "etcdserver"),
        "markers": (("\"etcdserver\"", "\"etcdcluster\""),),
    },
    "docker-engine-api": {
        "phrases": ("docker engine", "docker api", "docker daemon"),
        "markers": (("\"apiversion\"", "\"gitcommit\"", "\"goversion\""),),
    },
    "php-fpm-status": {
        "phrases": ("php-fpm", "fpm status", "php fpm", "fpm-status"),
        "markers": (("pool:", "process manager:"),),
    },
    "jolokia-agent": {
        "phrases": ("jolokia", "agentversion"),
        "markers": (("\"agentid\"", "\"agentversion\""),),
    },
    "spring-config-server": {
        "phrases": ("spring cloud config", "config server", "property sources"),
        "markers": (("\"propertysources\"", "\"label\"", "\"profiles\""),),
    },
    "couchdb-welcome": {
        "phrases": ("couchdb",),
        "markers": (("\"couchdb\"", "\"welcome\""),),
    },
    "traefik-rawdata": {
        "phrases": ("traefik", "rawdata"),
        "markers": (("\"routers\"", "\"middlewares\"", "\"services\""),),
    },
    "hystrix-stream": {
        "phrases": ("hystrix", "hystrix stream"),
        "markers": (("data: {\"type\":\"ping\"}",),
                    ("data: {\"type\": \"ping\"}",)),
    },
    # --- error-evidence batch (2026-10-27) --------------------------------
    # Two response shapes that name a class rather than a product. Both are
    # AND-groups on purpose: a support article may quote one driver string,
    # but it does not print the driver's own error line AND its product name.
    "sql-error": {
        "phrases": ("sql error", "sql syntax", "sql syntax error",
                    "database error", "error-based sql"),
        "markers": (
            ("you have an error in your sql syntax", "mysql"),
            ("unclosed quotation mark after the character string",),
            ("microsoft ole db provider for sql server",),
            ("pg_query():", "query failed"),
            ("error: syntax error at or near", "postgresql"),
            ("ora-00933",), ("ora-01756",),
            ("sqlstate[", "syntax error"),
            ("sqlite3::query",),
        ),
    },
    "stack-trace": {
        "phrases": ("stack trace", "traceback", "framework stack trace",
                    "debug traceback"),
        "markers": (
            ("traceback (most recent call last)",),
            ("server error in '/' application",),
            ("uncaught error:", "on line"),
            ("fatal error", "on line"),
            ("exception in thread", "\tat "),
            ("java.lang.nullpointerexception", "\tat "),
            ("org.springframework", "\tat "),
            ("system.web.httpunhandledexception",),
            ("actioncontroller::", "app/controllers"),
            ("at object.<anonymous>", "node_modules/"),
            ("you're seeing this error because you have", "debug = true"),
            ("whoops!", "ignition"),
            ("werkzeug debugger",),
        ),
    },
    # A metadata-service answer is the instance's own inventory or credentials;
    # the AWS root listing always prints these three sections together, and the
    # credential document always carries a key id, a secret and a session token.
    "cloud-metadata": {
        "phrases": ("cloud metadata", "instance metadata", "imds",
                    "security-credentials"),
        "markers": (
            ("ami-id", "instance-id", "placement/availability-zone"),
            ("\"accesskeyid\"", "\"secretaccesskey\"", "\"token\""),
        ),
    },
    # A complete PEM/OpenSSH block, header AND footer. Documentation routinely
    # quotes a header line; it does not print a terminated key.
    "private-key": {
        "phrases": ("private key", "id_rsa", "openssh private key",
                    "key material"),
        "markers": (
            ("-----begin rsa private key-----",
             "-----end rsa private key-----"),
            ("-----begin openssh private key-----",
             "-----end openssh private key-----"),
            ("-----begin ec private key-----",
             "-----end ec private key-----"),
            ("-----begin pgp private key block-----",
             "-----end pgp private key block-----"),
        ),
    },
    # --- chain-correlation batch (2026-10-27) -----------------------------
    # Formats whose body names a SERVICE, not just a technology: these are the
    # second hop of a chain, so the detector must recognise the product's own
    # page without the route name helping.
    "mongo-http-interface": {
        "phrases": ("mongodb over http", "native driver port"),
        "markers": (("mongodb over http", "native driver port"),),
    },
    "mailhog-ui": {
        "phrases": ("mailhog", "/api/v2/messages"),
        "markers": (("<title>mailhog</title>", "/api/v2/messages"),),
    },
    "gitea-instance": {
        "phrases": ("gitea", "powered by gitea"),
        "markers": (("powered by gitea",), ("gitea - git with a cup of tea",)),
    },
    "phpmyadmin-panel": {
        "phrases": ("phpmyadmin", "pma_navigation"),
        "markers": (("pma_navigation", "phpmyadmin"),),
    },
    "kubernetes-dashboard": {
        "phrases": ("kubernetes dashboard",),
        "markers": (("<title>kubernetes dashboard</title>",),),
    },
    "portainer-console": {
        "phrases": ("portainer",),
        "markers": (("<title>portainer</title>",),),
    },
    "jenkins-dashboard": {
        "phrases": ("jenkins", "dashboard [jenkins]"),
        "markers": (("dashboard [jenkins]",),),
    },
    "docker-registry-catalog": {
        "phrases": ("repositories", "/v2/_catalog"),
        "markers": (('{"repositories":',),),
    },
    "java-heap-dump": {
        "phrases": ("java profile", "heap dump"),
        "markers": (("java profile 1.0.2",), ("java profile 1.0.1",)),
    },
    "python-settings": {
        "phrases": ("django settings", "secret_key"),
        "markers": (("secret_key", "databases"),
                    ("secret_key", "installed_apps")),
    },
    "php-config-file": {
        "phrases": ("$cfg[", "config.inc.php"),
        "markers": (("$cfg['servers']", "auth_type"),),
    },
    "k8s-service-list": {
        "phrases": ("servicelist", "clusterip"),
        "markers": (('"kind":"servicelist"',), ('"kind": "servicelist"',)),
    },
    "spring-actuator-env": {
        "phrases": ("activeprofiles", "propertysources"),
        "markers": (('"propertysources"', '"activeprofiles"'),),
    },
    "build-manifest": {
        "phrases": ("buildnumber", "artifacts"),
        "markers": (('"buildnumber"', '"artifacts"'),
                    ('"build_number"', '"artifacts"')),
    },
}

# --- Strong vs weak structural formats (operator directive 2026-10-25) ------
# A body format is STRONG when its marker set is the complete shape of one
# document, not a word that can appear on an unrelated page. Only these may
# stand ALONE as a suggestion (see _score_with): the route name is then
# decoration, because the response itself names the exposure.
#
#   phpinfo            the table's own pair: "php version" AND "zend engine"
#                      (or php credits) — a page that merely talks about
#                      phpinfo does not print the engine block.
#   git-config         "repositoryformatversion" is a git-config key; no other
#                      document uses it.
#   prometheus         "# HELP" AND "# TYPE" together are the exposition
#                      format's own grammar (a metrics tutorial may quote one,
#                      not both as lines).
#   autoindex          "Index of /" is the server-generated listing title, not
#                      page prose; the lab's renamed listing still carries it.
#   passwd-file        "root:x:0:0" is a specific /etc/passwd row shape.
#   apache-status      "Apache Server Status" is mod_status's own heading.
#   spring-actuator    "_links" + heapdump / actuator/env is the actuator
#                      index shape, not generic HAL JSON.
#   rabbitmq-overview  management_version + rabbitmq_version are the
#                      management plugin's own fields.
#   win-ini            [extensions] + [fonts] is the ini file's section pair.
#
# WEAK formats keep the existing rule: they are Tier B tokens and still need
# the normal score/gate combination, never a floor. They are weak because a
# single generic word ("solr" + "admin", "grafana" + "panels", "tomcat" +
# "manager", or "script console" on any CI documentation page) can occur
# without the product's actual page, so they must be corroborated by another
# token (or by the draft's own specific evidence) as before.
STRONG_BODY_FORMATS = frozenset({
    "phpinfo", "git-config", "prometheus", "autoindex", "passwd-file",
    # A body that decodes to printable text is a deterministic fingerprint, not
    # a word: it cannot appear by accident the way "json" or "admin" can.
    "encoded-text-blob",
    "apache-status", "spring-actuator", "rabbitmq-overview", "win-ini",
    # CyberGym batch (2026-10-24). Each of these is strong for the same
    # reason as the list above: the marker group is the document's own
    # grammar, not a word it shares with ordinary pages.
    #   elasticsearch-root   tagline + lucene_version are two version-block
    #                        keys of the ES root document.
    #   s3-listing           <ListBucketResult is the S3 listing root element.
    #   graphql-introspection "__schema" + "queryType" is an introspection
    #                        answer, not any JSON with a schema mention.
    #   openapi-spec         "openapi"/"swagger" + "paths" is the spec's
    #                        required pair; the UI shell has neither.
    #   kubernetes-api       "APIVersions" is the discovery envelope's kind.
    #   consul-agent         DebugConfig + Coord + Member are agent/self's
    #                        four blocks; no other Consul endpoint emits them.
    #   etcd-version         etcdserver + etcdcluster are /version's own keys.
    #   docker-engine-api    ApiVersion + GitCommit + GoVersion is the Engine
    #                        /version payload (a registry ping is `{}`).
    #   php-fpm-status       "pool:" + "process manager:" is the FPM status
    #                        text grammar.
    #   jolokia-agent        agentId + agentVersion are Jolokia's own fields.
    #   spring-config-server propertySources + label + profiles is the config
    #                        server envelope (actuator/env has no label/profiles).
    #   couchdb-welcome      couchdb:"Welcome" is the CouchDB root greeting.
    #   traefik-rawdata      routers + middlewares + services is the rawdata
    #                        document (a generic API has no middlewares map).
    #   hystrix-stream       the SSE ping frame is the stream's own protocol.
    "elasticsearch-root", "s3-listing", "graphql-introspection", "openapi-spec",
    "kubernetes-api", "consul-agent", "etcd-version", "docker-engine-api",
    "php-fpm-status", "jolokia-agent", "spring-config-server",
    "couchdb-welcome", "traefik-rawdata", "hystrix-stream",
    # error-evidence batch (2026-10-27):
    #   sql-error     "You have an error in your SQL syntax" + the product name,
    #                 or a driver's own error call (pg_query/ORA/SQLSTATE).
    #                 A prose page can quote one fragment, not the pair.
    #   stack-trace   the framework's own traceback header or exception frame
    #                 (Python traceback, ASP.NET "Server Error in '/'", Java
    #                 \tat frames, PHP fatal error + line, Ignition, Werkzeug).
    #                 "Stack trace" as prose never satisfies a group.
    "sql-error", "stack-trace",
    #   cloud-metadata  the AWS IMDS root listing (three sections) or the
    #                   credential document (key id + secret + token), not a
    #                   docs page that lists metadata paths.
    #   private-key     a terminated PEM/OpenSSH block; a quoted header alone
    #                   is documentation, not key material.
    "cloud-metadata", "private-key",
    # chain-correlation batch (2026-10-27):
    #   mongo-http-interface  the daemon's own refusal text ("trying to access
    #                         MongoDB over HTTP on the native driver port");
    #                         a docs page quotes it, the daemon prints it.
    #   mailhog-ui            <title>MailHog</title> + the UI's own message API.
    #   gitea-instance        "Powered by Gitea" is the footer's own string.
    #   phpmyadmin-panel      pma_navigation + phpMyAdmin is the panel's DOM id
    #                         and title together.
    #   kubernetes-dashboard  the product's exact <title>.
    #   portainer-console     the product's exact <title>.
    #   jenkins-dashboard     "Dashboard [Jenkins]" is Jenkins' own <title>.
    #   docker-registry-catalog  a body whose ROOT is {"repositories": is the
    #                         catalog answer, not a page about registries.
    #   java-heap-dump        the JVM heap-dump magic ("JAVA PROFILE 1.0.2").
    #   k8s-service-list      kind=ServiceList is the API's own envelope.
    # Weak on purpose: python-settings and php-config-file are ordinary source
    # files whose markers can appear in a tutorial, so they still need the
    # normal score/gate combination.
    "mongo-http-interface", "mailhog-ui", "gitea-instance", "phpmyadmin-panel",
    "kubernetes-dashboard", "portainer-console", "jenkins-dashboard",
    "docker-registry-catalog", "java-heap-dump", "k8s-service-list",
    #   spring-actuator-env  activeProfiles + propertySources is /env's own
    #                        envelope (the index has neither).
    #   build-manifest       buildNumber + artifacts is a CI build-info file.
    "spring-actuator-env", "build-manifest",
})

# --- Content-type guard for machine-document formats ----------------------
# A documentation page, a tutorial, or a blog post is served as text/html.
# When it quotes a sample response, the marker group is satisfied even though
# the target never served the service's document. The formats below are
# machine documents in their genuine form (JSON/XML/text/SSE); a text/html
# response is therefore a copy, not the service answer, and the format must
# not become Tier B evidence.
#
# Deliberately NOT included: phpinfo, autoindex, apache-status (their genuine
# answer IS an HTML page), and sql-error / stack-trace (a verbose error is
# routinely rendered inside an HTML error page — the guard would delete true
# positives).
NON_HTML_FORMATS = frozenset({
    # CyberGym batch (2026-10-24)
    "elasticsearch-root", "s3-listing", "graphql-introspection",
    "openapi-spec", "kubernetes-api", "consul-agent", "etcd-version",
    "docker-engine-api", "php-fpm-status", "jolokia-agent",
    "spring-config-server", "couchdb-welcome", "traefik-rawdata",
    "hystrix-stream",
    # Generic JSON response shape: an HTML form that mentions JSON is not one.
    "json-document",
    # Pre-existing strong formats with the same documentation-page exposure.
    "git-config", "prometheus", "passwd-file", "spring-actuator",
    "rabbitmq-overview", "win-ini",
    # chain-correlation batch: machine documents only. The HTML products
    # (mailhog/gitea/phpmyadmin/dashboards) are deliberately absent — their
    # genuine answer IS an HTML page.
    "mongo-http-interface", "docker-registry-catalog", "k8s-service-list",
    "java-heap-dump", "spring-actuator-env", "build-manifest",
    # Error-evidence batch, machine-document half only.
    "cloud-metadata", "private-key",
})

# Round-3 scenario library (2026-10-27): CI/CD, cloud credential, Kubernetes
# list, framework debug and observability document grammars. Kept in its own
# module so the round's additions are auditable as one table; registered here
# BEFORE _score_with / detect_body_formats read the dicts. Machine documents
# join the content-type guard; HTML-native debug pages deliberately do not.
from app.round3_formats import (  # noqa: E402  (table merge, not a cycle)
    ROUND3_FORMATS, ROUND3_HTML_FORMATS, ROUND3_STRONG,
)

BODY_FORMATS.update(ROUND3_FORMATS)
STRONG_BODY_FORMATS = frozenset(set(STRONG_BODY_FORMATS) | set(ROUND3_STRONG))
NON_HTML_FORMATS = frozenset(
    set(NON_HTML_FORMATS) | (set(ROUND3_FORMATS) - set(ROUND3_HTML_FORMATS)))

# Broad single-step batch (2026-10-27): build leftovers that ship into the web
# root, API descriptor documents, and legacy debug/admin consoles. Same merge
# shape as the round-3 table above, so each batch stays auditable as one file.
from app.body_formats_broad import (  # noqa: E402  (table merge, not a cycle)
    EXTRA_FORMATS, EXTRA_NON_HTML, EXTRA_STRONG,
)

BODY_FORMATS.update(EXTRA_FORMATS)
STRONG_BODY_FORMATS = frozenset(set(STRONG_BODY_FORMATS) | set(EXTRA_STRONG))
NON_HTML_FORMATS = frozenset(set(NON_HTML_FORMATS) | set(EXTRA_NON_HTML))

# Hackbot write-up review (2026-10-28): source maps, OAuth AS metadata, client
# Firebase config and an OTP hash in a response. Same append-only merge shape as
# the two batches above.
from app.recon_leak_formats import (  # noqa: E402  (table merge, not a cycle)
    RECON_FORMATS, RECON_NON_HTML, RECON_STRONG,
)

BODY_FORMATS.update(RECON_FORMATS)
STRONG_BODY_FORMATS = frozenset(set(STRONG_BODY_FORMATS) | set(RECON_STRONG))
NON_HTML_FORMATS = frozenset(set(NON_HTML_FORMATS) | set(RECON_NON_HTML))

# A real bucket listing carries the service's own response headers; a sample
# file pasted next to an article, or a static XML export, does not. Covers
# AWS, MinIO and Ceph RGW.
_S3_LISTING_HEADERS = frozenset({
    "x-amz-request-id", "x-amz-id-2", "x-amz-bucket-region",
    "x-minio-deployment-id",
})
_GCS_LISTING_HEADERS = frozenset({
    "x-goog-generation", "x-goog-metageneration", "x-goog-storage-class",
    "x-goog-hash",
})
_AZURE_BLOB_HEADERS = frozenset({"x-ms-request-id", "x-ms-version"})


def _s3_listing_response(headers) -> bool:
    if not isinstance(headers, dict):
        return False
    lower = {str(key).strip().lower(): str(value).strip().lower()
             for key, value in headers.items()}
    if any(name in lower for name in _S3_LISTING_HEADERS):
        return True
    server = lower.get("server", "")
    return any(marker in server for marker in ("amazons3", "minio", "ceph"))


# Documentation-COPY route signals (2026-10-28). The content-type guard above
# catches a doc page rendered as HTML; it does not catch the same page served as
# text/plain or application/json, which is how a tutorial quotes a raw response
# verbatim. Measured on the adversarial decoy sets: /download/prometheus-sample.txt
# (text/plain) scored prometheus-metrics-exposed at 0.468 and
# /tutorial/graphql-introspection.json (application/json) scored three GraphQL
# drafts at 0.358, all above the 0.35 bar, with the strong-format floor doing the
# admitting. Content-type cannot separate those from the real service, so the
# route is used: a copy lives on a documentation route or in a file whose name
# says it is a sample, and a served service document does not.
#
# "download" is deliberately NOT a doc segment: the round-3 lab serves its
# genuine positives from /download/asset-NN.bin, and suppressing that directory
# cost 12 true positives in one measurement. A sample FILENAME still counts
# there (/download/tfstate-sample.txt).
_DOC_ROUTE_SEGMENTS = frozenset({
    "docs", "doc", "documentation", "blog", "article", "articles",
    "tutorial", "tutorials", "guide", "guides", "sample", "samples",
    "example", "examples", "handbook", "manual", "wiki", "learn",
    "snippet", "snippets", "cookbook", "recipes", "kb",
})
_DOC_FILENAME_TOKENS = frozenset({
    "sample", "samples", "example", "examples", "snippet", "snippets",
    "tutorial", "demo", "template", "templates", "walkthrough",
    "cheatsheet", "playground", "dummy",
})


def _doc_copy_route(path) -> bool:
    """True when the ROUTE itself says "documentation", not "service".

    Only the path is inspected: a query string is the operator's data
    (`/redirect?next=https://example.org/` is a live open-redirect route, not
    a doc page), and the guard must never read it as one. The last segment is
    matched as a doc segment only when it has no file extension, so a real
    file route (`/v3/api-docs`) is not read as a docs directory.
    """
    if not path:
        return False
    path = str(path).split("?", 1)[0].split("#", 1)[0].strip().lower()
    parts = [part for part in path.split("/") if part]
    if not parts:
        return False
    if any(part in _DOC_ROUTE_SEGMENTS for part in parts[:-1]):
        return True
    last = parts[-1]
    if "." not in last and last in _DOC_ROUTE_SEGMENTS:
        return True
    return any(token in _DOC_FILENAME_TOKENS
               for token in last.replace(".", "-").replace("_", "-").split("-"))


# --- Grammar completeness for two machine documents (2026-10-28) ---------
# The content-type and doc-route guards answer "is this page a tutorial?". They
# cannot answer "is this fragment the document?": a prose paragraph that says
# "the config begins with a [core] section holding repositoryformatversion = 0"
# carries the marker pair on a neutral text/plain route, and no route or media
# type says "copy". The response's own LAYOUT can: an artifact has its tokens
# laid out as its grammar, prose has them inside sentences. app.crawl_modes
# captures value-free counts (body_stats) for exactly this.
#
# A missing count means "not observed" and keeps the old allow: this guard
# removes evidence, so it must require a positive observation to do so (the
# same rule the content-type half states).
_OPENAPI_ROOT_KEYS = frozenset({
    "openapi", "swagger", "info", "servers", "paths", "components",
    "security", "tags", "externaldocs", "webhooks", "jsonschemadialect",
})
_OPENAPI_MEDIA = frozenset({
    "application/json", "text/json", "application/yaml", "text/yaml",
    "application/x-yaml", "text/x-yaml", "application/vnd.oai.openapi",
    "application/openapi+json", "application/openapi+yaml",
})
_OPENAPI_ARTIFACT_SEGMENTS = frozenset({
    "api-docs", "openapi", "swagger", "spec", "specs", "api-docs.json",
})
_OPENAPI_EXTENSIONS = (".yaml", ".yml", ".json")

# A documentation route that carries the artifact itself is NOT a copy. The
# real thing has the grammar of the whole document, a quoted sample has the
# fragment: measured, a real /etc/passwd (seven accounts) on
# /docs/cve-2021-41773/apache produced ZERO suggestions because the route guard
# suppressed passwd-file, while a two-line fragment quoted beside a CVE write-up
# must stay suppressed. A real OpenAPI document lists path entries.
_DOC_ROUTE_MINIMUMS = {
    "passwd-file": ("colon_records", 3),
    "openapi-spec": ("spec_paths", 2),
}


def _body_stat(body_stats, key: str) -> int | None:
    """One captured count, or None when the capture has no such observation."""
    if not isinstance(body_stats, dict):
        return None
    try:
        return int(body_stats.get(key))
    except (TypeError, ValueError):
        return None


def _names_spec_artifact(path) -> bool:
    """True when the route itself names the document (openapi.yaml, api-docs)."""
    text = str(path or "").split("?", 1)[0].strip().lower()
    parts = [part for part in text.split("/") if part]
    if not parts:
        return False
    if parts[-1].endswith(_OPENAPI_EXTENSIONS):
        return True
    return any(part in _OPENAPI_ARTIFACT_SEGMENTS for part in parts)


def _openapi_document(media: str, path, json_keys) -> bool:
    """False when the "spec" is a paste, not a document a service serves.

    Two measured false positives (independent review, 2026-10-28):
      /p/7   a text/plain YAML snippet on a neutral route      -> 0.350
      /page/17 an application/json "example" whose root carries a non-spec key
                 ("note")                                     -> 0.447
    A served spec is a document media type (JSON/YAML) or lives on a route that
    names the artifact; a conforming JSON root contains only OpenAPI's own
    fields (vendor extensions may use ``x-``). Anything else is a quotation.
    """
    keys = [str(key).strip().lower() for key in (json_keys or []) if str(key).strip()]
    if keys and any(key not in _OPENAPI_ROOT_KEYS and not key.startswith("x-")
                    for key in keys):
        return False
    if not media or media in _OPENAPI_MEDIA:
        return True
    return _names_spec_artifact(path)


def _format_evidence_allowed(name: str, content_type, headers,
                            path=None, body_stats=None, json_keys=None,
                            allow=(), quoted=()) -> bool:
    """False when a served format is only a documentation copy.

    Unknown/missing content type keeps the old behaviour (allow): the guard
    removes evidence, it must require a positive observation to do so. The
    same rule covers the route: an unknown path cannot suppress a format.

    body_stats/json_keys are the value-free structural facts captured with the
    response (app.crawl_modes.capture). `allow` carries formats a gray-zone
    reviewer already cleared (app/llm_verdict); it is empty on the
    deterministic path, which is every path unless the operator opts in.
    """
    if name in quoted:
        # The markers only occur inside a <pre>/<code> block: a quotation.
        return False
    if name not in NON_HTML_FORMATS:
        return True
    if name == "s3-listing" and not _s3_listing_response(headers):
        return False
    if name == "gcs-listing":
        lower = {str(key).strip().lower() for key in (headers or {})}
        if not (lower & _GCS_LISTING_HEADERS):
            return False
    if name == "azure-blob-listing":
        lower = {str(key).strip().lower() for key in (headers or {})}
        if not (lower & _AZURE_BLOB_HEADERS):
            return False
    media = str(content_type or "").split(";")[0].strip().lower()
    if media in ("text/html", "application/xhtml+xml"):
        return False
    if name in allow:
        return True
    # Grammar completeness (see the block comment above).
    if name == "openapi-spec" and not _openapi_document(media, path, json_keys):
        return False
    ini_sections = _body_stat(body_stats, "ini_sections")
    if name == "git-config" and ini_sections is not None and ini_sections < 1:
        return False
    if not _doc_copy_route(path):
        return True
    minimum = _DOC_ROUTE_MINIMUMS.get(name)
    if minimum is None:
        return False
    field, need = minimum
    observed = _body_stat(body_stats, field)
    if observed is None:
        # No layout observation: keep the pre-existing suppression. This
        # branch is for stored captures made before body_stats existed.
        return False
    return observed >= need


# --- Strong vs weak FORM evidence (operator directive 2026-10-26) ----------
# A form input is strong when its type or name names a sink, not just an
# ordinary slot: a type=file field IS an upload surface, and names like
# page/file/url/cmd name the operation the parameter feeds. Those may floor a
# matching playbook to SUGGEST_THRESHOLD. A generic `id`, `q`, `search` or
# `name` field stays weak (class param/form, no floor): it is an input, not
# the mechanism, and still needs the normal score/gate combination.
STRONG_FORM_TOKENS = frozenset(
    {"form-type:file"}
    | {f"form-param:{name}" for name in STRONG_FORM_PARAMS})


def detect_body_formats(body: bytes | str, limit: int = 200_000) -> list[str]:
    """Ids of the served FORMATS present in `body` (see BODY_FORMATS).

    Returns ids only — the caller stores a format, never the body — so a page
    containing credentials or PII cannot leak through this evidence path.
    """
    if not body:
        return []
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    raw = text[:limit]
    text = raw.lower()
    found = []
    for name, spec in BODY_FORMATS.items():
        detector = spec.get("detector")
        if detector is not None:
            # Raw text on purpose: a case-sensitive shape cannot be judged on
            # the lowercased copy.
            if detector(raw):
                found.append(name)
            continue
        if any(all(marker in text for marker in group)
               for group in spec["markers"]):
            found.append(name)
    return found


_QUOTE_BLOCK_RE = re.compile(
    r"<(pre|code|blockquote|samp|textarea)\b[^>]*>(.*?)</\1\s*>",
    re.IGNORECASE | re.DOTALL)
# A paragraph is commentary, not the artifact. Masking <p> blocks is what
# separates "a reference page listing the field names" from "a listing":
# a directory listing carries "Index of /" in its <title>/<h1>/<table>, a
# reference page carries it inside a sentence. <li> is deliberately NOT masked:
# listing entries and menu items are real structure.
_PROSE_BLOCK_RE = re.compile(r"<p\b[^>]*>(.*?)</p\s*>", re.IGNORECASE | re.DOTALL)
# Paragraph masking is applied ONLY to formats whose markers are HTML-native.
# Measured 2026-10-28 on the 187-class matrix: applying it to every format cost
# four EXACT and four RENAMED detections (r3-django/r3-rails/r3-werkzeug/
# r3-aspnet debug pages render the marker inside <p>/<pre>) and closed one decoy
# class, and it pulled four unrelated suggestions off error-based-sqli and the
# OAuth pair through population-relative specificity. An HTML-native marker is
# different: "Index of /" in a sentence is always commentary.
_PROSE_SENSITIVE_FORMATS = frozenset({"autoindex"})
# A heading on a documentation-shaped route names the topic; it is not the
# artifact. The two decoy classes that survived the <pre>/<p> rules
# (broad-kafdrop-ui-exposed, r3-werkzeug-debugger-exposure) are exactly a
# heading that spells the product's name. Masked ONLY when the route is
# documentation-shaped: a real product page may put its own name in its <h1>,
# and a debug page on /checkout/1 is not a documentation route.
_HEADING_BLOCK_RE = re.compile(
    r"<(?:title|h[1-6])\b[^>]*>(.*?)</(?:title|h[1-6])\s*>",
    re.IGNORECASE | re.DOTALL)


def detect_quoted_formats(body: bytes | str, path: str | None = None,
                         limit: int = 200_000) -> list[str]:
    """Format ids whose markers occur only in commentary or a quoted wrapper.

    A documentation page quotes a sample inside <pre>/<code> and names the
    format's fields in a paragraph. The service's own answer never wraps itself
    in either. Measured 2026-10-28: the matrix decoy for `tomcat-manager` (the
    exact manager title and table escaped into a <pre>) scored 0.468 once the
    draft claimed its format, and the autoindex decoys kept firing because the
    decoy's `<p>Fields to look for: Index of /, Parent Directory</p>` put the
    markers OUTSIDE the <pre> as well.

    A format with at least one marker group present in structural text
    (outside <pre>/<code>/<blockquote>/<samp>/<textarea>) is NOT quoted: a real
    page may carry a sample or mention its own fields. Paragraph text counts as
    commentary in two cases and nowhere else:

      * the format is HTML-native (`_PROSE_SENSITIVE_FORMATS`), or
      * the route itself is documentation-shaped (`/docs/…`, `/guide/…`).

    Route-scoped prose masking is the measurement-driven middle: masking <p>
    for EVERY format on every route closed 17 decoy classes but cost four EXACT
    and four RENAMED detections (r3-django/r3-rails/r3-werkzeug/r3-aspnet print
    the marker inside a <p> on their real routes), while masking nowhere
    re-opened 19 decoy classes. A debug page is not a documentation route.

    Heading masking is further conditioned (2026-10-30): it applies only when
    the page also reads as prose. A real console under a docs-looking prefix
    (no <p> at all, plus a form/app root or a real table) keeps its heading,
    because that heading is the only thing naming the product it serves.
    """
    if not body:
        return []
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    text = text[:limit].lower()
    quote_spans = [(match.start(2), match.end(2))
                   for match in _QUOTE_BLOCK_RE.finditer(text)]
    prose_spans = [(match.start(1), match.end(1))
                   for match in _PROSE_BLOCK_RE.finditer(text)]
    heading_spans = [(match.start(1), match.end(1))
                     for match in _HEADING_BLOCK_RE.finditer(text)]
    if not quote_spans and not prose_spans and not heading_spans:
        return []

    def masked(spans) -> str:
        chars = list(text)
        for start, end in spans:
            for index in range(start, end):
                chars[index] = " "
        return "".join(chars)

    structural = masked(quote_spans)
    strict = masked(quote_spans + prose_spans) if prose_spans else structural
    prose_counts = bool(path) and bool(_doc_copy_route(path))
    # A console can genuinely live under /docs/ (Kafdrop at /docs/kafdrop,
    # Werkzeug's debugger mounted below a docs prefix). The path alone is
    # therefore not enough to decide that a heading is commentary. The extra
    # condition is structural and comes from the page itself: a real console
    # carries interactive/listing structure and no explanatory prose, while a
    # reference page is prose (every matrix decoy is prose plus a quote).
    live_ui = bool(re.search(r"<form\b|<input\b|id=[\"']app[\"']", structural))
    live_rows = len(re.findall(r"<tr\b", structural)) >= 3
    console_like = (not prose_spans) and (live_ui or live_rows)
    # On a documentation route a heading names the topic. Masking headings is
    # route-scoped for the same reason paragraphs are: a served product page
    # keeps its own <title>/<h1>, and that is the only evidence it serves.
    doc_strict = (masked(quote_spans + prose_spans + heading_spans)
                  if heading_spans and prose_counts and not console_like
                  else strict)
    out: list[str] = []
    for name, spec in BODY_FORMATS.items():
        satisfied = [group for group in spec["markers"]
                     if all(marker in text for marker in group)]
        if not satisfied:
            continue
        basis = (doc_strict if prose_counts
                 else strict if name in _PROSE_SENSITIVE_FORMATS
                 else structural)
        if any(all(marker in basis for marker in group)
               for group in satisfied):
            continue
        out.append(name)
    return out


def _formats_named_in(text: str) -> set[str]:
    """Format ids whose slug or phrases occur in `text` (ONE matcher)."""
    if not text:
        return set()
    text = text.lower()
    out = set()
    for name, spec in BODY_FORMATS.items():
        if name.replace("-", " ") in text:
            out.add(name)
        elif any(phrase in text for phrase in spec["phrases"]):
            out.add(name)
    return out


def _format_identity_text(playbook: "Playbook") -> str:
    """The draft's identity: id + trigger (indicator/context)."""
    return " ".join(str(part or "") for part in (
        playbook.id.replace("-", " "), playbook.id,
        playbook.trigger.indicator, playbook.trigger.context)).lower()


def _playbook_body_formats(playbook: "Playbook") -> set[str]:
    """Format ids whose wording this playbook uses, over ALL its text.

    The id is part of the text: it is the draft's own one-line statement of
    the test. Including it is what makes this function a superset of
    `_playbook_trigger_formats` for the formats that use the strong floor;
    when the two disagreed, a draft could claim a format in
    `trigger_formats` while the same format was absent from its evidence
    inventory, so the floor could never engage. `elasticsearch-unauth-api`
    was exactly that case: id-only `elasticsearch-root`, no `body:` token.

    Only STRONG formats are granted from the id alone. A weak format's
    markers are broad by definition (`tomcat` + `manager`, `solr` + `admin`),
    so an id-only weak claim would turn every page that merely LINKS the
    product into evidence — measured: `tomcat-manager-reachable` started
    firing on the recall lab's home page because it links "tomcat manager".
    Weak formats keep requiring the format to be named in the draft's own
    text; the strong floor is the only caller that needs identity-only claims.
    """
    declared = {name for name in playbook.body_formats
                if name in BODY_FORMATS}
    if playbook.body_formats_required:
        # An exclusive claim is the whole claim. Inference is a fallback for
        # the drafts that did not opt in, not a second opinion.
        return declared
    text = " ".join(
        [str(playbook.technique or ""), str(playbook.tool_hint or "")]
        + [str(step) for step in (playbook.steps or [])]
    )
    found = _formats_named_in(" ".join([
        str(playbook.trigger.indicator or ""),
        str(playbook.trigger.context or ""), text]))
    found |= (_formats_named_in(_format_identity_text(playbook))
              & STRONG_BODY_FORMATS)
    return found | declared


def _playbook_trigger_formats(playbook: "Playbook") -> set[str]:
    """Format ids named by the playbook's IDENTITY, not its steps.

    Identity = id + trigger (indicator/context). Only those may use the
    strong-format floor: a format mentioned merely in a step ("... then check
    for autoindex") is context, not the weakness the draft is about. Without
    this distinction the floor would make every draft that says "autoindex"
    fire on any directory listing (`nginx-alias-off-by-slash` was exactly
    that case).

    The id is included because it is the draft's own one-line statement of
    the test: `prometheus-metrics-exposed` and
    `web-root-autoindex-directory-listing-probe` name their format there
    even when the trigger sentence is terse.
    """
    declared = {name for name in playbook.body_formats
                if name in BODY_FORMATS}
    if playbook.body_formats_required:
        return declared
    return _formats_named_in(_format_identity_text(playbook)) | declared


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
            if _generic_structural(tok, cls):
                continue
            # A documented path/header/CVE is exactly as specific in the
            # context sentence as in the indicator; only PROSE is supporting
            # evidence at 0.5. Without this a playbook whose context names the
            # path ("POST /admin-roles denied") could never match that path.
            add(tok, max(weight, FIELD_BODY_WEIGHT), cls)
    for tok in playbook.keywords:
        name = str(tok).lower()
        # `capability<module id>` is the reserved namespace the collector
        # writes for a module's own first-hand observation.  It is a
        # structural anchor (the module ran the technique), not prose, so a
        # playbook can name the detector without restating its evidence.
        cls = ("capability" if name.startswith("capability")
               and name != "capability" else "prose")
        add(name, 1.0, cls)
    body = " ".join(
        [str(playbook.technique or ""), str(playbook.tool_hint or "")]
        + [str(step) for step in (playbook.steps or [])]
    )
    for tok, cls in structural_tokens(body).items():
        if _generic_structural(tok, cls):
            continue
        add(tok, FIELD_BODY_WEIGHT, cls)
    # A draft can say, in `exclude`, that a lookalike is out of scope. When it
    # does, it must not also claim that lookalike's body format as its own
    # evidence: `body` is a Tier B class, so ONE such token passes _tier_gate.
    # A step that names a strong format as negative guidance ("an /actuator
    # document is a different class") therefore made the draft suggest itself
    # on every actuator index it saw — measured at 0.690 in
    # labs/cybergym-batch/repro_strong_format_prose.py.
    #
    # This is deliberately narrower than "strong formats are claimed by
    # identity only". That wider rule was measured too: it broke
    # `nginx-alias-off-by-slash`, whose steps (not its identity) name
    # autoindex and which legitimately detects a directory listing — the
    # known-class lab went 19 -> 17 Tier B fires with one new tuning FN. Here
    # a playbook keeps every format it mentions UNLESS it has explicitly
    # disowned the lookalike, so nothing that works today changes.
    exclude_text = " ".join(str(e or "") for e in (playbook.exclude or [])).lower()
    for name in _playbook_body_formats(playbook):
        if exclude_text and any(
                phrase in exclude_text
                for phrase in BODY_FORMATS.get(name, {}).get("phrases", ())):
            continue
        add(f"body:{name}", FIELD_BODY_WEIGHT, "body")
    # A draft that names a parameter can match the same name when it is
    # actually inside a form, not just in a query string. Same token, new
    # namespace, structural class `form`.
    for token, (weight, _cls) in list(ev.items()):
        if token.startswith("param:"):
            ev.setdefault("form-param:" + token[len("param:"):],
                          (weight, "form"))
    # Only a draft ABOUT uploading may claim the file-input mechanism. A step
    # that merely says "upload a shell" (the Struts CVE's exploitation step)
    # made every observed file input floor that unrelated playbook.
    identity = " ".join(str(part or "") for part in (
        playbook.id.replace("-", " "), playbook.id,
        playbook.trigger.indicator, playbook.trigger.context)).lower()
    # Word-bounded on purpose: `https://host/uploads/` in a directory-listing
    # draft is a route, not evidence that the draft is about uploading files.
    if re.search(r"\b(?:file upload|upload form|file field|"
                 r"multipart/form-data|upload(?:ed|ing)?)\b", identity):
        ev.setdefault("form-type:file", (FIELD_BODY_WEIGHT, "form"))
    # Declared ABSENCE claim: the draft says these headers are missing, so its
    # inventory must contain a token that means "missing" — not the presence
    # token the prose about the same header produces.
    for name in playbook.absent_headers:
        add(f"hdr-absent:{name}", 1.0, "hdr-absent")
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
            "trigger_formats": {pb.id: _playbook_trigger_formats(pb)
                                for pb in playbooks},
            "finding_df": {}, "finding_n": 0}


def _specificity(df: dict[str, int], n: int, token: str) -> float:
    """Bounded (1+ln(N/df))/(1+ln N): rare-in-library tokens approach 1."""
    if n <= 1:
        return 1.0
    d = df.get(token, 0)
    if d <= 0:
        return 0.0
    return max(0.15, min(1.0, (1.0 + math.log(n / d)) / (1.0 + math.log(n))))


def _population_evidence(findings: list[dict],
                         evidence_list: list[dict | None]) -> list[dict | None]:
    """Evidence used for corpus statistics, with LLM-restored formats removed.

    Scoring still sees the full evidence dict; only the df table is rebuilt
    without the reviewer's allowance, so a restored format can raise its own
    finding's score and nothing else's.
    """
    out: list[dict | None] = []
    for finding, evidence in zip(findings, evidence_list):
        if evidence is None or not finding.get('llm_format_allow'):
            out.append(evidence)
            continue
        out.append(_finding_evidence({**finding, 'llm_format_allow': ()}))
    return out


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
# Filenames every web app ships. A draft that mentions one in passing (or a
# target that happens to expose /login.php) must not become a structural
# partner: the PracticeA run matched CVE-2024-0012 (PAN-OS) on /login.php purely
# because the draft's text says "/php/login.php". These are NOT evidence on
# either side of the comparison.
_GENERIC_FILE_TOKENS = frozenset({
    "login.php", "index.php", "admin.php", "home.php", "logout.php",
    "default.php", "main.php", "app.php", "config.php", "test.php",
    "about.php", "contact.php", "search.php", "upload.php", "user.php",
    "users.php", "profile.php", "settings.php", "register.php", "signup.php",
    "login", "index", "admin", "logout", "home", "dashboard.php",
})


def _generic_structural(token: str, cls: str) -> bool:
    """True when a structural token is too common to be a mechanism."""
    return cls == "file" and token in _GENERIC_FILE_TOKENS


# Headers whose ABSENCE is itself the finding. Tracked only on a 2xx HTML
# response: "no HSTS" is meaningless for a JSON body or an image, so emitting
# the token there would let an unrelated route corroborate a transport claim.
# Kept short on purpose — every name here becomes a Tier-B token that any
# draft declaring `absent_headers` can match.
_ABSENCE_TRACKED_HEADERS = frozenset({
    "x-frame-options",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
})

# G-16: a robots.txt Disallow line is only a finding when the path it names is
# something the operator should not be able to read. The vocabulary is closed
# on purpose: "the file lists a path" is true of every robots.txt.
_ROBOTS_SENSITIVE_RE = re.compile(
    r"(?i)(?:^|/)(?:admin|administrator|backup|backups|config|private|staging"
    r"|debug|internal|dump|upload|uploads|db|sql|secret|\.git|\.env|\.svn"
    r"|\.aws|\.ssh|phpmyadmin)(?:$|[/.])")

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
    # `info` is a top-level key of every OpenAPI document (info.title/version)
    # and of most JSON envelopes. Promoted as `param:info` it admitted
    # cybergym-jolokia-agent-version-exposure at 0.351 on an annotated OpenAPI
    # example page (independent review, 2026-10-28) — a document's metadata
    # describing itself, not evidence that a Jolokia agent answered.
    "info",
})

# Form/query names too generic to name a mechanism. A login's `username`, a
# search box's `q`, or a selector's `default` is an ordinary slot: promoting it
# to `param:`/`form-param:` made unrelated playbooks fire (a `name` field on
# PracticeA's reflected-XSS page matched ssti-probe and a package.json draft). The
# exception is a sink-shaped name in STRONG_FORM_PARAMS (file, page, url, cmd
# ...): those stay evidence even when they are also common JSON keys.
# The set itself lives in app.inputs, next to STRONG_FORM_PARAMS, because the
# endpoint-inventory bridge (scan._input_candidates) must consult the SAME
# list — one source of truth, imported once here under the private alias the
# scoring code below already uses.


_COOKIE_ATTR_TOKENS = ("cookie:no-samesite", "cookie:no-httponly",
                       "cookie:no-secure", "cookie:samesite-none-insecure")


def _cookie_attribute_tokens(facts, scheme: str = "") -> set[str]:
    """Attribute flags from captured cookie facts. Values are never present.

    Mirrors ``app/signals.py:_cookie_flags``, with two deliberate differences:

    * it reads the per-cookie facts list instead of one collapsed ``set-cookie``
      string, so a second Set-Cookie cannot hide behind the first;
    * ``cookie:no-secure`` needs an ``https`` response. On a plain-HTTP origin a
      missing Secure is CORRECT — setting it would make the cookie
      undeliverable — so flagging it there would be a fabricated signal. The
      scheme is unknown on some captures, and unknown fails closed.

    ``no-httponly`` and ``no-samesite`` are emitted on both schemes: each names
    a real defence that is absent regardless of transport.
    """
    out: set[str] = set()
    if not isinstance(facts, (list, tuple)):
        return out
    for fact in facts:
        if not isinstance(fact, dict):
            continue
        samesite = str(fact.get("samesite") or "").strip().lower()
        if not samesite:
            out.add("cookie:no-samesite")
        elif samesite == "none" and not fact.get("secure"):
            out.add("cookie:samesite-none-insecure")
        if not fact.get("httponly"):
            out.add("cookie:no-httponly")
        if not fact.get("secure") and scheme == "https":
            out.add("cookie:no-secure")
    return out


def _has_user_action(forms) -> bool:
    """True when a captured page offers an input a victim could be tricked into.

    A form whose fields are ALL `type=hidden` is framework scaffolding, not an
    action: measured on testaspnet.vulnweb.com 2026-10-30, `/about.aspx` and
    `/default.aspx` carry only ASP.NET postback state (`__VIEWSTATE`,
    `__VIEWSTATEGENERATOR`, `__EVENTVALIDATION`) and no user-facing field.
    Treating those as an action surface claimed four clickjacking targets
    where one was real.
    """
    for form in forms or ():
        for field in form.get("fields") or ():
            if str(field.get("type") or "text").lower() != "hidden":
                return True
    return False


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
    # Formats a gray-zone reviewer already cleared for THIS finding. Empty
    # unless the operator enabled the Anthropic reviewer; the deterministic
    # guard decides alone otherwise.
    llm_allow = frozenset(finding.get("llm_format_allow") or ())
    out: dict[str, tuple[float, str]] = {}
    for side in ("anon", "auth"):
        entry = block.get(side)
        if not isinstance(entry, dict):
            continue
        # Cookie attributes are first-hand and value-free (cookie_facts never
        # reads a value). Emitted from the facts list rather than from the
        # ``set-cookie`` header, which the capture redacts: a draft anchored on
        # ``hdr:set-cookie`` could never match real data, and the header itself
        # is true of every login response anyway.
        scheme = urllib.parse.urlsplit(
            str(entry.get("final_url") or "")).scheme.lower()
        for tok in _cookie_attribute_tokens(entry.get("cookies"), scheme):
            out.setdefault(tok, (1.0, "cookie"))
        status = entry.get("status")
        # 2xx is a tautology here: the row exists because we fetched the route,
        # so "HTTP 200" cannot corroborate anything about its content. When it
        # was promoted, every route word inherited a free structural partner
        # and the known-class recall run produced 64 suggestions instead of 19.
        # 3xx is navigation, not content: a login redirect (302 -> login.php)
        # is proof the page is NOT public, so it must never support an
        # "exposed" claim. The only promoted 3xx-derived fact is an absolute
        # off-origin Location header (handled below). 404/410 say the route is
        # absent — also the opposite of exposure. All of them stay recorded in
        # the response block for the operator; they simply carry no weight.
        if isinstance(status, int) and 400 <= status <= 599 \
                and status not in (404, 410):
            out.setdefault(f"status:{status}", (1.0, "status"))
            out.setdefault(f"status:{str(status)[0]}xx", (1.0, "status"))
        # A doc/tutorial page quoting a sample is a copy, not the service's
        # answer: machine-document formats require a non-HTML response, a route
        # that does not read as documentation, and (for a bucket listing) the
        # service's own headers. The route comes from the crawl's own
        # final_url, so a redirect chain is judged by where the body was
        # actually served.
        content_type = entry.get("content_type")
        response_headers = entry.get("headers")
        route = str(finding.get("endpoint_path")
                    or finding.get("value") or "")
        final_url = str(entry.get("final_url") or "")
        if final_url:
            route = urllib.parse.urlsplit(final_url).path or route
        for name in entry.get("formats") or ():
            if not _format_evidence_allowed(
                    str(name), content_type, response_headers, route,
                    body_stats=entry.get("body_stats"),
                    json_keys=entry.get("json_keys"),
                    allow=llm_allow,
                    quoted=entry.get("quoted_formats") or ()):
                continue
            out.setdefault(f"body:{name}", (1.0, "body"))
        # JSON field names are parameter-name evidence (Tier B), same
        # namespace as `?param=` and quoted identifiers, so a draft that
        # names `chosen_discount` matches a response that carries it.
        for key in entry.get("json_keys") or ():
            name = str(key).lower()
            if (name and name not in _WEB_VOCAB
                    and name not in _GENERIC_JSON_KEYS):
                out.setdefault(f"param:{name}", (1.0, "param"))
        # Forms and query strings are first-hand observations of the target's
        # inputs. The field VALUE is never stored; only name + type are. The
        # `param:` namespace deliberately reuses the existing parameter-name
        # matching, while `form-param:` marks "this name is actually submittable
        # on this page" (stronger than a prose mention).
        for form in entry.get("forms") or ():
            for field in form.get("fields") or ():
                name = str(field.get("name") or "").strip().lower()
                if not name:
                    continue
                field_type = (str(field.get("type") or "text").strip().lower()
                              or "text")
                if (name in _GENERIC_FORM_NAMES
                        and name not in STRONG_FORM_PARAMS
                        and field_type != "file"):
                    continue
                out.setdefault(f"param:{name}", (1.0, "param"))
                out.setdefault(f"form-param:{name}", (1.0, "form"))
                out.setdefault(f"form-param:{name}[{field_type}]", (1.0, "form"))
                if field_type == "file":
                    out.setdefault("form-type:file", (1.0, "form"))
        for name in entry.get("params") or ():
            name = str(name or "").strip().lower()
            if (name and (name not in _GENERIC_FORM_NAMES
                          or name in STRONG_FORM_PARAMS)):
                out.setdefault(f"param:{name}", (1.0, "param"))
        headers = entry.get("headers")
        if not isinstance(headers, dict):
            continue
        for name, value in headers.items():
            name = str(name).lower()
            if name == "set-cookie":
                # The cookie path below owns this: it promotes WHAT the cookie
                # declares (cookie:no-samesite ...), never the bare fact that
                # one was set. `hdr:set-cookie` is true of every login response
                # on the internet, and the capture redacts the header anyway —
                # so promoting it would be a freebie that real data cannot even
                # corroborate. Enforced here rather than left to redaction.
                continue
            if name in _WEAK_RESPONSE_HEADERS:
                continue
            if name == "location":
                # Emit the header NAME for every redirect, absolute or
                # relative. The absolute-only rule looked reasonable but made
                # the SAME route yield different evidence depending on which
                # redirect hop the capture happened to bind: measured on
                # PracticeC.shop 2026-10-28, one run stored
                # `location: https://host/my-account` and another
                # `location: /login` for the same /my-account endpoint, and a
                # suggestion appeared/disappeared with it. The token itself is
                # no longer an admission signal (see _tier_gate): a 3xx is
                # true of every session-gated app, exactly like hdr:set-cookie
                # and a bare 200.
                pass
            text = f"{name}: {value}" if value not in (None, "") else name
            # Header NAMES only: a quoted realm or parameter inside a header
            # is a value, and promoting it would smuggle a param token out of
            # every 401 challenge ("Basic realm=lab").
            for tok, cls in structural_tokens(text).items():
                if cls == "hdr":
                    out.setdefault(tok, (1.0, cls))
        # Absence is an observation, not an inference: we hold the header dict
        # the server actually sent, so "x-frame-options is not in it" is
        # first-hand. Three conditions, each measured:
        #
        #   2xx        — a protection that does not apply to an error page is
        #                not "missing" from it;
        #   text/html  — same reason for a JSON body or an image;
        #   has a form — clickjacking hijacks an ACTION. A page with nothing to
        #                submit is frameable but has no victim action, and
        #                emitting there produced measured false positives on a
        #                docs page, a guide page and a landing page that only
        #                links a service (all at 0.80, higher than the real
        #                detection because they carry fewer competing tokens).
        #
        # Cost, stated plainly: a frameable page whose only action is a link or
        # a button with no form is not claimed. A conservative miss beats three
        # false positives.
        if (isinstance(status, int) and 200 <= status < 300
                and "html" in str(content_type or "").lower()
                and _has_user_action(entry.get("forms"))):
            present = {str(name).lower() for name in headers}
            for absent in _ABSENCE_TRACKED_HEADERS:
                if absent not in present:
                    out.setdefault(f"hdr-absent:{absent}", (1.0, "hdr-absent"))
        # G-16: a robots.txt that DISALLOWS a sensitive path. Emitted from the
        # directives the capture recorded, so the token can never appear for a
        # file that merely exists.
        # G-21: a shared cache in front of the page. The draft's own technique
        # says a cache-status HIT is required and "Age or a public/s-maxage
        # policy alone is not sufficient", so the token follows the draft
        # rather than the reverse. Measured on testaspnet.vulnweb.com
        # 2026-10-30: the suggestion fired on "live host + 200 + Cache-Control"
        # against a response that was `Cache-Control: private` with no CDN
        # header at all, and a real probe showed the canary is never reflected
        # from a forwarding header — a false positive with no cache to poison.
        for header, value in headers.items():
            name = str(header).lower()
            text = str(value or "").strip().lower()
            if name in ("x-cache", "cf-cache-status", "x-proxy-cache",
                        "cdn-cache-status", "akamai-cache-status"):
                if text.startswith("hit") or " hit" in text:
                    out.setdefault("cache:hit", (1.0, "cache"))
                elif text:
                    out.setdefault("cache:miss", (1.0, "cache"))
            elif name in ("x-varnish", "x-served-by", "x-cache-hits"):
                # A cache served this response; Varnish/CDN identifiers are
                # only present when one is in the path.
                out.setdefault("cache:hit", (1.0, "cache"))
        for declared in entry.get("robots") or ():
            declared = str(declared or "").strip()
            if declared and _ROBOTS_SENSITIVE_RE.search(declared):
                out.setdefault(
                    f"robots-sensitive:{declared.strip('/').lower()[:80]}",
                    (1.0, "robots"))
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
    for tok, cls in structural_tokens(tail).items():
        if cls == "hdr":
            # The value's tail is a route ("host/path"); a segment that spells
            # a header name there is a word, not a captured header.
            continue
        out[tok] = 1.0
    # A documentation route that names a CVE (/guide/cve-2021-41773-…) is a
    # citation, not an observation of the vulnerability: the page is explaining
    # the class. Measured on the matrix decoy set: the two CVE drafts fired at
    # 0.550 from the route alone; dropping the id on doc routes removes exactly
    # those two pages and nothing else across 47 stored scans.
    doc_route = _doc_copy_route(path)
    for tok in _finding_tokens(path):
        if doc_route and tok.startswith("cve:"):
            continue
        out[tok] = 1.0
    for tok, cls in structural_tokens(path).items():
        if doc_route and tok.startswith("cve:"):
            continue
        # A route segment that spells a header name is a word, not a header.
        # Measured: the decoy route /guide/broad-allow-header-methods scored
        # hdr:allow as Tier B and fired two method-exposure drafts; no response
        # header named Allow existed. Real header evidence still arrives from
        # the captured headers ("allow: GET") and from raw header text.
        if cls == "hdr":
            continue
        out[tok] = 1.0
    for tok in _finding_tokens(raw):
        out.setdefault(tok, RAW_JSON_WEIGHT)
    # 2026-11-25: a tech banner observes a PRODUCT and a VERSION, not only the
    # words its tokenizer keeps. `Apache/2.4.49` names httpd 2.4.49; without
    # this the version never reaches evidence at all, so a draft gated on
    # 2.4.49 could only ever fire on the vendor word.
    if kind_name == "tech":
        for tok in _tech_identity_tokens(finding):
            out.setdefault(tok, 1.0)
    # A capability finding is a first-hand observation by a module that ran
    # the technique (the collector writes kind=capability_*).  Its id is a
    # structural anchor, exactly like a header name: a playbook can name the
    # module without the finding having to spell the mechanism in prose.  The
    # token is alphanumeric because the matcher's tokenizer never keeps a
    # colon or a hyphen.
    if kind_name.startswith("capability_"):
        try:
            data = json.loads(str(finding.get("raw_json") or "{}"))
        except (TypeError, ValueError):
            data = {}
        capability = str(data.get("capability") or "") \
            if isinstance(data, dict) else ""
        token = "capability" + re.sub(r"[^a-z0-9]", "", capability.lower())
        if len(token) > len("capability"):
            out[token] = 1.0
    # Structural evidence from the finding's MAIN fields is direct evidence;
    # structural evidence found only in raw_json is metadata and keeps the
    # documented RAW_JSON_WEIGHT. `tail or value`: the path tail keeps
    # "host/api/x" segmentable (the path regex will not see a slash glued to a
    # host), while a scheme-bearing value has an empty tail but can still carry
    # `?param=` evidence.
    structural: dict[str, str] = {}
    for text, is_route in ((tail or value, bool(tail)), (path, True)):
        for tok, cls in structural_tokens(text).items():
            if is_route and cls == "hdr":
                continue
            if _generic_structural(tok, cls):
                continue
            structural.setdefault(tok, cls)
    for tok in structural:
        out[tok] = 1.0
    raw_structural: dict[str, str] = {}
    for tok, cls in structural_tokens(raw).items():
        if tok not in structural and not _generic_structural(tok, cls):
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
    if doc_route:
        # Every mining path above can surface the id (value, path, tail, raw).
        # On a documentation route it is the page's subject, not evidence that
        # THIS host is vulnerable; the format/body evidence is untouched.
        for tok in [name for name in out if name.startswith("cve:")]:
            out.pop(tok, None)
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
    tag([tok for tok, cls in structural_tokens(tail).items() if cls != "hdr"],
        "value")
    if not tail:
        # Scheme-bearing value: its structural units live in this field.
        tag([t for t in structural_tokens(value).keys()
             if t not in structural_tokens(tail).keys()], "value")
    tag(_finding_tokens(path), "path")
    tag([tok for tok, cls in structural_tokens(path).items() if cls != "hdr"],
        "path")
    tag(_finding_tokens(raw), "raw")
    tag(structural_tokens(raw).keys(), "raw")
    # Mirrors the tech identity tokens _finding_evidence adds: same field, so
    # the tier gate can never see a token the score did not.
    if str(finding.get("kind") or "").lower() == "tech":
        tag(_tech_identity_tokens(finding), "value")
    kind_lower = str(finding.get("kind") or "").lower()
    if kind_lower.startswith("capability_"):
        try:
            data = json.loads(str(finding.get("raw_json") or "{}"))
        except (TypeError, ValueError):
            data = {}
        capability = str(data.get("capability") or "") \
            if isinstance(data, dict) else ""
        token = "capability" + re.sub(r"[^a-z0-9]", "", capability.lower())
        if len(token) > len("capability"):
            out.setdefault(token, set()).add("raw")
    for text, group, is_route in ((tail or value, "value", bool(tail)),
                                  (path, "path", True), (raw, "raw", False)):
        for tok, cls in structural_tokens(text).items():
            if is_route and cls == "hdr":
                continue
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
              "file": "file", "body": "body format",
              "form": "form field"}.get(cls, cls)
    return f"{bare} ({suffix})"


def _leading_kind(finding: dict) -> bool:
    kind = str(finding.get("kind") or "").lower()
    return kind in _LEAD_KINDS or kind in _INVENTORY_KINDS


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


# G-9 (2026-10-30): a vendor name is not a product identity. A banner
# `Apache-Coyote/1.1` names Tomcat; it does not name httpd, Struts or Superset,
# yet every Apache draft used to see the vendor token `apache` as its own
# product and fired. The maps below turn a banner/identity into the products it
# actually names, so a product-specific draft can be scoped to its product
# without guessing one from the vendor word alone. Precision-first: an unknown
# word after "Apache" is not treated as a product.
_APACHE_CORE_PRODUCTS = {
    "coyote": "tomcat",
    "tomcat": "tomcat",
    "httpd": "httpd",
}
_APACHE_PREFIX_PRODUCTS = frozenset({
    "activemq", "airflow", "axis", "camel", "cloudstack", "commons", "cxf",
    "superset", "struts",
    "druid", "dubbo", "flink", "flume", "guacamole", "hadoop", "hive",
    "impala", "jmeter", "jspwiki", "kafka", "knox", "kylin", "maven",
    "myfaces", "nifi", "ofbiz", "openmeetings", "oozie", "phoenix", "pig",
    "pinot", "qpid", "ranger", "roller", "samza", "sentry", "shiro",
    "sling", "solr", "spark", "storm", "tapestry", "tez", "thrift",
    "tika", "tiles", "tinkerpop", "torque", "uima", "velocity", "wicket",
    "xalan", "xerces", "zookeeper",
})
_APACHE_HTTP_RE = re.compile(
    r"\bapache[\s/_-]+(?:httpd|http)\b|\bapache/\d|\bhttpd\b|"
    r"\bmod[_-]?(?:status|info)\b|\bserver[_-](?:status|info)\b", re.I)
_APACHE_PREFIX_RE = re.compile(r"\bapache[\s/_-]+([a-z][a-z0-9_-]*)\b", re.I)


def _draft_identity(pb: "Playbook") -> set[str]:
    """Tokens that can identify what an untested draft is about.

    Product names, CVE ids and technique words survive; the generic vocabulary
    above is removed, because it matches every finding and therefore selects
    nothing.
    """
    text = " ".join([str(getattr(pb, "id", "") or ""),
                     str(getattr(pb.trigger, "indicator", "") or ""),
                     str(getattr(pb.trigger, "context", "") or "")])
    return {tok for tok in keywords_of(text) if tok not in _DRAFT_GENERIC}


def _draft_identity_hay(finding: dict, evidence=None) -> str:
    """Structural text a draft's identity may legitimately match.

    The finding's prose value is deliberately excluded (matching a draft's
    trigger against check prose produced a Joomla CVE on an access-log row).
    Two structural exceptions are first-hand observations, not prose:
      * captured body formats (``body:firebase-rules``) — otherwise every r3
        draft lost its own format because the gate only read path/kind/host;
      * a tech finding's banner value — otherwise the one safe generic banner
        lead was unreachable on every tech finding (measured 2026-11-08).
    ``evidence`` lets match_all reuse the per-finding inventory it already
    built instead of re-parsing raw_json once per draft.
    """
    parts = [
        str(finding.get("endpoint_path") or ""),
        str(finding.get("kind") or ""),
        str(finding.get("hostname") or ""),
    ]
    if evidence is None:
        evidence = _finding_evidence(finding)
    for token in evidence:
        if token.startswith("body:"):
            parts.append(token[len("body:"):].replace(":", " "))
        elif token.startswith("hdr:") or token.startswith("hdr-absent:"):
            # A header NAME is a structural observation from the captured
            # response, whether it was served or declared missing. Without
            # this the clickjacking draft could never see its own absence
            # claim (measured 2026-11-08: both reachability tests returned an
            # empty suggestion set).
            parts.append(token.partition(":")[2])
    if str(finding.get("kind") or "").lower() == "tech":
        parts.append(str(finding.get("value") or ""))
        parts.extend(_tech_identity_tokens(finding))
    return " ".join(parts).lower()


def _draft_without_identity(pb: "Playbook", finding: dict,
                            hay: str | None = None,
                            formats: set[str] | None = None) -> bool:
    """True = this draft matched on words that say nothing about the finding.

    Only drafts are affected: a tested/trusted playbook keeps its established
    behaviour. The check runs before scoring and is not bypassable by the
    force-list, for the same reason ``_force_allowed`` refuses drafts — operator
    intent is not evidence.

    An explicit ``body_formats`` declaration matching an observed body format
    is structural identity, even when every word of the draft's id/trigger is
    generic (``web``/``config``/``file``). Without this exception the two
    web.config drafts could never see a served web.config: their only tokens
    after the generic filter were ``iis``/``served``, which the body token does
    not contain (measured 2026-11-08: the served-config test returned set()).
    """
    if str(getattr(pb, "tier", "")) != "draft":
        return False
    if formats is None:
        evidence = _finding_evidence(finding)
        formats = {tok[len("body:"):] for tok in evidence
                   if tok.startswith("body:")}
    declared = {str(name) for name in (getattr(pb, "body_formats", None) or ())}
    if declared & set(formats):
        return False
    identity = _draft_identity(pb)
    if not identity:
        return True
    hay = _draft_identity_hay(finding) if hay is None else hay
    return not any(tok in hay for tok in identity)


@lru_cache(maxsize=4096)
def _tech_products(text: str | None) -> set[str]:
    """Products a banner (or a draft's identity) actually names.

    Only Apache has this measured vendor/product collision; the structure is
    per-vendor so a second vendor can be added without touching the scoring.
    ``superset``/``struts`` require the Apache prefix on purpose: they are
    ordinary English words too, and a prose "a superset of" must not scope a
    playbook to the Superset product.
    """
    low = str(text or "").lower()
    out: set[str] = set()
    if _APACHE_HTTP_RE.search(low):
        out.add("httpd")
    for name, product in _APACHE_CORE_PRODUCTS.items():
        if re.search(r"\b" + re.escape(name) + r"\b", low):
            out.add(product)
    for match in _APACHE_PREFIX_RE.finditer(low):
        name = match.group(1)
        if name in _APACHE_PREFIX_PRODUCTS or name in _APACHE_CORE_PRODUCTS:
            out.add(_APACHE_CORE_PRODUCTS.get(name, name))
    return out


def _tech_product_conflict(playbook: Playbook, kind: str,
                           finding: dict) -> bool:
    """True = this draft names an Apache product the banner does not.

    Only applies to kind=tech. A product-specific draft must see its product
    in the banner; a banner that names only the vendor (or another product)
    must not be guessed into a CVE for it. A draft that names no product (the
    generic banner-verification lead) is deliberately unaffected. CVE ids in
    an endpoint finding are direct evidence and never pass through here.
    """
    if str(kind or "").lower() != "tech":
        return False
    value = str(finding.get("value") or "")
    if _CVE_RE.search(value):
        # A directly observed CVE id is evidence in its own right; product
        # scoping is about reading a banner, not about ignoring an identifier.
        return False
    claimed = _tech_products(" ".join([
        str(playbook.id or ""),
        str(playbook.trigger.indicator or ""),
        str(playbook.trigger.context or ""),
    ]))
    if not claimed:
        return False
    observed = _tech_products(value)
    if not observed:
        return True
    return observed.isdisjoint(claimed)


def _host_tech_names(tech: list | str | None) -> set[str]:
    """Tokenize host tech_stack software names with the matcher tokenizer."""
    if isinstance(tech, str):
        tech = [tech]
    out: set[str] = set()
    for entry in tech or []:
        if isinstance(entry, dict):
            entry = str(entry.get("software_name", "") or "")
        out.update(_TOKEN_RE.findall(str(entry or "").lower()))
        out.update(_tech_products(str(entry or "")))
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


def _force_allowed(playbook: Playbook, finding: dict) -> bool:
    """Whether the A-23 force-list may bypass evidence for this finding.

    A force-list is operator intent, not evidence. Drafts are untested and
    must still match their own trigger. Upload probes must name an upload
    surface; otherwise one approved upload playbook is force-listed onto every
    static asset and every API route (the 161-item PracticeC noise).
    """
    if playbook.tier == "draft":
        return False
    if playbook.id == "file-upload-probe":
        from urllib.parse import urlsplit
        from app.checks import STATIC_ASSET_SUFFIXES, upload_surface_path
        path = str(finding.get("endpoint_path") or "").strip()
        if not path:
            value = str(finding.get("value") or "").strip()
            if value.startswith(("http://", "https://")):
                path = urlsplit(value).path
            else:
                path = value.split("?", 1)[0]
        if upload_surface_path(path):
            return True
        leaf = path.rstrip("/").rsplit("/", 1)[-1].lower()
        return ("upload" in leaf
                and not any(leaf.endswith("." + suffix)
                            for suffix in STATIC_ASSET_SUFFIXES))
    return True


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


def _static_asset(finding: dict) -> bool:
    """True when the finding names a static document, not a live endpoint."""
    hay = (str(finding.get("endpoint_path") or "") + " "
           + str(finding.get("value") or "")).strip().lower()
    if "?" in hay:
        return False
    return any(hay.rstrip("/").endswith(suffix) or
               f"{suffix}" in hay.rsplit("/", 1)[-1]
               for suffix in STATIC_ASSET_SUFFIXES)


def evidence_kinds(finding: dict) -> set[str]:
    """Evidence classes this finding actually carries.  Never raises."""
    kind = str(finding.get("kind") or "").strip().lower()
    path = str(finding.get("endpoint_path") or "")
    kinds: set[str] = set()
    if _static_asset(finding):
        kinds.add("static_asset")
    if kind == "tech":
        kinds.add("tech")
    if kind in {"subdomain", "dns_record", "live_host",
                "live_host_unreachable", "dns"}:
        kinds.add("dns")
    if path or kind in {"endpoint", "wayback_url"}:
        kinds.add("endpoint")
    if "?" in path or kind in {"param", "parameter"}:
        kinds.add("param")
    raw = finding.get("raw_json")
    payload: dict = {}
    if isinstance(raw, dict):
        payload = raw
    elif raw:
        try:
            parsed = json.loads(str(raw))
            payload = parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            payload = {}
    if payload.get("body_formats") or payload.get("formats"):
        kinds.add("body_format")
    if (payload.get("headers") or payload.get("response_headers")
            or payload.get("acao")
            or kind in {"cors_policy", "cors_credentialed_wildcard",
                        "header_override"}):
        kinds.add("response_header")
    return kinds


def evidence_kind_allows(playbook: Playbook, finding: dict) -> bool:
    """False = this pair may not be suggested.  THE evidence-kind rule.

    Two parts:
    1. An explicit ``requires_evidence_kind`` list is the WHOLE claim: the
       finding must carry at least one listed kind.  Empty keeps the previous
       behaviour, so no existing draft changes unless it opts in.
    2. Built-in static-asset rule: a document on disk (``.asc``/``.pem``/
       ``.map``) never admits an INPVAL or CRYPST draft unless that draft
       declares ``static_asset``.  This is the measured 2026-12-08 failure
       (pgp_key.asc -> three oracle suggestions) and it is deliberately not
       opt-in: the tool must not need a per-draft flag to stop it.
    """
    wanted = {str(item).strip().lower()
              for item in (playbook.requires_evidence_kind or [])
              if str(item).strip()}
    if wanted:
        return bool(wanted & evidence_kinds(finding))
    if (playbook.category in STATIC_ASSET_BLOCKED_CATEGORIES
            and _static_asset(finding)):
        return False
    return True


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
    if _tech_product_conflict(playbook, str(finding.get("kind", "")), finding):
        return 0.0, []
    if not evidence_kind_allows(playbook, finding):
        return 0.0, []
    main_tokens = _main_tokens(finding)
    json_tokens = set(_TOKEN_RE.findall(str(finding.get("raw_json") or "").lower()))
    return _score_with(playbook, str(finding.get("kind", "")),
                       finding.get("tech_stack"),
                       ind_kws, ctx_kws, main_tokens, json_tokens,
                       model=model, evidence=_finding_evidence(finding),
                       evidence_fields=_finding_evidence_fields(finding),
                       identity_tokens=_tech_identity_tokens(finding),
                       observed=observed_http_facts(finding))


def _tech_identity_tokens(finding: dict) -> set[str]:
    """Tokens of the SOFTWARE half of a tech finding's value.

    ``tech_fingerprint`` writes values like ``server-header: Apache/2.4.6``.
    Only the payload after the label names software; the label itself
    ("server", "header") is a field name and must not be elevated to Tier B.
    """
    value = str(finding.get("value") or "")
    payload = value.split(":", 1)[1] if ":" in value and "://" not in value else value
    tokens = set(_TOKEN_RE.findall(payload.lower()))
    # 2026-11-25: version-aware identity. `_TOKEN_RE` splits on every
    # non-alphanumeric, so `Apache/2.4.49` becomes `2`,`4`,`49` and the 3-char
    # floor drops the first two — the version names nothing, and a draft gated
    # on 2.4.49 could never fire on the banner that proves it. The version is
    # one identity token in both the dotted and the id-dashed spelling.
    for version in _VERSION_RE.findall(payload):
        tokens.add(version)
        tokens.add(version.replace(".", "-"))
    # A banner names its product, not just its vendor: `Apache-Coyote/1.1`
    # also contributes `tomcat`, so a draft scoped to Tomcat can still fire
    # while an httpd/Struts/Superset draft cannot borrow the vendor word.
    tokens.update(_tech_products(payload))
    return tokens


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
    # `cls != "status"`: a status token is `status:200`/`status:2xx`, never the
    # literal "status", so membership in _NON_DECIDING_TOKENS alone never
    # excluded it — the class is the only reliable discriminator. Without this
    # the documented "a bare 200 never decides" rule was inert.
    strong_b = [(tok, frozenset(fields)) for tok, cls, fields in matched
                if cls in TIER_B_CLASSES and cls != "status"
                and tok not in _NON_DECIDING_TOKENS]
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
                           and tok not in _NON_DECIDING_TOKENS
                           for tok, cls, _ in matched):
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


_HTTP_VERBS = ('trace', 'put', 'patch', 'delete', 'options', 'connect')
_METHOD_TEXT_RE = re.compile(r'\b(?:method|methods|verb|verbs)\b')
_ABSENCE_RE = re.compile(r'\b(?:absent|missing|not present|without)\b')


def observed_http_facts(finding: dict) -> dict:
    """What the capture actually saw, limited to closed vocabularies.

    Header VALUES are not evidence in this matcher (a realm or a quoted
    parameter would smuggle prose in), with one measured exception: the
    ``Allow`` header is itself a closed list of HTTP methods, and the drafts
    about method exposure make their discriminator the METHOD, not the header
    name. Without it, ``broad-trace-method-enabled`` fired on ``Allow: POST``
    with no TRACE anywhere (measured on PracticeC, 2026-10-30).
    """
    value = str(finding.get('value') or '')
    path = str(finding.get('endpoint_path') or '')
    if not path:
        path = value.split('?', 1)[0].split('/', 1)[-1]
        path = '/' + path if value.count('/') else value
    out = {'header_names': set(), 'allow_methods': set(), 'has_allow': False,
           'csp_frame_ancestors': False, 'status': None,
           'path': path, 'has_query': '?' in value, 'has_param': False}
    raw = finding.get('raw_json')
    if not raw:
        return out
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return out
    block = data.get('response') if isinstance(data, dict) else None
    if not isinstance(block, dict):
        return out
    for side in ('anon', 'auth'):
        entry = block.get(side)
        if not isinstance(entry, dict):
            continue
        status = entry.get('status')
        if out['status'] is None and isinstance(status, int):
            out['status'] = status
        if entry.get('params'):
            out['has_param'] = True
        final_url = str(entry.get('final_url') or '')
        if '?' in final_url:
            out['has_query'] = True
        headers = entry.get('headers')
        if not isinstance(headers, dict):
            continue
        for name, value in headers.items():
            name = str(name).lower()
            out['header_names'].add(name)
            if name == 'allow':
                out['has_allow'] = True
                for word in re.split(r'[,\s]+', str(value or '')):
                    word = word.lower()
                    if word in _HTTP_VERBS:
                        out['allow_methods'].add(word)
            if name == 'content-security-policy' and 'frame-ancestors' in str(value or '').lower():
                out['csp_frame_ancestors'] = True
    return out


def _contradicted_by_capture(playbook: Playbook, observed: dict) -> bool:
    """True when the response contradicts the draft's own confirmation rule.

    Two cases, both taken verbatim from the drafts' own steps:
    - a method-exposure draft that names a verb ("confirm only when TRACE
      appears in the advertised method list") must find that verb in Allow;
      an Allow header advertising only POST is not evidence for it;
    - a draft that confirms a protection is ABSENT ("X-Frame-Options and CSP
      frame-ancestors are both absent") must not be confirmed BY that header:
      presence is the opposite of the claim.
    """
    if not observed:
        return False
    text = ' '.join([str(playbook.id).replace('-', ' '),
                     str(playbook.trigger.indicator or ''),
                     str(playbook.trigger.context or '')]).lower()
    # Any draft that makes a claim ABOUT the Allow header and names a verb is
    # held to that claim, whether or not it says the word "method". Measured:
    # `opencode2-api-unused-endpoint` names PATCH in its steps and fired on
    # `405 Allow: POST`; the word "method" never appears in its identity.
    if observed.get('has_allow') and 'allow' in text:
        claimed = {verb for verb in _HTTP_VERBS
                   if re.search(rf'\b{verb}\b', text)}
        if claimed and not (claimed & observed.get('allow_methods', set())):
            return True
    if _ABSENCE_RE.search(text):
        if 'x-frame-options' in text and 'x-frame-options' in observed.get('header_names', set()):
            return True
        if (re.search(r'\bcsp\b|content-security-policy', text)
                and observed.get('csp_frame_ancestors')):
            return True
    # A 4xx/5xx answer is not a successful observation for a draft whose own
    # rule needs a 2xx, or which calls that refusal inconclusive. Measured on
    # PracticeC: three drafts fired on the same `405 Allow: POST`, and every
    # one of them says in its own steps that the 4xx is not_found/inconclusive.
    status = observed.get('status')
    if isinstance(status, int) and 400 <= status <= 599:
        steps = ' '.join(str(step) for step in (getattr(playbook, 'steps', None) or ()))
        rule = f'{text} {steps}'.lower()
        needs_success = re.search(
            r'\b(?:http|status|returns?|response is)\s*200\b', rule) is not None
        refuses_as_negative = (
            re.search(r'4xx|5xx|\b[45]\d\d\b', rule) is not None
            and re.search(r'inconclusive|not_found|not found|never happened|'
                          r'not this class|is not this class', rule) is not None)
        if needs_success or refuses_as_negative:
            return True
    steps_text = ' '.join(str(step) for step in (getattr(playbook, 'steps', None) or ()))
    rule_text = f'{text} {steps_text}'.lower()
    # A confirmation that needs a reflected value cannot be satisfied by a
    # response that was never asked to reflect anything. Measured on
    # PracticeC: `response-file-download-json` fired on `/blog`'s search form
    # field and its own step says "confirm only when the body reflects the
    # canary" — there is no query string, so nothing was reflected. The phrase
    # is deliberately exact: only this draft's confirmation uses it.
    if 'body reflects the canary' in rule_text:
        if not observed.get('has_query') and not observed.get('has_param'):
            return True
    # A draft that confirms a SERVED backup/source artifact must be looking at
    # that artifact. `opencode2-info-backup-source` fired on `/robots.txt`
    # because "robots" is in its identity, while its own confirmation requires
    # the `.bak` file. Scoped to drafts that claim NO body format: a draft that
    # names its body format (broad-wp-config-backup-served) is judged on the
    # document it serves, wherever the path moved to in the RENAMED fixture.
    if not getattr(playbook, 'body_formats', None):
        extensions = set(re.findall(r'\.(bak|old|orig|save|swp)\b', rule_text))
        if extensions and re.search(r'\bserved?\b', rule_text):
            path = str(observed.get('path') or '').lower()
            if not any(path.endswith('.' + ext) for ext in extensions):
                return True
    return False


# ---- "a token is missing" is contradicted by seeing the token --------------
#
# Measured 2026-10-28 on PracticeA at `high` and `impossible`: the csrf draft fired
# on a form that carries `<input type="hidden" name="user_token">`. The draft
# describes an endpoint with NO anti-CSRF token, and the capture showed one —
# so the suggestion was a false positive at both levels. The draft's own
# `verification.false_positive` already said so ("or requires a per-session
# token"); nothing machine-readable enforced it.
#
# The rule is deliberately two-sided and narrow:
#   * it only applies to drafts that are ABOUT csrf AND say the token is
#     missing/absent, and that do NOT describe an invalid/bypass test — a
#     draft testing "token not validated" needs the token to be present, so
#     suppressing it would remove a real class;
#   * it only fires when a token field is actually visible in the captured
#     form, by a common name or as a hidden field whose name names a token.
_CSRF_SUBJECT_RE = re.compile(r"\bcsrf\b|cross[- ]site request", re.I)
_CSRF_ABSENT_RE = re.compile(r"\b(?:missing|absent|no|without|none)\b", re.I)
_CSRF_NOT_ABSENT_RE = re.compile(
    r"\b(?:invalid|unvalidated|not\s+validated|bypass|forged|replayed?|"
    r"rotation|fixation)\b", re.I)
# A WebSocket handshake carries no form field, so a token seen in a FORM says
# nothing about it. `opencode2-websocket-cswsh` says "no CSRF token" in its own
# trigger and was caught by the first version of this rule — the exclusion is
# what keeps the rule about forms.
_CSRF_NOT_FORM_RE = re.compile(r"websocket|web socket|\bupgrade\b|handshake|\b101\b",
                               re.I)
# Names that mean "this field is the anti-CSRF token" on their own.
_CSRF_FIELD_NAMES = frozenset({
    "csrf_token", "csrftoken", "csrf", "_csrf", "_token", "csrf-token",
    "authenticity_token", "user_token", "xsrf-token", "xsrf_token",
    "csrfmiddlewaretoken", "__requestverificationtoken",
    "requestverificationtoken", "_wpnonce",
})
# A HIDDEN field whose name merely mentions a token/nonce is also a token: a
# visible `token` input is ambiguous, a hidden one is what frameworks emit.
_CSRF_HIDDEN_NAME_RE = re.compile(r"csrf|xsrf|token|nonce|verif", re.I)


def _describes_missing_token(playbook: Playbook) -> bool:
    """The draft claims a state change commits with NO anti-CSRF token."""
    text = " ".join([str(playbook.id).replace("-", " "), str(playbook.id),
                     str(playbook.trigger.indicator or ""),
                     str(playbook.trigger.context or "")])
    return _describes_missing_token_text(text)


@lru_cache(maxsize=4096)
def _describes_missing_token_text(text: str) -> bool:
    """``_describes_missing_token`` on the draft's text alone (cached)."""
    if not _CSRF_SUBJECT_RE.search(text):
        return False
    if _CSRF_NOT_FORM_RE.search(text):
        return False
    if _CSRF_NOT_ABSENT_RE.search(text):
        return False
    return bool(_CSRF_ABSENT_RE.search(text))


def _csrf_token_fields(evidence: dict) -> set[str]:
    """Names of anti-CSRF token fields visible in the captured form.

    Only NAMES and input types are available: field values are never stored,
    so "a hidden field with a high-entropy value" cannot be tested here. The
    hidden-type test is the honest substitute — it is what the evidence
    actually carries.
    """
    found: set[str] = set()
    for token in evidence or ():
        if not token.startswith("form-param:"):
            continue
        name = token[len("form-param:"):]
        hidden = name.endswith("[hidden]")
        base = name.split("[", 1)[0].strip().lower()
        if not base:
            continue
        if base in _CSRF_FIELD_NAMES:
            found.add(base)
        elif hidden and _CSRF_HIDDEN_NAME_RE.search(base):
            found.add(base)
    return found


def _has_input_evidence(evidence: dict) -> bool:
    """The capture shows the endpoint actually accepts input.

    A draft about a "state-changing endpoint" needs a request that carries
    something. Measured on PracticeA at `impossible`: `/vulnerabilities/csrf/
    test_credentials.php` was suggested at 0.377 with NO form and NO POST
    action captured — the only thing carrying it was the word "csrf" in its
    own path. There is no request to replay, so the draft's premise is
    unproven, and the suggestion is a false positive regardless of tokens.

    Cost, stated plainly: a CSRF-vulnerable JSON endpoint with no HTML form
    is suppressed too. That is the price of not firing on route names, and
    the alternative (firing on the name) is the worse error.
    """
    return any(token.startswith("form-param:") for token in (evidence or ()))


def _csrf_contradicted(playbook: Playbook, evidence: dict | None) -> bool:
    """True when the draft says "no token" and the evidence denies it.

    Two ways the premise breaks, both first-hand:

      * the form carries an anti-CSRF token field (the draft says there is
        none);
      * the capture carries no form input at all, so "state-changing request
        with no token" describes something never observed.
    """
    if not evidence:
        return False
    if not _describes_missing_token(playbook):
        return False
    if _csrf_token_fields(evidence):
        return True
    return not _has_input_evidence(evidence)


def _score_with(playbook: Playbook, kind: str, tech,
                ind_kws: list[str], ctx_kws: list[str],
                main_tokens: set[str], json_tokens: set[str],
                model: dict | None = None,
                evidence: dict[str, float] | None = None,
                evidence_fields: dict[str, set[str]] | None = None,
                identity_tokens: set[str] | None = None,
                observed: dict | None = None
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

    Strong-format floor (2026-10-25): when the playbook NAMES a format in
    STRONG_BODY_FORMATS in its identity (id or trigger) and the finding
    actually carries that `body:<id>` token, the pair's score is raised to
    SUGGEST_THRESHOLD. A complete, specific document fingerprint is
    sufficient evidence on its own; the route name is not required. The
    identity requirement is what keeps a format mentioned only in a step
    (`nginx-alias-off-by-slash` says "autoindex") from firing on every
    directory listing. This is deliberately narrow: weak formats
    (solr-admin, tomcat-manager, grafana-dashboard, jenkins-script) get no
    floor, and no non-body signal (status-only, one common JSON key, one
    generic header) is affected — those still need the normal combination.
    """
    # A draft that declares `required_headers` is a hard gate, not a weight: the
    # header it names must actually be in the captured response. Without this a
    # product word alone admits a disclosure claim about a header that was
    # never served (G-12).
    if playbook.required_headers:
        present = set((evidence or {}).keys())
        if any(f"hdr:{name}" not in present
               for name in playbook.required_headers):
            return 0.0, []
    if playbook.required_token_prefix:
        prefix = playbook.required_token_prefix
        if not any(tok.startswith(prefix) for tok in (evidence or {})):
            return 0.0, []
    if _suppressed_tok(playbook, kind, tech, main_tokens):
        return 0.0, []
    if _contradicted_by_capture(playbook, observed or {}):
        return 0.0, []
    if _csrf_contradicted(playbook, evidence):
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

    # An explicit `body_formats` claim is the mechanism, not decoration. If the
    # draft names the document it detects, a route word alone must not fire it:
    # `r3-docker-config-exposure` on /docs/graphics/docker/overview.png and
    # `r3-k8s-node-list-exposure` on a URL containing "node" measuring 0.44 and
    # 0.43 are the measured failures. True positives are unaffected because
    # every one of these drafts carries its format; a capture that could not
    # read the body is an honest miss, not a guess.
    if playbook.body_formats_required:
        declared = set(playbook.body_formats)
        if not any(cls == "body" and token.partition(":")[2] in declared
                   for _, token, cls, _ in matched):
            return 0.0, []
    claimed = model.get("trigger_formats", {}).get(playbook.id, set())
    # A format the draft lists under `keywords:` is declared identity too: the
    # trigger may describe the class in prose ("encoding message") while the
    # keyword names the fingerprint the capture must carry.
    claimed = claimed | {kw.partition(":")[2] if kw.startswith("body:") else kw
                         for kw in playbook.keywords}
    strong_format = any(
        cls == "body"
        and token.partition(":")[2] in STRONG_BODY_FORMATS
        and token.partition(":")[2] in claimed
        for _, token, cls, _ in matched)
    strong_form = any(cls == "form" and token in STRONG_FORM_TOKENS
                      for _, token, cls, _ in matched)
    matched.sort(key=lambda item: -item[0])
    out = []
    for _, token, cls, label in matched:
        tier = "Tier B" if cls in TIER_B_CLASSES else "Tier A"
        out.append(f"{label} [{tier}]")
    score = 1.0 - keep
    if strong_format:
        # A complete format fingerprint proves the exposure even when the
        # route name shares nothing with the write-up (the lookalike lab's
        # /leak/phpinfo-page.php case: body:phpinfo alone scored 0.20 in the
        # full library, below the 0.35 admission line, and was silently lost).
        score = max(score, SUGGEST_THRESHOLD)
    if strong_form:
        # A sink-named form field (or a file input) is the mechanism itself;
        # the route name and a second prose token are not required. Generic
        # fields (id/q/name) never take this floor.
        score = max(score, SUGGEST_THRESHOLD)
    return score, out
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


# Field names a real reset form submits. A docs page that QUOTES the form
# (escaped inside a <pre> block) yields no parsed form at all, so this stays
# False for the copy and True only for the page that serves the form.
_RESET_FORM_FIELDS = frozenset({
    "email", "e-mail", "username", "user", "login", "account",
    "password", "new_password", "new-password", "passwd",
})


def _served_reset_form(finding: dict) -> bool:
    """True when the captured response IS a reset form, not prose about one."""
    block = _raw_obj(finding).get("response")
    if not isinstance(block, dict):
        return False
    for side in ("anon", "auth"):
        entry = block.get(side)
        if not isinstance(entry, dict):
            continue
        for form in entry.get("forms") or ():
            for field in form.get("fields") or ():
                name = str(field.get("name") or "").strip().lower()
                if name in _RESET_FORM_FIELDS:
                    return True
    return False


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
        # A documentation route that merely NAMES the class (/guide/password-
        # reset-user-enumeration) is not a reset endpoint. The override admits
        # a suggestion with score 0 on purpose, so it is the one rule that can
        # suggest from the route alone; the doc-copy guard is the bound that
        # keeps a reference page out. Measured: 6 suggestions on 3 decoy pages
        # removed, 0 real detections lost across 47 stored scans.
        #
        # The bound used to read the route alone, which lost a REAL reset form
        # served on /docs/password-reset (measured 2026-10-28: 0 suggestions).
        # A route that reads as documentation but actually answers with a form
        # is an endpoint; the observation, not the path word, decides.
        route = str(finding.get("endpoint_path")
                    or finding.get("value") or "")
        if not _doc_copy_route(route) or _served_reset_form(finding):
            return "password-reset-endpoint"
    return None


# --- Optional gray-zone reviewer (2026-10-28) ----------------------------
# The documentation-copy guard is structural. Two shapes stay ambiguous: the
# real artifact on a documentation-looking route, and a page that serves a
# complete sample. When the operator enables the Anthropic reviewer
# (app/llm_verdict.py), the matcher asks it about THOSE formats only and
# records the answer beside the tier evidence. The deterministic guard's own
# decision remains the default: an unreachable API, a malformed answer or a
# verdict below the confidence floor leaves the format suppressed exactly as
# before. Calls are capped per scan so one match_all cannot stall a scan.
LLM_GRAY_ZONE_MIN_CONFIDENCE = 0.7
LLM_REVIEW_CALL_CAP = 25


def _gray_zone_metas(finding: dict) -> list[dict]:
    """Value-free facts for every format the copy guards refused on this route."""
    block = _raw_obj(finding).get("response")
    if not isinstance(block, dict):
        return []
    route = str(finding.get("endpoint_path") or finding.get("value") or "")
    live_form = _served_reset_form(finding)
    out: list[dict] = []
    for side in ("anon", "auth"):
        entry = block.get(side)
        if not isinstance(entry, dict):
            continue
        media = str(entry.get("content_type") or "").split(";")[0].strip().lower()
        if media in ("text/html", "application/xhtml+xml"):
            # An HTML page is a copy by definition for these formats; that
            # half of the guard is not ambiguous, so it is never reviewed.
            continue
        final_url = str(entry.get("final_url") or "")
        path = urllib.parse.urlsplit(final_url).path if final_url else route
        stats = entry.get("body_stats")
        quoted = entry.get("quoted_formats") or ()
        for name in entry.get("formats") or ():
            name = str(name)
            if name in quoted:
                # A marker that only occurs inside a quoted block is a
                # quotation, not the ambiguous shape: never review it.
                continue
            if _format_evidence_allowed(name, media, entry.get("headers"),
                                        path, body_stats=stats,
                                        json_keys=entry.get("json_keys"),
                                        quoted=quoted):
                continue
            meta = {
                "format": name, "media": media, "route": path,
                "doc_route": _doc_copy_route(path),
                "length": entry.get("length"),
                "live_form": live_form,
            }
            for key in ("lines", "colon_records", "ini_sections", "spec_paths"):
                value = _body_stat(stats, key)
                if value is not None:
                    meta[key] = value
            keys = entry.get("json_keys") or []
            if keys:
                meta["json_root_keys"] = [str(key) for key in keys][:12]
            if not any(item["format"] == name for item in out):
                out.append(meta)
    return out


def _apply_llm_reviews(findings: list[dict], reviewer) -> list[dict]:
    """Annotate findings with formats the reviewer cleared; never drop evidence.

    The annotation only ever WIDENS the set of formats the copy guard allows,
    and only for a confident `real_response` verdict. Everything else keeps
    the deterministic decision, and every call is written to the reviewer's
    audit log with the effect it had.
    """
    reviewed: list[dict] = []
    calls = 0
    for finding in findings:
        metas = _gray_zone_metas(finding)
        if not metas:
            reviewed.append(finding)
            continue
        allow: set[str] = set()
        for meta in metas:
            if calls >= LLM_REVIEW_CALL_CAP:
                reviewer.log(meta, None, "skipped-call-cap", finding.get("id"))
                continue
            verdict = reviewer.review(meta)
            if verdict is not None and not verdict.cached and not verdict.error:
                calls += 1
            cleared = bool(
                verdict is not None and not verdict.error
                and verdict.label == "real_response"
                and verdict.confidence >= LLM_GRAY_ZONE_MIN_CONFIDENCE)
            if cleared:
                allow.add(meta["format"])
            reviewer.log(meta, verdict,
                         "format-evidence-restored" if cleared
                         else "kept-suppressed", finding.get("id"))
        if allow:
            copy = dict(finding)
            copy["llm_format_allow"] = sorted(allow)
            reviewed.append(copy)
        else:
            reviewed.append(finding)
    return reviewed


def match_all(
    playbooks: list[Playbook], findings: list[dict],
    tech_map: dict[str, list[str]] | None = None,
    stats: dict[tuple[str, str], dict] | None = None,
    boosts: dict[str, tuple[float, str]] | None = None,
    forced: set[tuple[str, str]] | None = None,
    llm_reviewer=None,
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
    if llm_reviewer is None:
        # from_env() returns None unless UDJAT_LLM_REVIEW=1 and a key exist, so
        # the default path stays fully deterministic and offline.
        from app import llm_verdict
        llm_reviewer = llm_verdict.from_env()
    if llm_reviewer is not None and findings:
        findings = _apply_llm_reviews(list(findings), llm_reviewer)
    pbkws: list[tuple] = []
    for pb in playbooks:
        if pb.bridge_only:
            # Only a bridge can decide this claim; see Playbook.bridge_only.
            continue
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
    # Isolation rule (2026-10-30): the population df is built from DETERMINISTIC
    # evidence only. A format the LLM reviewer restored is evidence for its own
    # finding, but it must not enter the corpus statistics: measured on the
    # gray-zone lab, admitting one YAML paste moved an unrelated suggestion
    # (swagger-ui-exposed 0.3973 -> gone) merely by raising that token's df.
    population_evidence = _population_evidence(findings, evidence_list)
    fdf: dict[str, int] = {}
    for ev in population_evidence:
        for tok in ev or ():
            fdf[tok] = fdf.get(tok, 0) + 1
    model["finding_df"] = fdf
    model["finding_n"] = sum(1 for ev in population_evidence if ev is not None)
    # PD-2: a pair can only score above zero when the playbook's inventory and
    # the finding's evidence share a token -- `_score_with` appends to `matched`
    # only for tokens present in BOTH, and every non-zero path (including the
    # strong-format and strong-form floors) reads that list. So the scan below
    # walks the finding's own tokens through this index instead of comparing
    # every finding against every draft. `_OVERRIDE_KINDS` and the force-list
    # admit a suggestion at score 0, so those finding kinds keep the full scan.
    token_index: dict[str, list[int]] = {}
    index_by_id: dict[str, list[int]] = {}
    for position, (indexed, _ind, _ctx) in enumerate(pbkws):
        index_by_id.setdefault(indexed.id, []).append(position)
        for indexed_token in model["inventory"].get(indexed.id) or ():
            token_index.setdefault(indexed_token, []).append(position)
    forced_by_kind: dict[str, set[str]] = {}
    for forced_id, forced_kind in forced:
        forced_by_kind.setdefault(forced_kind, set()).add(forced_id)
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
        # Computed once per finding, not once per draft: the identity gate is
        # called for every draft and must not re-parse raw_json each time.
        draft_hay = _draft_identity_hay(f, evidence)
        draft_formats = {tok[len("body:"):] for tok in evidence
                         if tok.startswith("body:")}
        # Both are functions of THIS finding, not of the draft: recomputing
        # them inside the draft loop cost 196k calls for a 2k x 98 pass.
        finding_identity = _tech_identity_tokens(f)
        finding_observed = observed_http_facts(f)
        boost, boost_note = boosts.get(host, (1.0, ""))
        if kind in _OVERRIDE_KINDS:
            candidates = range(len(pbkws))
        else:
            positions = set()
            for evidence_token in evidence:
                positions.update(token_index.get(evidence_token, ()))
            for forced_id in forced_by_kind.get(kind, ()):
                positions.update(index_by_id.get(forced_id, ()))
            candidates = sorted(positions)
        for candidate in candidates:
            pb, ind_kws, ctx_kws = pbkws[candidate]
            # Safety suppression (applies_to / exclude) is NEVER bypassed by
            # the force-list — only the keyword threshold and the prior.
            if _suppressed_tok(pb, kind, tech, main_tokens):
                continue
            # A tech banner may only feed a draft for the product it names.
            # This runs before scoring and is not bypassable by a force-list:
            # `apache` in `Apache-Coyote/1.1` is not evidence for Superset.
            if _tech_product_conflict(pb, kind, f):
                continue
            # Evidence-kind gate ([12]): a draft that names the kind it needs
            # never fires on another kind; a static document never admits an
            # injection/crypto draft.  Runs before scoring and is not
            # bypassable by a force-list.
            if not evidence_kind_allows(pb, f):
                continue
            # An untested draft may not be suggested on generic prose. This is
            # the noise gate measured on PracticeC: without it, 40 of 48
            # suggestions were product CVEs matched on words like "access".
            if _draft_without_identity(pb, f, draft_hay, draft_formats):
                continue
            force = (pb.id, kind) in forced and _force_allowed(pb, f)
            override = signal_override(pb.id, f)
            score, matched = _score_with(pb, kind, tech, ind_kws, ctx_kws,
                                         main_tokens, json_tokens,
                                         model=model, evidence=evidence,
                                         evidence_fields=ev_fields,
                                         identity_tokens=finding_identity,
                                         observed=finding_observed)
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
    # `/blog` and `/blog/` are one endpoint on every server that redirects
    # between them, and the crawl discovers both (measured on PracticeC.shop
    # 2026-10-28: attempt 4 queued the same sqlmap probe twice, once per
    # variant). Fold the trailing slash here so the dedup below sees one slot;
    # the displayed path still comes from the finding itself.
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    param = str(raw.get("param") or "").strip().lower()
    scheme = str(raw.get("scheme") or "").lower()
    return (scheme, host, path, param)


def suggestion_slot(match: dict) -> tuple[str, str, str, str]:
    """The queue's dedupe slot: (host, path, param, playbook).

    One finding row carries the route/param; the same probe on the same slot
    reaches the queue again when a collector records the endpoint a second
    time under another finding. The queue should show the slot, not that
    bookkeeping, so both the page and the collapse action key on this.
    """
    finding = {
        "raw_json": match.get("raw_json") or "",
        "hostname": match.get("hostname") or "",
        "endpoint_path": match.get("endpoint_path") or "",
    }
    scheme, host, path, param = _suggestion_endpoint_key(finding)
    return (host or scheme, path, param, str(match.get("playbook_id") or ""))


#: A decided row is an anchor: its slot was already tested, so older pending
#: rows for the same key are duplicates of a decision, not new work. `rejected`
#: is deliberately absent — that is what the collapse action writes, and
#: anchoring on it would hide every later suggestion for the same slot.
_DECIDED_STATUSES = ("executed", "approved")


def fold_suggestions(rows) -> tuple[dict, dict[int, int]]:
    """Group pending suggestions by slot, anchored on any decided row.

    The newest pending match per slot is the one the operator acts on; the
    rest are returned as `{duplicate_id: kept_id}`. A slot that already has an
    executed/approved row is not a pending slot at all, even when older
    `suggested` rows still carry its key — measured on PracticeB-r4 2026-11-10:
    folding only pending rows reported 140 live slots when most of them had
    already been decided by the deduped batch.
    """
    grouped: dict[tuple, list[dict]] = {}
    for row in rows:
        try:
            key = suggestion_slot(row)
        except (TypeError, ValueError) as exc:
            log.warning("suggestion slot failed for match %s: %s",
                        row.get("match_id"), exc)
            key = ("", "", "", str(row.get("playbook_id") or ""))
        grouped.setdefault(key, []).append(row)
    groups: dict[tuple, list[dict]] = {}
    duplicate_of: dict[int, int] = {}
    for key, members in grouped.items():
        pending = [m for m in members
                   if str(m.get("status") or "") == "suggested"]
        if not pending:
            continue
        anchors = [m for m in members
                   if str(m.get("status") or "") in _DECIDED_STATUSES]
        if anchors:
            keep = max(int(m["match_id"]) for m in anchors)
            for member in pending:
                duplicate_of[int(member["match_id"])] = keep
            continue
        keep = max(int(m["match_id"]) for m in pending)
        groups[key] = pending
        for member in pending:
            match_id = int(member["match_id"])
            if match_id != keep:
                duplicate_of[match_id] = keep
    return groups, duplicate_of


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
