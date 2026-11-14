"""One-shot patch: port the calibrated evidence scoring into the engine.

Run from the repo root. Idempotent guard: refuses if the new markers exist.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "app" / "playbook_engine.py"

DOC_OLD = '''Matcher design (deliberately simple, works for future operator playbooks too):
- keywords are taken from trigger.indicator (weight 1) and trigger.context
  (weight 0.5), after dropping glue words and tokens shorter than 3 chars.
- 14.10: matching is REAL TOKEN matching — a keyword scores only on exact
  token equality against the finding's token set (so "auth" no longer
  matches "oauth"/"author"). raw_json matches count at 0.25x (they are
  noisy metadata, not the finding itself).
- score = matched_weight / total_weight; suggest when score >=
  SUGGEST_THRESHOLD. Precision over recall: a terse finding may miss a
  suggestion; a rich finding matches. The reason string (matched keywords
  + score) is stored in the match row's `result` column so the operator
  can see WHY it was suggested; a later execution overwrites it.
'''

DOC_NEW = '''Matcher design — 2026-10-22 evidence scoring (replaces count-ratio):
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
  p = EVIDENCE_BASE * specificity * field_weight * class_multiplier.
  It is accumulated evidence, not "fraction of the playbook's words seen":
  one distinctive anchor (a documented path, product name, header or CVE)
  clears SUGGEST_THRESHOLD; generic vocabulary overlap alone cannot.
- precision over recall is unchanged in intent: a terse finding may still
  miss; coincidental shared words no longer count. The reason string lists
  the matched evidence and the score, so the operator can see WHY.
'''

CONST_OLD = '''_TOKEN_RE = re.compile(r"[a-z0-9]+")
'''

CONST_NEW = '''_TOKEN_RE = re.compile(r"[a-z0-9]+")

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
    "hdr": 1.25,       # header name ("x-forwarded-vdom")
    "cve": 1.30,       # a CVE id is the most specific identifier there is
    "tmpl": 1.30,      # numeric-id path shape ("api/*/#")
    "param": 0.75,     # a parameter NAME alone is weak evidence
}
# OSINT pointers are leads, not target assets; matching an endpoint playbook
# against "https://www.google.com/search?q=..." is a category error.
_LEAD_KINDS = frozenset({"dork_suggestion", "github_hit"})
# Protocol/markup vocabulary: describes HTTP itself, never a weakness.
_WEB_VOCAB = frozenset({
    "http", "https", "www", "html", "url", "uri", "endpoint", "request",
    "response", "parameter", "params", "field", "form", "page", "body",
    "status", "type", "content",
})
# Extension / default-document vocabulary: structurally ubiquitous.
_NOT_EVIDENCE = frozenset({
    "html", "htm", "php", "asp", "aspx", "jsp", "js", "css", "json", "xml",
    "txt", "jpg", "jpeg", "png", "gif", "ico", "svg", "woff", "index",
    "default",
})
_CVE_RE = re.compile(r"\\bcve-\\d{4}-\\d{4,}\\b", re.I)
_URL_RE = re.compile(r"https?:\\\\?/\\\\?/[^\\s'\\"<>)\\]},;]+", re.I)
_PATH_RE = re.compile(r"(?<![A-Za-z0-9._])/(?:[A-Za-z0-9._%~/-]+)")
_BARE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9._/-])(?:[a-z][a-z0-9._-]{2,}/[a-z][a-z0-9._-]{1,})", re.I)
_HEADER_RE = re.compile(
    r"\\b(?:x-[a-z0-9]+(?:-[a-z0-9]+)*|content-type|set-cookie|cache-control|"
    r"strict-transport-security|access-control-allow-origin|"
    r"access-control-allow-credentials|user-agent|forwarded|referer|origin)\\b",
    re.I)
_PARAM_RE = re.compile(r"[?&]([a-z][a-z0-9_]{1,30})=", re.I)
'''

HELPERS_ANCHOR = '''def _main_tokens(finding: dict) -> set[str]:
'''

HELPERS_NEW = '''def _prose_tokens(text: str | None) -> list[str]:
    """Prose tokens only — URLs, paths and query strings are structural.

    Keeping them out of the prose bucket is what stops a placeholder such as
    "https://host/actuator" from matching "https" or "host" in a finding.
    """
    if not text:
        return []
    rest = _URL_RE.sub(" ", text)
    rest = _PATH_RE.sub(" ", rest)
    rest = _BARE_PATH_RE.sub(" ", rest)
    rest = re.sub(r"[?&][^\\s]*", " ", rest)
    return [tok for tok in keywords_of(rest)
            if tok not in _WEB_VOCAB and tok not in _NOT_EVIDENCE]


def _path_segments(span: str) -> list[str]:
    raw = span
    if "://" in raw.replace("\\\\/", "/"):
        raw = urllib.parse.urlsplit(raw.replace("\\\\/", "/")).path
    else:
        raw = raw.split("?")[0]
    raw = urllib.parse.unquote(raw).replace("\\r", "/").replace("\\n", "/")
    return [seg.strip(".,;:'\\"").lower() for seg in raw.split("/")
            if seg.strip(".,;:'\\"") not in ("", ".", "..")]


def _add_path_evidence(out: dict[str, str], span: str) -> None:
    segs = _path_segments(span)
    for seg in segs:
        if seg.isdigit():
            continue
        base, dot, ext = seg.rpartition(".")
        if dot and not base:                    # dotfile: .env, .git
            seg = ext
        elif dot and len(ext) <= 6 and ext.isalpha():
            seg = base                          # index.php -> index
        if len(seg) >= 3 and seg not in _NOT_EVIDENCE:
            out.setdefault(seg, "seg")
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
    for m in _CVE_RE.finditer(text):
        out.setdefault("cve:" + m.group(0).lower(), "cve")
    for m in _HEADER_RE.finditer(text):
        out.setdefault("hdr:" + m.group(0).lower(), "hdr")
    for m in _PARAM_RE.finditer(text):
        name = m.group(1).lower()
        if name not in _WEB_VOCAB:
            out.setdefault("param:" + name, "param")
    for m in _URL_RE.finditer(text):
        _add_path_evidence(out, m.group(0))
    rest = _URL_RE.sub(" ", text)
    for m in _PATH_RE.finditer(rest):
        _add_path_evidence(out, m.group(0))
    rest = _PATH_RE.sub(" ", rest)
    for m in _BARE_PATH_RE.finditer(rest):
        _add_path_evidence(out, m.group(0))
    return out


def _playbook_evidence(playbook: "Playbook") -> dict[str, tuple[float, str]]:
    """token -> (field_weight, class) for one playbook, built ONCE per load."""
    ev: dict[str, tuple[float, str]] = {}

    def add(tok: str, weight: float, cls: str) -> None:
        cur = ev.get(tok)
        if cur is None or weight > cur[0]:
            ev[tok] = (weight, cls)

    for text, weight in ((playbook.trigger.indicator, 1.0),
                         (playbook.trigger.context, 0.5)):
        for tok in _prose_tokens(text):
            add(tok, weight, "prose")
        for tok, cls in structural_tokens(text or "").items():
            add(tok, weight, cls)
    for tok in playbook.keywords:
        add(str(tok).lower(), 1.0, "prose")
    body = " ".join(
        [str(playbook.technique or ""), str(playbook.tool_hint or "")]
        + [str(step) for step in (playbook.steps or [])]
    )
    for tok, cls in structural_tokens(body).items():
        add(tok, FIELD_BODY_WEIGHT, cls)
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


def _finding_evidence(finding: dict) -> dict[str, float]:
    """token -> finding-side multiplier (1.0 direct, 0.25 raw_json)."""
    value = str(finding.get("value") or "")
    path = str(finding.get("endpoint_path") or "")
    raw = str(finding.get("raw_json") or "")
    out: dict[str, float] = {}
    for text in (value, path):
        for tok in _prose_tokens(text):
            out[tok] = 1.0
        for tok in structural_tokens(text):
            out[tok] = 1.0
    for tok in _prose_tokens(raw):
        out.setdefault(tok, RAW_JSON_WEIGHT)
    for tok in structural_tokens(raw):
        out[tok] = 1.0
    for text in (str(finding.get("kind") or ""), str(finding.get("category") or "")):
        for part in _TOKEN_RE.findall(text.lower()):
            if part not in _WEB_VOCAB:
                out[part] = 1.0
    return out


def _finding_population_df(findings: list[dict]) -> dict[str, int]:
    """Document frequency of each evidence token across one scan's findings."""
    df: dict[str, int] = {}
    for f in findings:
        if str(f.get("kind") or "").lower() in _LEAD_KINDS:
            continue
        toks: set[str] = set()
        for text in (str(f.get("value") or ""), str(f.get("endpoint_path") or "")):
            toks |= set(_prose_tokens(text))
            toks |= set(structural_tokens(text))
        for text in (str(f.get("kind") or ""), str(f.get("category") or "")):
            toks |= {p for p in _TOKEN_RE.findall(text.lower())
                     if p not in _WEB_VOCAB}
        for tok in toks:
            df[tok] = df.get(tok, 0) + 1
    return df


def _evidence_label(token: str, cls: str) -> str:
    if ":" not in token:
        return token
    _, _, bare = token.partition(":")
    suffix = {"hdr": "header", "param": "parameter", "cve": "cve",
              "tmpl": "path shape"}.get(cls, cls)
    return f"{bare} ({suffix})"


def _leading_kind(finding: dict) -> bool:
    return str(finding.get("kind") or "").lower() in _LEAD_KINDS


def _main_tokens(finding: dict) -> set[str]:
'''

SCORE_OLD = '''def match_score(playbook: Playbook, finding: dict) -> tuple[float, list[str]]:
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
                       ind_kws, ctx_kws, main_tokens, json_tokens)


def _score_with(playbook: Playbook, kind: str, tech,
                ind_kws: list[str], ctx_kws: list[str],
                main_tokens: set[str], json_tokens: set[str]
                ) -> tuple[float, list[str]]:
    """Score with precomputed keywords + token sets (16.4: match_all
    tokenizes each finding and each playbook ONCE instead of once per
    playbook×finding comparison)."""
    if _suppressed_tok(playbook, kind, tech, main_tokens):
        return 0.0, []

    def weight(kws: list[str], field_weight: float) -> tuple[float, list[str], list[str]]:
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
'''

SCORE_NEW = '''def match_score(playbook: Playbook, finding: dict) -> tuple[float, list[str]]:
    """One pair, scored with a one-playbook corpus (no scan population).

    Diagnostic/diagnostic-test entry point: specificity is the playbook-corpus
    one and every token is equally rare, so this is the most permissive form of
    the same evidence score. Production matching goes through match_all, which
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
                       model=model, evidence=_finding_evidence(finding))


def _score_with(playbook: Playbook, kind: str, tech,
                ind_kws: list[str], ctx_kws: list[str],
                main_tokens: set[str], json_tokens: set[str],
                model: dict | None = None,
                evidence: dict[str, float] | None = None
                ) -> tuple[float, list[str]]:
    """Evidence score for one playbook × finding pair.

    16.4 keeps the per-finding/per-playbook work out of this function: the
    corpus model (playbook inventories) and the finding's evidence dict are
    built once per load / once per finding and passed in.

    model=None keeps the legacy count-ratio for callers that have no corpus
    (it is still what `_score_with`-only tests measure); every production path
    passes a model and gets the evidence score.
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
    matched: list[tuple[float, str]] = []
    for token, (field_weight, cls) in inventory.items():
        find_mult = evidence.get(token)
        if find_mult is None:
            continue
        specificity = min(_specificity(df, n, token),
                          _population_specificity(fdf, nf, token))
        p = min(EVIDENCE_MAX, EVIDENCE_BASE * specificity * field_weight
                * EVIDENCE_CLASS_MULTIPLIER.get(cls, 1.0) * find_mult)
        if p <= 0:
            continue
        keep *= (1.0 - p)
        matched.append((p, _evidence_label(token, cls)))
    matched.sort(key=lambda item: -item[0])
    return 1.0 - keep, [label for _, label in matched]
'''

MATCH_ALL_OLD = '''    forced = forced or set()
    boosts = boosts or {}
    scored_all: list[tuple[int, float, Suggestion, Playbook]] = []
    for f in findings:
        host = str(f.get("hostname", "")).lower()
        kind = str(f.get("kind", ""))
        service_id = f.get("service_id")
        lookup = f"service:{service_id}" if service_id is not None else host
        tech = tech_map.get(lookup, []) if tech_map is not None else None
        main_tokens = _main_tokens(f)
        json_tokens = set(_TOKEN_RE.findall(str(f.get("raw_json") or "").lower()))
        boost, boost_note = boosts.get(host, (1.0, ""))
'''

MATCH_ALL_NEW = '''    forced = forced or set()
    boosts = boosts or {}
    # 2026-10-22: build the corpus model and the scan's finding population
    # ONCE. Every score below is evidence accumulated against both.
    model = build_corpus_model(playbooks)
    model["finding_df"] = _finding_population_df(findings)
    model["finding_n"] = sum(1 for f in findings
                             if not _leading_kind(f))
    scored_all: list[tuple[int, float, Suggestion, Playbook]] = []
    for f in findings:
        host = str(f.get("hostname", "")).lower()
        kind = str(f.get("kind", ""))
        service_id = f.get("service_id")
        lookup = f"service:{service_id}" if service_id is not None else host
        tech = tech_map.get(lookup, []) if tech_map is not None else None
        main_tokens = _main_tokens(f)
        json_tokens = set(_TOKEN_RE.findall(str(f.get("raw_json") or "").lower()))
        evidence = _finding_evidence(f)
        boost, boost_note = boosts.get(host, (1.0, ""))
'''

SCORE_CALL_OLD = '''            score, matched = _score_with(pb, kind, tech, ind_kws, ctx_kws,
                                         main_tokens, json_tokens)
'''

SCORE_CALL_NEW = '''            score, matched = _score_with(pb, kind, tech, ind_kws, ctx_kws,
                                         main_tokens, json_tokens,
                                         model=model, evidence=evidence)
'''


def main() -> int:
    text = TARGET.read_text(encoding="utf-8")
    if "_playbook_evidence" in text:
        print("already patched")
        return 0
    replacements = [
        (DOC_OLD, DOC_NEW),
        (CONST_OLD, CONST_NEW),
        (HELPERS_ANCHOR, HELPERS_NEW),
        (SCORE_OLD, SCORE_NEW),
        (MATCH_ALL_OLD, MATCH_ALL_NEW),
        (SCORE_CALL_OLD, SCORE_CALL_NEW),
    ]
    for old, new in replacements:
        if text.count(old) != 1:
            raise SystemExit(f"anchor not unique ({text.count(old)}): {old[:60]!r}")
        text = text.replace(old, new)
    if "\nimport math\n" not in text:
        text = text.replace("import json\nimport logging\n",
                            "import json\nimport logging\nimport math\n", 1)
    TARGET.write_text(text, encoding="utf-8")
    print(f"patched {TARGET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
