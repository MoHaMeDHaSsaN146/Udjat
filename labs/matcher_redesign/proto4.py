"""Prototype 3."""

from __future__ import annotations

import math
import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "labs" / "matcher_redesign"))

from app import db, playbook_engine as pe  # noqa: E402
from candidates import CANDIDATES, NEGATIVE_FINDING_IDS, PROJECT  # noqa: E402

BASE = 0.55
P_MAX = 0.55
FIELD_BODY = 0.85
FIELD_CONTEXT = 0.50
FIELD_RAW = 0.25
MULT = {"prose": 1.0, "seg": 1.25, "hdr": 1.25, "cve": 1.30,
        "tmpl": 1.30, "param": 0.60, "num": 0.0}
LEAD_KINDS = {"dork_suggestion", "github_hit"}
# Protocol/markup vocabulary: describes HTTP itself, never a specific weakness.
EXT_IGNORE = {"http", "https", "www", "html", "url", "uri", "endpoint",
              "request", "response", "parameter", "params", "field", "form",
              "page", "body", "status"}

CVE_RE = re.compile(r"\bcve-\d{4}-\d{4,}\b", re.I)
URL_RE = re.compile(r"https?:\\?/\\?/[^\s'\"<>)\]},;]+", re.I)
PATH_RE = re.compile(r"(?<![A-Za-z0-9._])/(?:[A-Za-z0-9._%~/-]+)")
BARE_PATH_RE = re.compile(r"(?<![A-Za-z0-9._/-])(?:[a-z][a-z0-9._-]{2,}/[a-z][a-z0-9._-]{1,})",
                          re.I)
HDR_RE = re.compile(
    r"\b(?:x-[a-z0-9]+(?:-[a-z0-9]+)*|content-type|set-cookie|cache-control|"
    r"strict-transport-security|access-control-allow-origin|access-control-allow-"
    r"credentials|user-agent|forwarded|referer|origin)\b", re.I)
PARAM_RE = re.compile(r"[?&]([a-z][a-z0-9_]{1,30})=", re.I)


def _segments(span: str) -> list[str]:
    raw = span
    if "://" in raw.replace("\\/", "/"):
        raw = urllib.parse.urlsplit(raw.replace("\\/", "/")).path
    else:
        raw = raw.split("?")[0]
    raw = urllib.parse.unquote(raw).replace("\r", "/").replace("\n", "/")
    return [s.strip(".,;:'\"").lower() for s in raw.split("/")
            if s.strip(".,;:'\"") not in ("", ".", "..")]


def _add_path(out: dict[str, str], span: str) -> None:
    segs = _segments(span)
    for s in segs:
        if s.isdigit():
            continue
        base, dot, ext = s.rpartition(".")
        if dot and not base:
            if 3 <= len(ext) <= 6:
                out.setdefault(ext, "seg")
            continue
        if dot and len(ext) <= 6 and ext.isalpha():
            s = base
        if len(s) >= 3:
            out.setdefault(s, "seg")
    if len(segs) >= 2 and segs[-1].isdigit():
        out.setdefault("tmpl:" + segs[0] + "/*/#", "tmpl")


def structural(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    if not text:
        return out
    for m in CVE_RE.finditer(text):
        out.setdefault(m.group(0).lower(), "cve")
    for m in HDR_RE.finditer(text):
        out.setdefault(m.group(0).lower(), "hdr")
    for m in PARAM_RE.finditer(text):
        out.setdefault(m.group(1).lower(), "param")
    for m in URL_RE.finditer(text):
        _add_path(out, m.group(0))
    rest = URL_RE.sub(" ", text)
    for m in PATH_RE.finditer(rest):
        _add_path(out, m.group(0))
    rest = PATH_RE.sub(" ", rest)
    for m in BARE_PATH_RE.finditer(rest):
        _add_path(out, m.group(0))
    return out


def prose_of(text: str) -> list[str]:
    if not text:
        return []
    rest = URL_RE.sub(" ", text)
    rest = PATH_RE.sub(" ", rest)
    rest = BARE_PATH_RE.sub(" ", rest)
    return [t for t in pe.keywords_of(rest) if t not in EXT_IGNORE]


def inventory(playbook) -> dict[str, tuple[float, str]]:
    inv: dict[str, tuple[float, str]] = {}

    def add(tok, fw, cls):
        old = inv.get(tok)
        if old is None or fw > old[0]:
            inv[tok] = (fw, cls)

    for field, fw in ((playbook.trigger.indicator, 1.0),
                      (playbook.trigger.context, FIELD_CONTEXT)):
        for tok in prose_of(field):
            add(tok, fw, "prose")
        for tok, cls in structural(field or "").items():
            add(tok, fw, cls)
    for tok in playbook.keywords:
        add(tok, 1.0, "prose")
    body = " ".join([str(playbook.technique or ""), str(playbook.tool_hint or "")]
                    + [str(s) for s in (playbook.steps or [])])
    for tok, cls in structural(body).items():
        add(tok, FIELD_BODY, cls)
    return inv


def build_model(playbooks):
    invs = {pb.id: inventory(pb) for pb in playbooks}
    df: dict[str, int] = {}
    for inv in invs.values():
        for tok in inv:
            df[tok] = df.get(tok, 0) + 1
    return {"df": df, "n": max(1, len(playbooks)), "inv": invs}


def finding_tokens(finding) -> dict[str, float]:
    value = str(finding.get("value") or "")
    path = str(finding.get("endpoint_path") or "")
    raw = str(finding.get("raw_json") or "")
    out: dict[str, float] = {}
    for text in (value, path):
        for tok in prose_of(text):
            out[tok] = 1.0
        for tok in structural(text):
            out[tok] = 1.0
    for tok in prose_of(raw):
        out.setdefault(tok, FIELD_RAW)
    for tok in structural(raw):
        out[tok] = 1.0
    for tok in (str(finding.get("kind") or "").lower(),
                str(finding.get("category") or "").lower()):
        for part in pe._TOKEN_RE.findall(tok):
            out[part] = 1.0
    return out


def build_finding_df(findings) -> dict[str, int]:
    df: dict[str, int] = {}
    for f in findings:
        if str(f.get("kind") or "").lower() in LEAD_KINDS:
            continue
        toks = {t for t in prose_of(str(f.get("value") or ""))}
        toks |= set(structural(str(f.get("value") or "")))
        toks |= set(prose_of(str(f.get("endpoint_path") or "")))
        toks |= set(structural(str(f.get("endpoint_path") or "")))
        toks |= set(pe._TOKEN_RE.findall(str(f.get("kind") or "").lower()))
        toks |= set(pe._TOKEN_RE.findall(str(f.get("category") or "").lower()))
        for t in toks:
            df[t] = df.get(t, 0) + 1
    return df


def s_pb(model, token) -> float:
    n = model["n"]
    d = model["df"].get(token, 0)
    if d <= 0:
        return 0.0
    if n <= 1:
        return 1.0
    return max(0.15, min(1.0, (1.0 + math.log(n / d)) / (1.0 + math.log(n))))


def s_find(fdf, n_find, token) -> float:
    d = fdf.get(token, 0)
    if d <= 0 or n_find <= 1:
        return 1.0
    return max(0.15, min(1.0, 1.0 / (1.0 + 0.5 * math.log(d))))


def score(pb, finding, model, fdf, n_find):
    if str(finding.get("kind") or "").lower() in LEAD_KINDS:
        return 0.0, []
    inv = model["inv"][pb.id]
    ftok = finding_tokens(finding)
    keep = 1.0
    matched = []
    for tok, (fw, cls) in inv.items():
        if tok not in ftok:
            continue
        mult = MULT.get(cls, 1.0)
        if mult <= 0:
            continue
        s = min(s_pb(model, tok), s_find(fdf, n_find, tok))
        p = min(P_MAX, BASE * s * fw * mult * ftok[tok])
        if p <= 0:
            continue
        keep *= (1.0 - p)
        matched.append((tok, cls, round(p, 3)))
    return 1.0 - keep, matched


def main() -> int:
    playbooks = pe.load_playbooks()
    model = build_model(playbooks)
    db_path = ROOT / "projects" / PROJECT / "project.db"
    findings = {int(f["id"]): f for f in db.get_scan_findings(db_path, 1)}
    fdf = build_finding_df(findings.values())
    n_find = sum(1 for f in findings.values()
                 if str(f.get("kind") or "").lower() not in LEAD_KINDS)
    by_pb = {pb.id: pb for pb in playbooks}
    thr = 0.35
    rec = 0
    for label, outcome, fids, expected in CANDIDATES:
        best = []
        for fid in fids:
            for pid in expected:
                if pid not in by_pb:
                    continue
                sc, m = score(by_pb[pid], findings[fid], model, fdf, n_find)
                best.append((pid, round(sc, 3), m[:4]))
        ok = any(s >= thr for _, s, _ in best)
        rec += ok and outcome == "C"
        print(f"{'OK ' if ok else 'MISS'} [{outcome}] {label:<18} "
              f"{[(p[:26], s) for p, s, _ in best]}")
    print(f"\nC recovered: {rec}/20")
    fp = []
    for fid in NEGATIVE_FINDING_IDS:
        for pb in playbooks:
            sc, m = score(pb, findings[fid], model, fdf, n_find)
            if sc >= thr:
                fp.append((fid, pb.id, round(sc, 3), m[:4]))
    print(f"negative pairs above threshold: {len(fp)}")
    for row in fp[:30]:
        print("  FP", row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
