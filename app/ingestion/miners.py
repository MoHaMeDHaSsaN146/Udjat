"""Free-corpora miners (16.4): deterministic parsers, never AI, never raw payloads.

Sources -> draft-tier Playbooks written ONLY into playbooks_drafts/:
- nuclei-templates (local clone via `nuclei -ut`): id/info/severity/
  description/matchers per template. Sanitization (Hard Rule 7) is
  structural: steps describe running nuclei WITH that template id and
  checking its own matcher signal — the template's raw requests/payload
  blocks are never read for content, only counted.
- OWASP WSTG markdown chapters: "How to Test" sections -> steps.
- HackTricks/PayloadsAllTheThings (optional clone): generic markdown
  section splitter, same sanitization.

Every mined draft is validated by the Playbook schema, stamped
tier=draft + auto_try=false, and screened by assert_clean() (the 16.3
weapon denylist over steps/tool_hint/technique). Re-mining is
idempotent (filename-keyed, identical bytes skipped).

CLI: python -m app.ingestion.miners --source nuclei --dir ~/nuclei-templates
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
from pathlib import Path

import yaml

from app.config import PLAYBOOKS_DRAFTS_DIR
from app.ingestion import provenance
from app.ingestion.safety import WEAPON_PATTERNS, _is_weapon, assert_clean
from app.playbook_engine import Playbook

log = logging.getLogger(__name__)

NUCLEI_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium",
                   "low": "low", "info": "info", "unknown": None}

WSTG_CATEGORY = {"INPV": "INPVAL", "ATHN": "AUTHN", "ATHZ": "AUTHZ",
                 "SESS": "SESS", "CONF": "CONFIG", "CRYP": "CRYPST",
                 "BUSL": "BUSLOGIC", "CLNT": "CLIENT", "INFO": "INFO",
                 "IDNT": "IDENT", "ERRH": "ERR"}

_HOWTO_RE = re.compile(r"(?im)^\s*#{1,4}\s*how to test\s*$")
_SECTION_RE = re.compile(r"(?im)^\s*#{1,4}\s+(.+?)\s*$")
_BULLET_RE = re.compile(r"^\s*(?:\d+[.)]|[-*+])\s+(.+)$")


def _kebab(text: str, prefix: str, limit: int = 80) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    slug = slug[:limit].strip("-") or "item"
    return f"{prefix}-{slug}"[:100]


def _clean_lines(lines: list[str], cap: int = 20) -> tuple[list[str], int]:
    """Keep non-weapon lines (capped); return (kept, dropped_count)."""
    kept: list[str] = []
    dropped = 0
    for line in lines:
        line = str(line or "").strip()
        if not line:
            continue
        if _is_weapon(line):
            dropped += 1
            continue
        if line not in kept:
            kept.append(line[:2000])
        if len(kept) >= cap:
            break
    return kept, dropped


def _matcher_signal(template: dict) -> str:
    """Human-readable summary of a nuclei template's own matchers (capped)."""
    bits: list[str] = []
    matchers = template.get("matchers", []) if isinstance(template, dict) else []
    if not isinstance(matchers, list):
        return "template matchers"
    for m in matchers:
        if not isinstance(m, dict):
            continue
        kind = str(m.get("type", ""))
        words = m.get("words", []) if isinstance(m.get("words"), list) else []
        status = m.get("status", []) if isinstance(m.get("status"), list) else []
        part = str(m.get("part", "body"))
        desc = kind
        if words:
            desc += " words=" + ",".join(str(w)[:60] for w in words[:5])
        if status:
            desc += " status=" + ",".join(str(s) for s in status[:5])
        desc += f" part={part}"
        bits.append(desc[:200])
        if len(bits) >= 3:
            break
    return "; ".join(bits) or "template matchers"


def mine_nuclei_template(path: Path) -> Playbook | None:
    """One nuclei template file -> draft Playbook, or None (skip quietly).

    Only id/info/severity/description/matchers are read — requests/payload
    blocks are never opened for content (structural sanitization).
    """
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        return None
    if not isinstance(data, dict):
        return None
    tid = str(data.get("id", "") or "").strip()
    info = data.get("info", {}) if isinstance(data.get("info"), dict) else {}
    if not tid or not isinstance(info, dict):
        return None
    name = str(info.get("name", "") or tid)[:200]
    severity = NUCLEI_SEVERITY.get(str(info.get("severity", "") or "").lower())
    signal = _matcher_signal(data)
    description = str(info.get("description", "") or "")[:500]
    steps = [f"Run nuclei with this template against the in-scope host: nuclei -u <host> -t {tid}",
             f"Confirm the template's own detection signal ({signal}) — a match is the finding, nothing further is proven by it"]
    pb = Playbook.model_validate({
        "id": _kebab(tid, "nuclei"),
        "category": _category_from_tags(info.get("tags", [])),
        "trigger": {"indicator": f"nuclei template {tid} matched",
                     "context": "host where the template applies"},
        "technique": None,
        "steps": steps,
        "verification": {
            "true_positive": f"nuclei reports the template as matched ({signal})",
            "false_positive": "template errored, mismatched version fingerprint, or matched a honeypot/banner quirk — re-run the single template verbosely before concluding",
        },
        "tool_hint": f"nuclei -u <host> -t {tid}",
        "confidence": "low",
        "severity": severity,
        "auto_try": False,
        "source": "mined:nuclei",
        "notes": ("Mined from nuclei-templates (unreviewed draft). "
                  + description)[:1000] or None,
        "references": [],
        "tier": "draft",
    })
    provenance.stamp_notes(pb, input_kind="corpus", input_ref=str(path),
                           extraction="miner",
                           extracted_at=provenance.mtime_iso(path))
    assert_clean(pb)
    return pb


def _category_from_tags(tags) -> str:
    if not isinstance(tags, list):
        return "INFO"
    joined = " ".join(str(t or "").lower() for t in tags)
    for keyword, category in (("xss", "INPVAL"), ("sqli", "INPVAL"),
                              ("lfi", "INPVAL"), ("rce", "INPVAL"), ("ssti", "INPVAL"),
                              ("ssrf", "INPVAL"), ("xxe", "INPVAL"),
                              ("auth", "AUTHN"), ("login", "AUTHN"), ("jwt", "AUTHN"),
                              ("session", "SESS"), ("cookie", "SESS"),
                              ("cors", "CONFIG"), ("misconfig", "CONFIG"),
                              ("exposure", "CONFIG"), ("panel", "CONFIG"),
                              ("ssl", "CRYPST"), ("tls", "CRYPST"),
                              ("csrf", "CONFIG"), ("redirect", "CONFIG"),
                              ("graphql", "CONFIG"), ("headers", "CONFIG")):
        if keyword in joined:
            return category
    return "INFO"


def _markdown_sections(text: str) -> list[tuple[str, str]]:
    marks = [(m.start(), m.end(), m.group(1).strip())
             for m in _SECTION_RE.finditer(text or "")]
    if not marks:
        return [("", text or "")]
    out: list[tuple[str, str]] = []
    if marks[0][0] > 0:
        out.append(("", text[:marks[0][0]]))
    for i, (start, end, heading) in enumerate(marks):
        stop = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        out.append((heading, text[end:stop]))
    return out


def _section_body(sections: list[tuple[str, str]], *wants: str,
                  max_lines: int = 40) -> list[str]:
    for heading, body in sections:
        if any(w in heading.lower() for w in wants):
            lines = [l.strip() for l in body.splitlines() if l.strip()]
            bulleted = [m.group(1).strip() for l in lines
                        if (m := _BULLET_RE.match(l))]
            return (bulleted or lines)[:max_lines]
    return []


def mine_wstg_chapter(path: Path, base_url: str = "") -> Playbook | None:
    """One WSTG markdown chapter -> draft Playbook, or None."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    stem = path.stem.upper()
    found_code = re.search(r"WSTG-[A-Z]{3,4}-\d+", text.upper())
    code = found_code.group(0) if found_code else stem
    prefix = code.split("-")[1] if code.startswith("WSTG-") else code[:4]
    category = WSTG_CATEGORY.get(prefix, "INFO")
    sections = _markdown_sections(text)
    title = next((h for h, _ in sections if h), stem)
    howto = _section_body(sections, "how to test", "testing")
    steps, _dropped = _clean_lines(howto)
    if not steps:
        return None
    references = [f"{base_url.rstrip('/')}/{path.name}"] if base_url else []
    pb = Playbook.model_validate({
        "id": _kebab(code, "wstg"),
        "category": category,
        "trigger": {"indicator": title[:300], "context": "WSTG test case"},
        "technique": None,
        "steps": steps,
        "verification": {
            "true_positive": "the chapter's expected vulnerable behavior is observed",
            "false_positive": "behavior matches the remediated baseline — confirm against a patched instance",
        },
        "tool_hint": None,
        "confidence": "low",
        "severity": None,
        "auto_try": False,
        "source": "mined:wstg",
        "notes": "Mined from OWASP WSTG (unreviewed draft).",
        "references": references,
        "tier": "draft",
    })
    provenance.stamp_notes(pb, input_kind="corpus", input_ref=str(path),
                           extraction="miner",
                           extracted_at=provenance.mtime_iso(path))
    assert_clean(pb)
    return pb


def mine_markdown_dir(root: Path, prefix: str, base_url: str = "") -> list[Playbook]:
    """Generic markdown miner (HackTricks/PayloadsAllTheThings-style repos)."""
    out: list[Playbook] = []
    if not root.is_dir():
        log.warning("miner source missing: %s", root)
        return out
    for path in sorted(root.rglob("*.md")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        sections = _markdown_sections(text)
        title = next((h for h, _ in sections if h), path.stem)
        lines = [l.strip() for _, b in sections for l in b.splitlines() if l.strip()]
        bulleted = [m.group(1).strip() for l in lines if (m := _BULLET_RE.match(l))]
        steps, _dropped = _clean_lines(bulleted or lines[:20])
        if not steps:
            continue
        try:
            pb = Playbook.model_validate({
                "id": _kebab(f"{prefix}-{path.stem}", prefix),
                "category": "INFO",
                "trigger": {"indicator": title[:300], "context": f"mined notes ({prefix})"},
                "technique": None,
                "steps": steps,
                "verification": {
                    "true_positive": "the notes' expected vulnerable behavior is observed",
                    "false_positive": "behavior matches the remediated baseline — confirm against a patched instance",
                },
                "tool_hint": None,
                "confidence": "low",
                "severity": None,
                "auto_try": False,
                "source": f"mined:{prefix}",
                "notes": f"Mined notes, unreviewed draft ({prefix}).",
                "references": ([f"{base_url.rstrip('/')}/{path.name}"] if base_url else []),
                "tier": "draft",
            })
        except ValueError:
            continue
        provenance.stamp_notes(pb, input_kind="corpus", input_ref=str(path),
                               extraction="miner",
                               extracted_at=provenance.mtime_iso(path))
        try:
            assert_clean(pb)
        except ValueError as exc:
            log.info("miner dropped unsanitizable draft: %s", exc)
            continue
        out.append(pb)
    return out


def default_templates_dir() -> Path | None:
    candidate = Path.home() / "nuclei-templates"
    return candidate if candidate.is_dir() else None


def write_drafts(playbooks: list[Playbook], drafts_dir: Path) -> dict:
    """Idempotent draft write: filename-keyed; identical bytes skipped.

    Returns {written, skipped_identical, skipped_existing, overwritten}.
    Machine-owned dir: changed upstream content overwrites the same file.
    An id or technique-key already present in the shipped library (or under
    another id) is skipped — dedup never deletes or merges content.
    """
    from app.ingestion.extractor import _technique_key, related_id
    from app.playbook_engine import PLAYBOOKS_DIR, load_playbooks

    counts = {"written": 0, "skipped_identical": 0,
              "skipped_existing": 0, "overwritten": 0}
    drafts_dir.mkdir(parents=True, exist_ok=True)
    existing = load_playbooks()
    related_pool = list(existing)
    owners = {_technique_key(pb): pb.id for pb in existing}
    for pb in playbooks:
        if pb.tier != "draft" or pb.auto_try:
            log.warning("miner refusing non-draft playbook %s", pb.id)
            continue
        dest = (drafts_dir / f"{pb.id}.yaml").resolve()
        if dest.parent != drafts_dir.resolve():
            log.warning("miner refusing path escape for %s", pb.id)
            continue
        if (PLAYBOOKS_DIR / f"{pb.id}.yaml").exists():
            counts["skipped_existing"] += 1
            continue
        owner = owners.get(_technique_key(pb))
        if owner and owner != pb.id:
            counts["skipped_existing"] += 1
            continue
        related = related_id(pb, related_pool)
        if related:
            pb = pb.model_copy(deep=True)
            pb.notes = (pb.notes or "") + f"\nRelated: {related}"
        body = yaml.safe_dump(pb.model_dump(exclude_none=True),
                              sort_keys=False, allow_unicode=True)
        if dest.is_file():
            try:
                if dest.read_text(encoding="utf-8") == body:
                    counts["skipped_identical"] += 1
                    continue
            except (OSError, UnicodeError):
                pass
            counts["overwritten"] += 1
        else:
            counts["written"] += 1
        dest.write_text(body, encoding="utf-8")
        owners[_technique_key(pb)] = pb.id
    log.info("miner drafts: %s into %s", counts, drafts_dir)
    return counts


def write_draft_new(pb: Playbook, drafts_dir: Path,
                    existing: list[Playbook] | None = None) -> tuple[str, Path]:
    """Write one draft without ever replacing an existing file.

    Returns ("written" | "skipped_existing", path). Used by the chat and
    agent lanes: an existing file or an equivalent methodology always wins
    (unlike miner re-runs, which may refresh their own machine-owned file).
    """
    if pb.tier != "draft" or pb.auto_try:
        raise ValueError(f"refusing non-draft playbook {pb.id!r}")
    # Choke-point enforcement (mirrors extractor.extract_many, propose,
    # and batch._stamp_draft): every lane that funnels through here stamps
    # credential/session-sensitive drafts, and never forces the flag off.
    # Lazy import: propose imports write_draft_new at module level.
    from app.ingestion.propose import SECOND_CONFIRM_CATEGORIES
    if pb.category in SECOND_CONFIRM_CATEGORIES:
        pb.requires_second_confirmation = True
    drafts_dir.mkdir(parents=True, exist_ok=True)
    dest = (drafts_dir / f"{pb.id}.yaml").resolve()
    if dest.parent != drafts_dir.resolve():
        raise ValueError(f"refusing to write outside drafts dir: {dest}")
    if existing is None:
        from app.playbook_engine import load_playbooks
        existing = load_playbooks()
    from app.ingestion.extractor import _technique_key
    if pb.id in {p.id for p in existing}:
        return "skipped_existing", dest
    owners = {_technique_key(p): p.id for p in existing}
    owner = owners.get(_technique_key(pb))
    if owner and owner != pb.id:
        return "skipped_existing", dest
    body = yaml.safe_dump(pb.model_dump(exclude_none=True),
                          sort_keys=False, allow_unicode=True)
    try:
        with dest.open("x", encoding="utf-8") as handle:
            handle.write(body)
    except FileExistsError:
        return "skipped_existing", dest
    return "written", dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.ingestion.miners",
        description="Mine free corpora into draft-tier playbooks (review before use).")
    parser.add_argument("--source", required=True,
                        choices=["nuclei", "wstg", "hacktricks"])
    parser.add_argument("--dir", dest="source_dir", default=None,
                        help="corpus root (default: ~/nuclei-templates for nuclei)")
    parser.add_argument("--out", default=str(PLAYBOOKS_DRAFTS_DIR),
                        help="drafts dir (machine-owned)")
    parser.add_argument("--limit", type=int, default=0,
                        help="cap mined files (0 = no cap)")
    parser.add_argument("--base-url", default="",
                        help="prefix for references links")
    args = parser.parse_args(argv)
    root = Path(args.source_dir) if args.source_dir else None
    if args.source == "nuclei":
        root = root or default_templates_dir()
        if root is None:
            print("no nuclei-templates found (nuclei -ut, or pass --dir)", file=sys.stderr)
            return 2
        found = sorted(root.rglob("*.yaml"))
        if args.limit:
            found = found[:args.limit]
        mined = [pb for p in found if (pb := mine_nuclei_template(p)) is not None]
    elif args.source == "wstg":
        if root is None or not root.is_dir():
            print("pass --dir <owasp-wstg document root>", file=sys.stderr)
            return 2
        found = sorted(root.rglob("*.md"))
        if args.limit:
            found = found[:args.limit]
        mined = [pb for p in found if (pb := mine_wstg_chapter(p, args.base_url)) is not None]
    else:
        if root is None or not root.is_dir():
            print("pass --dir <notes repo root>", file=sys.stderr)
            return 2
        mined = mine_markdown_dir(root, "hacktricks", args.base_url)
        if args.limit:
            mined = mined[:args.limit]
    counts = write_drafts(mined, Path(args.out))
    print(f"mined={len(mined)} {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
