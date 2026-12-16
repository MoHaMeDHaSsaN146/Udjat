"""Operator-initiated batch ingestion (A8/A9): files in, draft playbooks out.

Usage:
    python -m app.ingestion.batch --dir <folder> [--offline | --llm]
        [--limit N] [--exceed-limit] [--out <drafts dir>]

Every file is processed through the existing primitives (read_upload ->
extract_offline or extract_many), stamped tier=draft + auto_try=false with
the canonical PROVENANCE block, screened by the auto-saving safety gate,
deduped against both library dirs, and written only into the drafts dir.
Per document all-or-nothing; per batch a bad/refused file skips, never
aborts. One timestamped manifest is written per run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from app.config import PLAYBOOKS_DRAFTS_DIR
from app.ingestion import provenance, safety
from app.playbook_engine import Playbook

SUFFIXES = {".txt", ".md", ".markdown", ".pdf", ".docx"}
LLM_DEFAULT_LIMIT = 50


def _files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*")
                  if p.is_file() and p.suffix.lower() in SUFFIXES)


def _effective_limit(use_llm: bool, limit: int | None, exceed: bool) -> int | None:
    """None = no cap. LLM default 50; >50 needs --exceed-limit."""
    if not use_llm:
        return limit or None
    if limit is None or limit <= 0:
        return LLM_DEFAULT_LIMIT
    if limit > LLM_DEFAULT_LIMIT and not exceed:
        raise ValueError(
            f"--llm is capped at {LLM_DEFAULT_LIMIT} files per run; "
            "pass --exceed-limit for an explicit override")
    return limit


def save_drafts(items: list[Playbook], out: Path,
                existing: list[Playbook] | None = None) -> dict:
    """Write-new-only drafts; returns id arrays for the manifest."""
    from app.ingestion.extractor import _technique_key, related_id
    from app.playbook_engine import load_playbooks

    out.mkdir(parents=True, exist_ok=True)
    existing = list(existing if existing is not None else load_playbooks())
    ids = {pb.id for pb in existing}
    owners = {_technique_key(pb): pb.id for pb in existing}
    result = {"written": [], "skipped_identical": [], "skipped_existing": []}
    for pb in items:
        if pb.tier != "draft" or pb.auto_try:
            result["skipped_existing"].append(pb.id)
            continue
        dest = (out / f"{pb.id}.yaml").resolve()
        if dest.parent != out.resolve():
            result["skipped_existing"].append(pb.id)
            continue
        related = related_id(pb, existing)
        if related:
            pb = pb.model_copy(deep=True)
            pb.notes = (pb.notes or "") + f"\nRelated: {related}"
        body = yaml.safe_dump(pb.model_dump(exclude_none=True),
                              sort_keys=False, allow_unicode=True)
        if dest.is_file():
            try:
                if dest.read_text(encoding="utf-8") == body:
                    result["skipped_identical"].append(pb.id)
                    continue
            except (OSError, UnicodeError):
                pass
            result["skipped_existing"].append(pb.id)
            continue
        if pb.id in ids or owners.get(_technique_key(pb)) not in (None, pb.id):
            result["skipped_existing"].append(pb.id)
            continue
        dest.write_text(body, encoding="utf-8")
        result["written"].append(pb.id)
        ids.add(pb.id)
        owners[_technique_key(pb)] = pb.id
        existing.append(pb)
    return result


def _stamp_draft(pb: Playbook, path: Path, extraction: str) -> Playbook:
    """Draft stamps shared by both batch lanes.

    tier/auto_try/source are the drafts-only contract; the consent flag closes a
    real gap: before this the batch lane wrote AUTHN/SESS drafts with
    `requires_second_confirmation: false`, so they would have loaded as
    approval-gated-less once promoted. Same rule the proposal lane and the review
    form apply (`propose.SECOND_CONFIRM_CATEGORIES`). Never forces it off — an
    input that already asked for it keeps it.
    """
    from app.ingestion.propose import SECOND_CONFIRM_CATEGORIES

    pb.tier = "draft"
    pb.auto_try = False
    pb.source = f"writeup: {path}"
    if pb.category in SECOND_CONFIRM_CATEGORIES:
        pb.requires_second_confirmation = True
    provenance.stamp_notes(pb, input_kind="writeup", input_ref=str(path),
                           extraction=extraction,
                           extracted_at=provenance.mtime_iso(path))
    return pb


def _extract_offline(text: str, path: Path) -> list[Playbook]:
    from app.ingestion.offline import extract_offline

    pb, _report = extract_offline(text)
    return [_stamp_draft(pb, path, "offline")]


def _extract_llm(text: str, path: Path) -> list[Playbook]:
    from app.ingestion.extractor import extract_many

    books = extract_many(text)
    return [_stamp_draft(pb, path, "llm") for pb in books]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.ingestion.batch",
        description="Ingest a folder of write-ups into draft playbooks "
                    "(operator-initiated, drafts-only).")
    parser.add_argument("--dir", required=True, help="folder of write-ups")
    parser.add_argument("--limit", type=int, default=None,
                        help=f"cap processed files (LLM default {LLM_DEFAULT_LIMIT})")
    parser.add_argument("--llm", action="store_true",
                        help="use the configured model (default: offline heuristics)")
    parser.add_argument("--offline", action="store_true",
                        help="deterministic local parsing (default)")
    parser.add_argument("--exceed-limit", action="store_true",
                        help=f"allow --limit above {LLM_DEFAULT_LIMIT} in the LLM lane")
    parser.add_argument("--out", default=str(PLAYBOOKS_DRAFTS_DIR),
                        help="drafts dir (machine-owned)")
    args = parser.parse_args(argv)

    folder = Path(args.dir)
    if not folder.is_dir():
        print(f"not a folder: {folder}", file=sys.stderr)
        return 2
    if args.llm and args.offline:
        print("choose one of --llm / --offline", file=sys.stderr)
        return 2
    use_llm = bool(args.llm)
    try:
        limit = _effective_limit(use_llm, args.limit, args.exceed_limit)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    from app.ingestion.extractor import read_upload

    out = Path(args.out)
    found = _files(folder)
    files = found[:limit] if limit else found
    written: list[str] = []
    skipped_identical: list[str] = []
    skipped_existing: list[str] = []
    refused_items: list[dict] = []
    dropped_weapon: dict[str, int] = {}
    errors: list[dict] = []
    digests: list[list[str]] = []

    for path in files:
        try:
            data = path.read_bytes()
        except OSError as exc:
            errors.append({"file": path.name, "error": str(exc)})
            continue
        digests.append([path.name, hashlib.sha256(data).hexdigest()])
        try:
            text = read_upload(path.name, data)
        except (ValueError, RuntimeError) as exc:
            errors.append({"file": path.name, "error": str(exc)})
            continue
        # Auto-saving gate: one weapon-family hit refuses the whole document.
        family = safety._is_weapon(text)
        if family:
            preview = next((ln.strip()[:200] for ln in text.splitlines()
                            if safety._is_weapon(ln)), text.strip()[:200])
            refused_items.append({"file": path.name, "id": None,
                                  "family": family, "preview": preview})
            continue
        try:
            items = _extract_llm(text, path) if use_llm else _extract_offline(text, path)
        except (ValueError, RuntimeError) as exc:
            errors.append({"file": path.name, "error": str(exc)})
            continue
        hit = [(pb, safety.scan_playbook(pb)) for pb in items]
        bad = [(pb, found_hit) for pb, found_hit in hit if found_hit]
        if bad:
            for pb, (fam, preview) in bad:
                refused_items.append({"file": path.name, "id": pb.id,
                                      "family": fam, "preview": preview})
            continue
        if not use_llm:
            dropped_weapon[path.name] = 0
        result = save_drafts(items, out)
        written += result["written"]
        skipped_identical += result["skipped_identical"]
        skipped_existing += result["skipped_existing"]

    run_digest = hashlib.sha256(
        json.dumps({"files": digests, "mode": "llm" if use_llm else "offline"},
                   sort_keys=True).encode()).hexdigest()
    manifest = {
        "source": str(folder),
        "files_seen": len(found),
        "processed": len(files),
        "written": written,
        "skipped_identical": skipped_identical,
        "skipped_existing": skipped_existing,
        "dropped_weapon": dropped_weapon,
        "refused_items": refused_items,
        "errors": errors,
        "run_digest": run_digest,
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    manifest_path = out / "_batches" / f"{stamp}.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"batch: {len(written)} written, "
          f"{len(skipped_identical) + len(skipped_existing)} skipped, "
          f"{len(refused_items)} refused; manifest {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
