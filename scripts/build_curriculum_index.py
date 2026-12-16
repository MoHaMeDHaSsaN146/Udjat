#!/usr/bin/env python3
"""Generate curriculum/CURRICULUM_INDEX.md (A1 census + SKILL CARDs).

Facts only, derived every run:
  - playbook YAML fields (authored tier floor, not effective_tier)
  - CHECK_FUNCS registry and INPUT_SPECS operator contracts
  - training-table fixture ids and their `teaches` mappings
  - pack manifests (member ids only)
  - consent layers and exam lane

Line numbers appear only here, never in hand-authored curriculum artifacts.
Run with --check to fail when the committed index is stale. The revision pin
line records the tree state at generation time; --check ignores that one line
so committing the index cannot invalidate the index it just committed.

This script is deliberately beside scripts/update_docs.py, not inside it:
separate failure domains, same no-drift ethos.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import checks, playbook_engine  # noqa: E402
from app.config import PLAYBOOKS_DIR  # noqa: E402

INDEX = ROOT / "curriculum" / "CURRICULUM_INDEX.md"
TRAINING = ROOT / "tests" / "lab_app" / "training_ground_truth.json"
CURRICULUM = ROOT / "curriculum"
PIN_INPUTS = (
    "playbooks",
    "curriculum",
    "tests/lab_app/training_ground_truth.json",
    "tests/lab_app/training_baseline.json",
    "docs/PLAYBOOK_AUTHORING.md",
    "scripts/build_curriculum_index.py",
)
EXCLUDE_FROM_DIRTY = {INDEX.relative_to(ROOT).as_posix()}


def _git(*args: str) -> str:
    try:
        out = subprocess.run(
            ["git", *args], cwd=ROOT, capture_output=True, text=True,
            check=True)
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def revision_pin() -> str:
    commit = _git("rev-parse", "--short", "HEAD") or "no-git"
    status = _git("status", "--porcelain", "--", *PIN_INPUTS)
    dirty: list[Path] = []
    for line in status.splitlines():
        rel = line[3:].strip().strip('"')
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1]
        if rel in EXCLUDE_FROM_DIRTY:
            continue
        path = ROOT / rel
        if path.exists():
            dirty.append(path)
    if not dirty:
        return commit
    latest = max(p.stat().st_mtime for p in dirty)
    stamp = datetime.fromtimestamp(latest, tz=timezone.utc).strftime("%Y-%m-%d")
    return f"{commit} + uncommitted @ {stamp}"


def load_fixtures() -> list[dict]:
    if not TRAINING.exists():
        return []
    try:
        data = json.loads(TRAINING.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [{"id": f"<unreadable: {exc}>", "teaches": []}]
    fixtures = data.get("fixtures") or []
    return [f for f in fixtures if isinstance(f, dict)]


def load_packs() -> list[dict]:
    packs: list[dict] = []
    if not CURRICULUM.exists():
        return packs
    for manifest in sorted(CURRICULUM.glob("*/pack.yaml")):
        try:
            import yaml
            data = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
        except (OSError, ValueError, ImportError) as exc:
            data = {"id": manifest.parent.name, "error": str(exc)}
        data["_dir"] = manifest.parent.name
        packs.append(data)
    return packs


def check_symbol(pid: str) -> str:
    func = checks.CHECK_FUNCS.get(pid)
    if func is None:
        return "—"
    module = getattr(func, "__module__", "")
    return f"`{module}.{getattr(func, '__name__', '?')}`" if module else f"`{func}`"


def input_rows(pid: str) -> list[dict]:
    rows: list[dict] = []
    for spec in checks.INPUT_SPECS.get(pid, []):
        rows.append({
            "name": spec.name,
            "kind": spec.kind,
            "required": bool(spec.required),
            "default": spec.default,
            "help": spec.help,
        })
    return rows


def consent_layers(pb, specs: list[dict]) -> list[str]:
    layers = ["layer 0 — base approval (always)"]
    if pb.requires_second_confirmation:
        layers.append("layer 1 — YAML `requires_second_confirmation`")
    if any(s["name"] == "confirm" and s["kind"] == "checkbox" for s in specs):
        layers.append("layer 2 — required `INPUT_SPECS` `confirm` checkbox")
    if any(s["name"] == "oob_confirm" for s in specs):
        layers.append("layer 3 — OAST double gate (`oob_confirm` + session)")
    return layers


def exam_lane(pid: str, fixtures: list[dict]) -> str:
    for fixture in fixtures:
        if pid in (fixture.get("teaches") or []):
            return f"loopback-graded (`{fixture.get('id', '?')}`)"
    return "declared external / operator-owned lab (no loopback fixture)"


def pack_for(pid: str, packs: list[dict]) -> dict | None:
    for pack in packs:
        if pid in (pack.get("members") or []):
            return pack
    return None


def card(pb, packs: list[dict], fixtures: list[dict]) -> list[str]:
    specs = input_rows(pb.id)
    pack = pack_for(pb.id, packs)
    lines: list[str] = [f"### `{pb.id}`", ""]
    lines.append("| Fact | Value |")
    lines.append("|---|---|")
    lines.append(f"| Category | `{pb.category}` |")
    lines.append(f"| Severity / confidence | `{pb.severity or '—'}` / `{pb.confidence or '—'}` |")
    lines.append(f"| Authored tier floor | `{pb.tier}` (YAML; never `effective_tier`) |")
    lines.append(f"| `auto_try` | `{str(pb.auto_try).lower()}` |")
    lines.append(f"| Check symbol | {check_symbol(pb.id)} |")
    # Nested same-type quotes inside an f-string are a Python 3.12 (PEP 701)
    # feature; this repo runs on 3.11, where the line raised SyntaxError and
    # took `test_index_is_current` down with it. Build the cell first.
    if pack:
        pack_cell = (f"[`{pack.get('id', pack['_dir'])}`]"
                     f"(../{pack['_dir']}/SKILL.md)")
    else:
        pack_cell = '—'
    lines.append(f"| Pack | {pack_cell} |")
    lines.append(f"| Exam lane | {exam_lane(pb.id, fixtures)} |")
    lines.append("")
    lines.append(f"**Trigger:** {pb.trigger.indicator}")
    if pb.trigger.context:
        lines.append(f"**Context:** {pb.trigger.context}")
    if pb.technique:
        lines.append(f"**Technique:** {pb.technique}")
    if pb.tool_hint:
        lines.append(f"**Tool hint:** {pb.tool_hint}")
    if pb.applies_to:
        tech = ", ".join(pb.applies_to.tech) or "—"
        kind = ", ".join(pb.applies_to.kind) or "—"
        lines.append(f"**Applies to:** tech `{tech}`; kind `{kind}` (fail-closed).")
    if pb.exclude:
        lines.append(f"**Exclude patterns:** {', '.join(f'`{e}`' for e in pb.exclude)}")
    if pb.notes:
        lines.append(f"**Notes:** {pb.notes}")
    lines.append("")
    lines.append("**Operator contract (`INPUT_SPECS`):**")
    lines.append("")
    if specs:
        lines.append("| Field | Kind | Required | Default | Help |")
        lines.append("|---|---|---|---|---|")
        for s in specs:
            default = s["default"] if s["default"] else "—"
            help_text = (s["help"] or "").replace("|", "\\|")
            lines.append(
                f"| `{s['name']}` | `{s['kind']}` | "
                f"{'yes' if s['required'] else 'no'} | `{default}` | {help_text} |")
    else:
        lines.append(
            "Zero-input template class: this check runs with defaults and has "
            "no operator-supplied fields.")
    lines.append("")
    lines.append("**Consent layers:** " + "; ".join(consent_layers(pb, specs)) + ".")
    if any(s["name"] == "allow_metadata" for s in specs):
        lines.append(
            "**Payload-class opt-in:** `allow_metadata` is default-deny and is "
            "not a consent layer.")
    if pb.id == "authorization-matrix":
        lines.append(
            "**Preview binding:** approval is bound to the previewed matrix "
            "digest (`preview_digest`).")
    lines.append("")
    if pack:
        confirmed = CURRICULUM / pack["_dir"] / "evidence" / "example-confirmed.md"
        not_found = CURRICULUM / pack["_dir"] / "evidence" / "example-not-found.md"
        if confirmed.exists() or not_found.exists():
            links = []
            if confirmed.exists():
                links.append(f"[confirmed](../{pack['_dir']}/evidence/example-confirmed.md)")
            if not_found.exists():
                links.append(f"[not_found](../{pack['_dir']}/evidence/example-not-found.md)")
            lines.append("**Example outcome pair:** " + ", ".join(links) + ".")
        else:
            lines.append("**Example outcome pair:** not authored at this pin.")
    else:
        lines.append("**Example outcome pair:** not authored at this pin.")
    lines.append("")
    if pb.verification:
        lines.append(f"**How this can lie (false positive):** {pb.verification.false_positive or 'not authored at this pin.'}")
        if pb.verification.true_positive:
            lines.append(f"**True positive:** {pb.verification.true_positive}")
    else:
        lines.append("**How this can lie:** not authored at this pin — treat the verdict as unverified.")
    if any(s["name"] in ("url", "param") for s in specs):
        lines.append(
            "**Prefill lesson:** the approve form can prefill URL/param from the "
            "finding's `raw_json`; check the prefilled values before approving — "
            "nothing runs until you submit.")
    lines.append("")
    if pb.steps:
        lines.append("**Steps (novice scaffolding):**")
        lines.append("")
        for i, step in enumerate(pb.steps, 1):
            lines.append(f"{i}. {step}")
    else:
        lines.append("**Steps:** not authored at this pin.")
    lines.append("")
    if pb.references:
        lines.append("**References:**")
        lines.append("")
        for ref in pb.references:
            lines.append(f"- {ref}")
    else:
        lines.append("**References:** none at this pin.")
    lines.append("")
    return lines


def facts(playbooks, fixtures, packs) -> dict:
    generator = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return {
        "generator_sha256": generator,
        "playbooks": [
            {
                "id": pb.id,
                "category": pb.category,
                "tier": pb.tier,
                "second_confirm": pb.requires_second_confirmation,
                "auto_try": pb.auto_try,
                "severity": pb.severity,
                "confidence": pb.confidence,
                "steps": len(pb.steps or []),
                "verification": bool(pb.verification),
                "references": len(pb.references),
                "applies_to": pb.applies_to.model_dump() if pb.applies_to else None,
                "exclude": list(pb.exclude),
                "keywords": list(pb.keywords),
            }
            for pb in playbooks
        ],
        "inputs": {pb.id: input_rows(pb.id) for pb in playbooks},
        "checks": {pb.id: check_symbol(pb.id) for pb in playbooks},
        "fixtures": [
            {"id": f.get("id"), "teaches": sorted(f.get("teaches") or [])}
            for f in fixtures
        ],
        "packs": [
            {
                "id": p.get("id"),
                "dir": p.get("_dir"),
                "members": p.get("members") or [],
                "type": p.get("type"),
                "exam_lane": p.get("exam_lane"),
            }
            for p in packs
        ],
    }


def render() -> str:
    playbooks = playbook_engine.load_playbooks(PLAYBOOKS_DIR)
    fixtures = load_fixtures()
    packs = load_packs()
    payload = facts(playbooks, fixtures, packs)
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    pin = revision_pin()

    with_steps = [pb for pb in playbooks if pb.steps]
    with_ver = [pb for pb in playbooks if pb.verification]
    second = [pb for pb in playbooks if pb.requires_second_confirmation]
    zero_input = [pb for pb in playbooks if not checks.INPUT_SPECS.get(pb.id)]
    oob = [pb for pb in playbooks
           if any(s.name == "oob_confirm" for s in checks.INPUT_SPECS.get(pb.id, []))]

    lines: list[str] = [
        "# CURRICULUM_INDEX (generated)",
        "",
        "Generated by `scripts/build_curriculum_index.py`; never edit by hand.",
        "",
        f"- Revision pin: `{pin}`",
        f"- Facts digest: `sha256:{digest}`",
        f"- Shipped playbooks enrolled: **{len(playbooks)}** "
        f"(`{PLAYBOOKS_DIR.name}/` only; machine drafts are not curriculum)",
        f"- Cards with authored `steps`: **{len(with_steps)}**; with "
        f"`verification`: **{len(with_ver)}**",
        f"- YAML second-confirmation cards: **{len(second)}**; OAST "
        f"double-gate cards: **{len(oob)}**; zero-input templates: "
        f"**{len(zero_input)}**",
        f"- Training-table fixtures: **{len(fixtures)}**",
        "",
        "This is the generated reference. The hand-authored on-ramp is",
        "`curriculum/learning-path.md`; it points here instead of duplicating",
        "facts. Line numbers do not appear: citations use file + symbol.",
        "",
        "## Facts",
        "",
        "| Playbook | Category | Tier floor (authored) | 2nd confirm | Consent layers | Exam lane | Inputs | Check symbol |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for pb in playbooks:
        specs = input_rows(pb.id)
        layers = ", ".join(x.split(" — ")[0] for x in consent_layers(pb, specs))
        lines.append(
            f"| `{pb.id}` | `{pb.category}` | `{pb.tier}` | "
            f"{'yes' if pb.requires_second_confirmation else 'no'} | "
            f"{layers} | {exam_lane(pb.id, fixtures)} | {len(specs)} | "
            f"{check_symbol(pb.id)} |")
    lines.extend(["", "## Packs", ""])
    if packs:
        lines.append("| Pack | Members | Type | Exam lane | Prerequisites |")
        lines.append("|---|---|---|---|---|")
        for p in packs:
            members = ", ".join(f"`{m}`" for m in (p.get("members") or []))
            prereqs = ", ".join(f"`{x}`" for x in (p.get("prerequisites") or [])) or "—"
            link = f"[`{p.get('id', p['_dir'])}`](../{p['_dir']}/SKILL.md)"
            lines.append(
                f"| {link} | {members} | `{p.get('type', '—')}` | "
                f"`{p.get('exam_lane', '—')}` | {prereqs} |")
    else:
        lines.append("No packs at this pin.")
    lines.extend(["", "## Cards", ""])
    for pb in playbooks:
        lines.extend(card(pb, packs, fixtures))
    lines.append("---")
    lines.append("")
    lines.append(
        "`effective_tier` is stats-derived and per-project; it is deliberately "
        "absent here. The only tier shown is the authored YAML floor.")
    lines.append("")
    return "\n".join(lines)


def _without_pin(text: str) -> str:
    return "\n".join(line for line in text.splitlines()
                     if not line.startswith("- Revision pin:"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail if the committed index is stale")
    args = parser.parse_args()
    text = render()
    if args.check:
        current = INDEX.read_text(encoding="utf-8") if INDEX.exists() else ""
        if _without_pin(current) != _without_pin(text):
            print("CURRICULUM_INDEX is stale - run "
                  "python scripts/build_curriculum_index.py")
            return 1
        print("CURRICULUM_INDEX is current.")
        return 0
    INDEX.parent.mkdir(parents=True, exist_ok=True)
    INDEX.write_text(text, encoding="utf-8", newline="\n")
    print(f"Wrote {INDEX.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
