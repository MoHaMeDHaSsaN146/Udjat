"""Serialise one verification run: JSON for machines, Markdown for review.

Both files are written even when nothing was found.  A report that only exists
when the tool succeeds teaches nobody why it was silent.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from app.browser.config import Config, dump_effective


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_reports(
    config: Config,
    result: dict[str, Any],
    *,
    json_path: str | Path | None = None,
    markdown_path: str | Path | None = None,
) -> tuple[Path, Path]:
    directory = config.report_dir()
    directory.mkdir(parents=True, exist_ok=True)
    ts = result.get("generated_at", stamp()).replace(":", "").replace("-", "")
    jp = Path(json_path) if json_path else directory / (
        config.report.json_name or f"browser-verify-{ts}.json"
    )
    mp = Path(markdown_path) if markdown_path else directory / (
        config.report.markdown_name or f"browser-verify-{ts}.md"
    )
    jp.parent.mkdir(parents=True, exist_ok=True)
    mp.parent.mkdir(parents=True, exist_ok=True)
    result = dict(result)
    result["effective_config"] = dump_effective(config)
    jp.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    mp.write_text(render_markdown(result, config), encoding="utf-8")
    return jp, mp


def render_markdown(result: dict[str, Any], config: Config) -> str:
    stats = result.get("stats") or {}
    guard = result.get("guard") or {}
    lines = [
        f"# Browser verification — {result.get('generated_at', '')}",
        "",
        "> Read-only verification pass. A finding exists only when the run's "
        "unique canary was observed at the named sink in every confirmation run.",
        "",
        "## Result",
        "",
        "| metric | value |",
        "|---|---|",
        f"| candidates | {stats.get('candidates', 0)} |",
        f"| probes | {stats.get('probes', 0)} |",
        f"| pages opened | {stats.get('pages', 0)} |",
        f"| confirmed findings | {stats.get('findings', 0)} |",
        f"| unconfirmed (not reported as findings) | {stats.get('unconfirmed', 0)} |",
        f"| inconclusive notes | {stats.get('notes', 0)} |",
        f"| stopped | {result.get('stopped') or 'no'} |",
        "",
    ]
    findings = result.get("findings") or []
    lines += ["## Confirmed findings", ""]
    if not findings:
        lines += ["None. Absence of a finding here means no canary was observed "
                  "at a sink in every run — not that the target was proven clean.", ""]
    for i, finding in enumerate(findings, 1):
        lines += [
            f"### {i}. `{finding['detector']}` — {finding['url']}",
            "",
            f"- parameter: `{finding.get('param') or '(none)'}`",
            f"- source: {finding.get('source')}",
            f"- sink: {finding.get('sink')}",
            f"- confidence: **{finding.get('confidence')}**",
            f"- confirmed: {finding.get('runs_ok')}/{finding.get('runs_total')} runs",
            "",
            "Evidence:",
        ]
        lines += [f"- {item}" for item in finding.get("evidence") or []]
        lines.append("")

    unconfirmed = result.get("unconfirmed") or []
    if unconfirmed:
        lines += ["## Unconfirmed (never presented as findings)", ""]
        for item in unconfirmed:
            lines.append(
                f"- `{item['detector']}` {item['url']} param `{item.get('param')}`: "
                f"{item.get('runs_ok')}/{item.get('runs_total')} runs — first evidence: "
                f"{(item.get('evidence') or [''])[0]}"
            )
        lines.append("")

    notes = result.get("notes") or []
    if notes:
        lines += ["## Inconclusive notes", ""]
        for note in notes:
            lines.append(
                f"- `{note['detector']}` {note['url']} param `{note.get('param')}` "
                f"(x{note.get('count', 1)}): {note['note']}"
            )
        lines.append("")

    lines += [
        "## Network guard",
        "",
        f"- allowed requests: {guard.get('allowed_requests', 0)}",
        f"- blocked requests: {guard.get('blocked_count', 0)}",
        f"- stop reason: {guard.get('stop_reason') or 'none'}",
        f"- guard log: `{guard.get('log_path') or ''}`",
        "",
    ]
    blocked = guard.get("blocked") or []
    if blocked:
        lines.append("First 30 blocked requests:")
        lines.append("")
        for item in blocked[:30]:
            lines.append(f"- `{item['method']} {item['url']}` — {item['reason']} "
                         f"({item.get('resource_type') or '?'})")
        lines.append("")

    lines += [
        "## Effective configuration",
        "",
        "```yaml",
        yaml.safe_dump(result.get("effective_config") or {}, sort_keys=False).strip(),
        "```",
        "",
        f"Targets: {', '.join(result.get('targets') or []) or '(none)'}",
        "",
    ]
    return "\n".join(lines)


def read_report(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
