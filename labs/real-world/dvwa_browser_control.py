"""DVWA control for the headless-browser verifier.

The browser layer must not change what the scan path already measures.  This
harness runs the verifier itself against a local DVWA so the same detectors
that are tuned on ginandjuice can be checked for regressions:

  * ``vulnerabilities/xss_d/`` is a real DOM XSS module (expected: finding),
  * ``vulnerabilities/xss_r/`` is server-reflected (expected: no *DOM* finding),
  * ``instructions.php`` is a clean page (expected: silence).

Usage:
    python labs/real-world/dvwa_browser_control.py --base http://127.0.0.1:8081 \
        --level low --out labs/real-world/dvwa-browser-control-low.json

It logs in with the DVWA defaults, sets the security level, and never prints
or stores the session cookie.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "labs" / "dvwa-levels") not in sys.path:
    sys.path.insert(0, str(ROOT / "labs" / "dvwa-levels"))

import yaml  # noqa: E402

from app.browser.config import load_config  # noqa: E402
from app.browser.detectors import Candidate  # noqa: E402
from app.browser.guard import NetworkGuard  # noqa: E402
from app.browser.report import write_reports  # noqa: E402
from app.browser.runner import Runner  # noqa: E402

import dvwa_ctl  # noqa: E402


def playwright_cookies(session, base: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for cookie in session.cookies:
        out.append({"name": cookie.name, "value": cookie.value, "url": base})
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8081")
    parser.add_argument("--level", default="low", choices=dvwa_ctl.LEVELS)
    parser.add_argument("--user", default="admin")
    parser.add_argument("--password", default="password")
    parser.add_argument("--confirmations", type=int, default=3)
    parser.add_argument("--out", default="labs/real-world/dvwa-browser-control.json")
    parser.add_argument("--md", default="")
    parser.add_argument("--logdir", default="data/browser-verify")
    args = parser.parse_args()

    base = args.base.rstrip("/")
    host = base.split("//", 1)[1].split("/", 1)[0].split(":")[0]

    session = dvwa_ctl.login(base, args.user, args.password)
    level = dvwa_ctl.set_level(session, base, args.level)

    cfg_path = Path(args.logdir) / f"dvwa-control-{args.level}.yaml"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(yaml.safe_dump({
        "version": 1,
        "allowlist": [host],
        "methods": ["GET", "HEAD"],
        "pacing": {"delay_ms": 150, "max_rps": 4, "max_pages": 120},
        "timeouts": {"navigation_ms": 15000, "settle_ms": 900},
        "runs": {"confirmations": args.confirmations, "parallel_pages": 1},
        "detectors": {name: True for name in (
            "dom_xss", "csti", "prototype_pollution", "dom_redirect",
            "dom_manipulation", "dom_data_manipulation", "link_manipulation",
            "js_versions")},
        "instrumentation": {"sinks": {
            "innerHTML": True, "outerHTML": True, "insertAdjacentHTML": True,
            "document_write": True, "eval": True, "function_ctor": True,
            "timer_string": True, "object_prototype": True, "location": True,
            "set_attribute": True, "text_content": True, "input_value": True,
            "anchor_href": True,
        }},
        "browser": {"headless": True, "downloads": False,
                    "user_agent": "UdjatBrowserVerify/1.0 (dvwa control)"},
        "logging": {"level": "WARNING", "dir": args.logdir},
        "report": {"dir": args.logdir},
        "cve_db": "app/browser/cve-db.yaml",
    }), encoding="utf-8")

    config = load_config(cfg_path)
    guard = NetworkGuard(config)
    candidates = [
        Candidate(url=f"{base}/vulnerabilities/xss_d/?default=English",
                  params=("default",), source="dvwa:xss_d"),
        Candidate(url=f"{base}/vulnerabilities/xss_r/?name=udjat",
                  params=("name",), source="dvwa:xss_r"),
        Candidate(url=f"{base}/instructions.php", params=(), source="dvwa:clean"),
    ]
    runner = Runner(config=config, guard=guard,
                    cookies=playwright_cookies(session, base))
    result = runner.run(candidates)
    result["dvwa_level"] = level
    result["dvwa_base"] = base

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    md = Path(args.md) if args.md else out.with_suffix(".md")
    md.write_text(render_markdown(result, level, base), encoding="utf-8")

    stats = result["stats"]
    print(f"level={level} pages={stats['pages']} findings={stats['findings']} "
          f"unconfirmed={stats['unconfirmed']} notes={stats['notes']}")
    for finding in result["findings"]:
        print(f"  {finding['detector']:22} {finding['param']:10} {finding['sink'][:60]}")
    print(f"report: {out}")
    print(f"report: {md}")
    return 0


def render_markdown(result: dict, level: str, base: str) -> str:
    stats = result["stats"]
    lines = [
        f"# DVWA browser control — {level}",
        "",
        f"Target: `{base}` · confirmations per probe: "
        f"{result['findings'][0]['runs_total'] if result['findings'] else 'n/a'}",
        "",
        "| metric | value |",
        "|---|---|",
        f"| pages | {stats['pages']} |",
        f"| findings | {stats['findings']} |",
        f"| unconfirmed | {stats['unconfirmed']} |",
        f"| notes | {stats['notes']} |",
        f"| guard blocked | {result['guard']['blocked_count']} |",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("None.")
    for finding in result["findings"]:
        lines += [
            f"### {finding['detector']} — `{finding['param']}`",
            "",
            f"- sink: {finding['sink']}",
            f"- runs: {finding['runs_ok']}/{finding['runs_total']}",
        ]
        lines += [f"- {e}" for e in finding["evidence"]]
        lines.append("")
    lines += ["## Notes (no finding)", ""]
    if not result["notes"]:
        lines.append("None.")
    for note in result["notes"]:
        lines.append(f"- `{note['detector']}` {note['param']}: {note['note']}")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
