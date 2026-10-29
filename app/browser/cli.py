"""Command line entry point for the headless-browser verifier.

Examples
--------
    python -m app.browser --url https://shop.example --param q --allow-host shop.example

    python -m app.browser --project t815-p0-low --dry-run
    python -m app.browser --config config/browser-verify.yaml --url ... --dry-run
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app.browser.config import ConfigError, dump_effective, load_config
from app.browser.detectors import DETECTOR_NAMES, Candidate
from app.browser.guard import NetworkGuard
from app.browser.report import stamp, write_reports
from app.browser.runner import Runner


def _candidate_from_url(url: str, params: list[str], source: str = "cli") -> Candidate:
    existing = [name for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    merged = tuple(dict.fromkeys([*existing, *params]))
    return Candidate(url=url, params=merged, source=source)


def _project_candidates(project: str, limit: int, extra_params: list[str]) -> list[Candidate]:
    from app import db
    from app.config import PROJECTS_DIR

    db_path = PROJECTS_DIR / project / "project.db"
    if not db_path.exists():
        raise ConfigError(f"project database not found: {db_path}")
    rows = db.list_endpoints(db_path, limit=limit)
    # A recon DB can hold the same path on both http and https.  Prefer the
    # https row when both exist; otherwise the browser would verify a redirect
    # instead of the page.
    best: dict[tuple[str, str, str], dict] = {}
    for row in rows:
        method = (row.get("method") or "GET").upper()
        if method not in ("GET", "HEAD"):
            continue
        host = row.get("hostname") or ""
        if not host:
            continue
        scheme = (row.get("scheme") or "http").lower()
        key = (host, row.get("path") or "/", row.get("query") or "")
        if key not in best or scheme == "https":
            best[key] = {**row, "scheme": scheme, "method": method, "hostname": host}

    candidates: list[Candidate] = []
    for row in best.values():
        host = row["hostname"]
        method = row["method"]
        scheme = row["scheme"]
        port = row.get("port")
        netloc = host
        if port and not ((scheme == "http" and int(port) == 80)
                        or (scheme == "https" and int(port) == 443)):
            netloc = f"{host}:{port}"
        path = row.get("path") or "/"
        query = row.get("query") or ""
        url = f"{scheme}://{netloc}{path}"
        if query:
            url += "?" + query
        candidates.append(_candidate_from_url(url, extra_params, source=f"project:{project}"))
    return candidates


def _session_cookies(project_name: str, session_name: str, url: str) -> list[dict[str, str]]:
    """Reuse a saved, host-locked Udjat session without ever printing it."""
    from types import SimpleNamespace

    from app import sessions
    from app.config import PROJECTS_DIR

    project_dir = PROJECTS_DIR / project_name
    if not (project_dir / sessions.STORE_NAME).exists():
        raise ConfigError(f"no session store in project {project_name!r}")
    parts = urlsplit(url)
    host = parts.hostname or ""
    project = SimpleNamespace(project_dir=project_dir, name=project_name)
    jar = sessions.jar_for(project, session_name, host, parts.scheme)
    if not jar:
        raise ConfigError(
            f"session {session_name!r} is not available for {host!r} "
            "(host-locked, or https_only)"
        )
    cookies: list[dict[str, str]] = []
    for chunk in jar.split(";"):
        if "=" not in chunk:
            continue
        name, value = chunk.split("=", 1)
        name, value = name.strip(), value.strip()
        if not name:
            continue
        cookies.append({"name": name, "value": value, "url": url})
    if not cookies:
        raise ConfigError(f"session {session_name!r} yielded no cookies")
    return cookies


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="app.browser", description=__doc__)
    p.add_argument("--config", default=None, help="YAML config (default: config/browser-verify.yaml)")
    p.add_argument("--set", dest="overrides", action="append", default=[],
                   metavar="KEY=VALUE", help="override one config value, e.g. pacing.delay_ms=1500")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help="add a host to this run's allowlist (still no open default)")
    p.add_argument("--allow-method", action="append", default=[], metavar="METHOD",
                   help="explicitly permit a non-GET/HEAD method for this run")
    p.add_argument("--url", action="append", default=[], help="candidate URL (repeatable)")
    p.add_argument("--param", action="append", default=[],
                   help="parameter name to inject (applies to every --url / project candidate)")
    p.add_argument("--project", default=None,
                   help="read GET/HEAD endpoints from this Udjat project database")
    p.add_argument("--candidate-limit", type=int, default=50)
    p.add_argument("--session", default="", metavar="NAME",
                   help="reuse a saved Udjat session (host-locked; cookies never printed)")
    p.add_argument("--session-project", default="", metavar="PROJECT",
                   help="project whose session store holds --session (default: --project)")
    p.add_argument("--dry-run", action="store_true", help="plan probes; launch nothing")
    p.add_argument("--json", default="", help="write the JSON report to this path")
    p.add_argument("--md", default="", help="write the Markdown report to this path")
    p.add_argument("--list-detectors", action="store_true")
    p.add_argument("--log-level", default="", choices=["", "DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_detectors:
        print("\n".join(DETECTOR_NAMES))
        return 0

    if not args.url and not args.project:
        print("nothing to verify: pass --url and/or --project", file=sys.stderr)
        return 2
    if args.candidate_limit < 1:
        print("--candidate-limit must be >= 1", file=sys.stderr)
        return 2

    try:
        config = load_config(
            args.config,
            overrides=args.overrides,
            allow_hosts=args.allow_host,
            allow_methods=args.allow_method,
        )
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    level = (args.log_level or config.logging.level).upper()
    logging.basicConfig(level=getattr(logging, level),
                        format="%(levelname)s %(name)s: %(message)s", stream=sys.stdout)

    candidates: list[Candidate] = []
    for url in args.url:
        candidate = _candidate_from_url(url, args.param)
        guard = NetworkGuard(config)
        allowed, reason = guard.decide(url, "GET")
        if not allowed:
            print(f"target refused by the guard: {url} — {reason}", file=sys.stderr)
            print(f"allowlist: {list(config.allowlist)}", file=sys.stderr)
            return 2
        candidates.append(candidate)
    if args.project:
        try:
            project_candidates = _project_candidates(
                args.project, args.candidate_limit, args.param
            )
        except ConfigError as exc:
            print(f"project error: {exc}", file=sys.stderr)
            return 2
        guard = NetworkGuard(config)
        kept = [c for c in project_candidates
                if guard.decide(c.url, "GET")[0]]
        dropped = len(project_candidates) - len(kept)
        if dropped:
            print(f"skipped {dropped} project endpoints outside the allowlist")
        candidates.extend(kept)

    if not candidates:
        print("no candidates inside the allowlist; nothing to do", file=sys.stderr)
        return 2

    guard = NetworkGuard(config)
    if not args.dry_run:
        log_path = guard.attach_log(config.log_dir(), f"guard-{stamp()}.jsonl")
        logging.getLogger("udjat.browser").info("guard log: %s", log_path)

    cookies: list[dict[str, str]] = []
    if args.session:
        session_project = args.session_project or args.project or ""
        if not session_project:
            print("--session needs --session-project (or --project)", file=sys.stderr)
            return 2
        try:
            cookies = _session_cookies(session_project, args.session, candidates[0].url)
        except ConfigError as exc:
            print(f"session error: {exc}", file=sys.stderr)
            return 2
        print(f"session: {args.session!r} loaded ({len(cookies)} cookies, host-locked)")

    runner = Runner(config=config, guard=guard, cookies=cookies)
    try:
        result = runner.run(candidates, dry_run=args.dry_run)
    finally:
        guard.close()

    if args.dry_run:
        print(f"dry run: {result['stats']['candidates']} candidates, "
              f"{result['stats']['probes_planned']} probes, "
              f"{len(config.enabled_detectors())} detectors")
        print("effective config:", dump_effective(config))
        return 0

    json_path, md_path = write_reports(
        config, result,
        json_path=args.json or None,
        markdown_path=args.md or None,
    )
    stats = result["stats"]
    print(f"pages={stats['pages']} probes={stats['probes']} "
          f"findings={stats['findings']} unconfirmed={stats['unconfirmed']} "
          f"notes={stats['notes']}")
    if result.get("stopped"):
        print(f"stopped: {result['stopped']}")
    print(f"report: {json_path}")
    print(f"report: {md_path}")
    return 3 if result.get("stopped") else 0


if __name__ == "__main__":
    sys.exit(main())
