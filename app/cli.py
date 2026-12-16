"""CLI — Phase 2: run recon scans, playbook engine suggests tests. No web UI yet."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from app import db
from app.scan import (COLLECTORS, DEFAULT_ORDER, ensure_project,
                      project_targets, run_scan, set_project_targets,
                      target_project)

logging.basicConfig(
    level=logging.INFO, format="%(levelname)s %(name)s: %(message)s", stream=sys.stdout
)
log = logging.getLogger("udjat")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="udjat", description="Udjat recon CLI (Phase 2)")
    p.add_argument("--target", help="domain to scan, e.g. example.com")
    p.add_argument("--targets", default=None, metavar="HOST[,HOST]",
                   help="additional scan roots for one project (comma or newline "
                        "separated); the first --target remains the project root")
    p.add_argument("--project", default=None, help="project name (default: from target)")
    p.add_argument(
        "--collectors", default=",".join(DEFAULT_ORDER),
        help=f"comma list, or 'all'. known: {sorted(COLLECTORS)} "
             "(nuclei_scan is active/opt-in, not a default)",
    )
    p.add_argument("--doctor", action="store_true", help="local tool-contract help probes only; no target requests")
    p.add_argument("--verify-headers", action="store_true",
                   help="send one loopback echo request to prove the selected "
                        "header profile is applied; no target traffic")
    p.add_argument("--list-collectors", action="store_true")
    p.add_argument("--list-playbooks", action="store_true",
                   help="validate + list playbooks/*.yaml without scanning")
    p.add_argument("--accept-live", default=None, metavar="TOOL[,TOOL]",
                   help="record an operator live acceptance for target-facing "
                        "tools (requires --accept-live-note describing the real "
                        "run: where, when, what was verified)")
    p.add_argument("--accept-live-note", default=None, metavar="EVIDENCE",
                   help="evidence note for --accept-live; mandatory")
    p.add_argument("--revoke-live", default=None, metavar="TOOL[,TOOL]",
                   help="withdraw recorded live acceptance for these tools; the "
                        "gateway closes again immediately")
    p.add_argument("--approve-drift", default=None, metavar="TOOL[,TOOL]",
                   help="promote the observed snapshot of these tools to approved "
                        "(the explicit review step after drift-warn)")
    p.add_argument("--resume", type=int, default=None, metavar="SCAN_ID",
                   help="resume an interrupted scan: skip collectors already "
                        "marked done for SCAN_ID (needs --project). Re-runs the "
                        "saved configuration; legacy scans need --collectors explicitly")
    p.add_argument("--perf-profile", default="balanced",
                   choices=["low", "balanced", "max"],
                   help="collectors running at once (default balanced)")
    p.add_argument("--session", default=None, metavar="NAME",
                   help="saved operator session (Sessions page) for authenticated "
                        "crawl coverage; default: anonymous, same as before")
    p.add_argument("--budget-rate", type=float, default=None, metavar="RPS",
                   help="per-host request rate ceiling saved for this project "
                        "(0.1-1000 req/s); applied before the scan starts")
    # A1 — operator-supplied authenticated testing. The password comes from a
    # FILE or an ENV VAR, never from argv: argv is visible in `ps` and lands in
    # shell history. One POST is sent with these credentials; every later POST
    # still needs explicit approval.
    p.add_argument("--login-url", default=None, metavar="URL",
                   help="login endpoint; sends ONE POST with the credentials "
                        "below, then scans with the resulting session")
    p.add_argument("--login-user", default=None, metavar="USER",
                   help="username of the test account YOU registered")
    p.add_argument("--login-pass-file", default=None, metavar="PATH",
                   help="file holding the password (first line). Never pass a "
                        "password on the command line")
    p.add_argument("--login-pass-env", default=None, metavar="VAR",
                   help="environment variable holding the password")
    p.add_argument("--insecure-tls", action="store_true",
                   help="accept an invalid certificate for the login POST only "
                        "(explicit; every other request keeps verifying)")
    p.add_argument("--post-allow", default=None, metavar="PAGE=>ACTION",
                   help="comma-separated POST targets authorized for post_probe, "
                        "saved in the project settings")
    p.add_argument("--local-db", action="store_true",
                   help="scan a local mirror of the project DB and export it atomically")
    p.add_argument("--prune-older-than", type=int, default=None, metavar="DAYS",
                   help="delete projects/*/runs/* older than DAYS (minimum 7); "
                        "dry-run unless --prune-apply is also passed")
    p.add_argument("--prune-apply", action="store_true",
                   help="actually delete the run directories selected by "
                        "--prune-older-than (default: report only)")
    # Operator-authorized account provisioning. This is deliberately separate
    # from login: it sends ONE signup POST and never scans. The password comes
    # from env/file, and every non-secret field is named explicitly.
    p.add_argument("--signup-url", default=None, metavar="URL",
                   help="create an account with ONE POST to this signup endpoint, "
                        "then exit; requires --signup-confirm")
    p.add_argument("--signup-field", action="append", default=[],
                   metavar="NAME=VALUE", dest="signup_fields",
                   help="non-secret signup field (repeatable, e.g. email=...)")
    p.add_argument("--signup-pass-field", default="password", metavar="NAME",
                   help="field that carries the password (default: password)")
    p.add_argument("--signup-pass-file", default=None, metavar="PATH",
                   help="file holding the signup password (first line)")
    p.add_argument("--signup-pass-env", default=None, metavar="VAR",
                   help="environment variable holding the signup password")
    p.add_argument("--signup-format", choices=["json", "form"], default="json",
                   help="signup request encoding (default: json)")
    p.add_argument("--signup-confirm", action="store_true",
                   help="confirm the account-creating POST; required with --signup-url")
    p.add_argument("--login-save", action="store_true",
                   help="store the supplied credentials in the project (0600) for later scans")
    p.add_argument("--login-from-store", action="store_true",
                   help="reuse the credentials stored in this project's credentials.json")
    p.add_argument("--login-session", default=None, metavar="NAME",
                   help="name to store the login session under "
                        "(default: login)")
    p.add_argument("--backfill-captures", action="store_true",
                   help="capture existing endpoints that have no response evidence yet "
                        "(draft-token routes first), then exit; needs --project")
    p.add_argument("--chains", action="store_true",
                   help="correlate this project's current findings into exploit "
                        "chains (read-only: chains never execute anything); "
                        "needs --project")
    p.add_argument("--dry-run", action="store_true",
                   help="preview scope, tier plan, binaries and ETA — runs nothing, writes nothing")
    p.add_argument("--nuclei-dast", dest="nuclei_dast", action=argparse.BooleanOptionalAction,
                   default=None,
                   help="toggle nuclei DAST template category for this project (needs nuclei_scan selected)")
    p.add_argument("--nuclei-headless", dest="nuclei_headless",
                   action=argparse.BooleanOptionalAction, default=None,
                   help="toggle nuclei headless JS-rendering mode (needs Chromium + nuclei_scan selected)")
    p.add_argument("--nuclei-rate", dest="nuclei_rate", type=int, default=None,
                   metavar="RPS",
                   help="nuclei requests/second cap for this project (default 50)")
    return p


def _print_dry_run(preview: dict) -> None:
    print(f"[*] dry run — scope ({preview['scope_note']}):")
    for line in preview["scope_preview"]:
        print(f"      {line}")
    print(f"[*] profile {preview['profile']} ({preview['workers']} workers) — "
          f"ETA ~{preview['eta_total']:.0f}s")
    for i, tier in enumerate(preview["tiers"]):
        print(f"    tier {i} (~{preview['tier_etas'][i]:.0f}s): {', '.join(tier)}")
    missing = [(b["collector"], b["missing"]) for b in preview["binaries"] if b["missing"]]
    if missing:
        print("[*] missing binaries (fallbacks will be used):")
        for cname, bins in missing:
            print(f"      {cname}: {', '.join(bins)}")
    else:
        print("[*] all collector binaries present")
    print("[*] starts nothing, writes nothing")


def _login_password(args) -> str:
    """The password, from a file or an env var — never from argv."""
    if args.login_pass_env:
        value = os.environ.get(args.login_pass_env)
        if not value:
            raise ValueError(f"environment variable {args.login_pass_env} is empty")
        return value
    if args.login_pass_file:
        try:
            text = Path(args.login_pass_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot read the password file: {exc.strerror}") from None
        value = text.splitlines()[0].strip() if text.strip() else ""
        if not value:
            raise ValueError("the password file is empty")
        return value
    # Env fallback: the automation path, and the only one that works without a
    # file on disk. Still not argv.
    value = os.environ.get("UDJAT_LOGIN_PASS")
    if value:
        return value
    raise ValueError("pass --login-pass-file or --login-pass-env "
                     "(a password on the command line is refused)")


def _signup_password(args) -> str:
    """The signup password, from a file or an env var — never from argv."""
    if args.signup_pass_env:
        value = os.environ.get(args.signup_pass_env)
        if not value:
            raise ValueError(f"environment variable {args.signup_pass_env} is empty")
        return value
    if args.signup_pass_file:
        try:
            text = Path(args.signup_pass_file).read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot read the signup password file: {exc.strerror}") from None
        value = text.splitlines()[0].strip() if text.strip() else ""
        if not value:
            raise ValueError("the signup password file is empty")
        return value
    value = os.environ.get("UDJAT_SIGNUP_PASS")
    if value:
        return value
    raise ValueError("pass --signup-pass-file or --signup-pass-env "
                     "(a password on the command line is refused)")


def _signup_fields(raw: list[str], password_field: str) -> dict[str, str]:
    """Parse NAME=VALUE pairs and refuse secret-looking values in argv."""
    fields: dict[str, str] = {}
    for item in raw:
        if "=" not in item:
            raise ValueError(f"signup field {item!r} is not NAME=VALUE")
        name, value = item.split("=", 1)
        name = name.strip()
        if not name:
            raise ValueError("signup field names must be non-empty")
        if name == password_field or re.search(r"(?i)pass|secret|token|otp", name):
            raise ValueError(
                f"signup field {name!r} looks secret; pass its value through "
                "--signup-pass-env/--signup-pass-file")
        if name in fields:
            raise ValueError(f"duplicate signup field {name!r}")
        fields[name] = value
    if not fields:
        raise ValueError("at least one --signup-field is required")
    return fields


def _signup_account(project, args) -> int:
    """Run the one explicitly confirmed signup POST and exit."""
    from app import account_setup

    if not args.signup_confirm:
        print("error: --signup-url needs --signup-confirm (account creation is "
              "a state-changing POST)", file=sys.stderr)
        return 2
    try:
        fields = _signup_fields(args.signup_fields, args.signup_pass_field)
        password = _signup_password(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        result = account_setup.register(
            project, args.signup_url, fields, password,
            format=args.signup_format,
            password_field=args.signup_pass_field,
            insecure=getattr(args, "insecure_tls", False),
        )
    except account_setup.RegistrationError as exc:
        print(f"error: signup not attempted — {exc}", file=sys.stderr)
        return 2
    print(f"[*] signup : {result['verdict']} — {result['reason']}")
    if result.get("status") is not None:
        print(f"    status : {result['status']}")
    print(f"    fields : {', '.join(result['fields'])}")
    return 0 if result["verdict"] == "accepted" else 1


def _authenticate(project, args) -> str | None:
    """One operator-authorized login POST; returns the session name to use.

    A failed or unclear login prints a line and returns None: the scan then
    runs anonymously, exactly as it would have without the flag. A login
    problem must never stop a scan that was going to work anyway.
    """
    from app import authlogin, credentials
    stored = credentials.load(project) if getattr(args, "login_from_store", False) else None
    login_url = (args.login_url or os.environ.get("UDJAT_LOGIN_URL")
                 or (stored or {}).get("login_url"))
    if not login_url:
        return None
    login_user = (args.login_user or os.environ.get("UDJAT_LOGIN_USER")
                  or (stored or {}).get("username"))
    if not login_user:
        print("error: --login-url needs --login-user (or UDJAT_LOGIN_USER)",
              file=sys.stderr)
        return None
    try:
        password = (stored or {}).get("password") or _login_password(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None
    try:
        result = authlogin.login(project, login_url, login_user, password,
                                 insecure=getattr(args, "insecure_tls", False))
    except authlogin.LoginError as exc:
        print(f"[!] login  : not attempted — {exc}", file=sys.stderr)
        return None
    if result["verdict"] != "success":
        # Deliberately vague: the reason never quotes the password, and the
        # operator only needs to know that the scan is anonymous.
        print(f"[!] login  : {result['verdict']} — scanning anonymously "
              f"({result['reason']})", file=sys.stderr)
        return None
    name = args.login_session or "login"
    try:
        # The login may be on a non-default port. Bind the session to the
        # concrete origin authority, not the bare root_target: crawl_modes
        # compares netloc (including the port) and otherwise reports every
        # authenticated route as "session-not-bound-to-host".
        session_host = urlsplit(login_url).netloc or project.root_target
        authlogin.save(project, name, "authenticated", session_host,
                       result, https_only=login_url.startswith("https://"))
    except (authlogin.LoginError, ValueError) as exc:
        print(f"[!] login  : succeeded but the session was not saved — {exc}",
              file=sys.stderr)
        return None
    print(f"[+] login  : ok as {login_user} "
          f"(fields {result['username_field']}/{result['password_field']}, "
          f"cookies {', '.join(result['new_cookies']) or 'none new'})")
    if getattr(args, "login_save", False):
        try:
            credentials.save(project, login_user, password, login_url)
            print(f"[+] login  : credentials stored in "
                  f"{credentials.path(project).relative_to(project.project_dir.parent.parent)}")
        except (OSError, ValueError) as exc:
            print(f"[!] login  : credentials not stored — {exc}", file=sys.stderr)
    return name


def _apply_nuclei_opts(project, args) -> None:
    """Persist explicit --nuclei-dast/--no-... toggles to project_meta.

    Only touches the keys the operator explicitly passed (None = leave
    unchanged). The collector reads them at scan time; defaults are off.
    """
    for flag, key in (("nuclei_dast", "nuclei_dast"),
                      ("nuclei_headless", "nuclei_headless")):
        value = getattr(args, flag, None)
        if value is None:
            continue
        try:
            db.set_meta(project.db_path, key, "1" if value else "0")
            print(f"[+] {key} = {'on' if value else 'off'} (project setting)")
        except (OSError, ValueError) as exc:
            print(f"error: cannot store {key}: {exc}", file=sys.stderr)
    rate = getattr(args, "nuclei_rate", None)
    if rate is not None:
        try:
            from app.collectors import nuclei_scan
            clamped = max(nuclei_scan.NUCLEI_MIN_RL,
                          min(nuclei_scan.NUCLEI_MAX_RL, int(rate)))
            db.set_meta(project.db_path, "nuclei_rate", str(clamped))
            print(f"[+] nuclei_rate = {clamped}/s (project setting)")
        except (OSError, ValueError) as exc:
            print(f"error: cannot store nuclei_rate: {exc}", file=sys.stderr)


def _print_suggestions(project, scan_id: int) -> None:
    rows = db.get_suggestions_for_scan(project.db_path, scan_id)
    print(f"[*] suggestions: {len(rows)} (status=suggested — nothing executed)")
    if not rows:
        return
    try:
        from app import playbook_engine
        lib = {pb.id: pb for pb in playbook_engine.load_playbooks()}
    except (ImportError, OSError, ValueError) as exc:
        print(f"    [!] could not reload playbook details: {exc}")
        lib = {}
    for i, r in enumerate(rows, 1):
        pb = lib.get(r["playbook_id"])
        sev = (pb.severity if pb else "?") or "?"
        hint = (pb.tool_hint if pb else "") or ""
        print(f"    {i}. [{sev}] {r['playbook_id']}")
        print(f"       finding : {r['hostname']} :: {r['finding_value'][:160]}")
        print(f"       why     : {r['result']}")
        if hint:
            print(f"       try     : {hint[:160]}")
    print("    [i] approval/execution flow arrives in Phase 3 (dashboard).")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from app.scan import PERF_PROFILES

    workers = PERF_PROFILES[args.perf_profile]
    if args.prune_older_than is not None:
        from app import prune

        try:
            result = prune.prune_all(
                args.prune_older_than, dry_run=not args.prune_apply,
                project_names=[args.project] if args.project else None)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        action = "deleted" if args.prune_apply else "would delete"
        for row in result["projects"]:
            if not row["candidates"]:
                continue
            print(f"{row['project']}: {action} {row['candidates']} run(s), "
                  f"{row['files']} file(s), {row['bytes']} byte(s)")
        print(f"[i] {action} {result['removed'] if args.prune_apply else 'all'} "
              f"selected run(s); findings/scans are untouched")
        for error in result["errors"][:20]:
            print(f"[!] {error}", file=sys.stderr)
        return 0 if not result["errors"] else 1
    if args.approve_drift:
        from app import adapters
        names = [n.strip() for n in args.approve_drift.split(",") if n.strip()]
        if not names:
            print("--approve-drift needs at least one tool name", file=sys.stderr)
            return 2
        failed = 0
        for name in names:
            try:
                snap = adapters.approve(name)
            except ValueError as exc:
                print(f"error: {name}: {exc}", file=sys.stderr)
                failed += 1
                continue
            print(f"[+] approved {name} {snap.get('version') or '?'} at {snap.get('path')}")
        print(adapters.live_claim())
        return 2 if failed else 0
    if args.revoke_live:
        from app import adapters
        if args.accept_live:
            print("--revoke-live and --accept-live are opposites; pass one of them",
                  file=sys.stderr)
            return 2
        names = [n.strip() for n in args.revoke_live.split(",") if n.strip()]
        if not names:
            print("--revoke-live needs at least one tool name", file=sys.stderr)
            return 2
        try:
            revoked = adapters.revoke_live_acceptance(names)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"[+] live acceptance revoked for {', '.join(names)}")
        print(f"    cleared in the snapshot: {', '.join(revoked) or '(none)'}")
        print(adapters.live_claim())
        return 0
    if args.accept_live:
        from app import adapters
        note = (args.accept_live_note or "").strip()
        if not note:
            print("--accept-live needs --accept-live-note: name where, when and "
                  "what was really run", file=sys.stderr)
            return 2
        names = [n.strip() for n in args.accept_live.split(",") if n.strip()]
        try:
            adapters.record_live_acceptance(names, note)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"[+] live acceptance recorded for {', '.join(names)}")
        print(adapters.live_claim())
        return 0
    if args.verify_headers:
        if not args.project:
            print("--verify-headers needs --project", file=sys.stderr)
            return 2
        from app import headers as header_profiles
        from app.scheduler import resolve_project
        try:
            project = resolve_project(args.project)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        result = header_profiles.verify_transport(project)
        print(json.dumps(result, indent=2))
        return 0 if result.get("ok") else 1
    if args.doctor:
        from app import adapters
        verdicts = adapters.verify(adapters.CONTRACTS, force=True)
        for name, row in verdicts.items():
            print(f"{name}: {row['verdict']} — {row.get('detail', '')}")
        print(adapters.live_claim())
        host_note = adapters.scan_host_note(verdicts)
        if host_note:
            print(host_note)
        return int(any(row['verdict'] not in ('ok', 'first-seen', 'drift-warn') for row in verdicts.values()))
    if args.list_collectors:
        print("collectors: " + ", ".join(sorted(COLLECTORS)))
        print("defaults : " + ", ".join(DEFAULT_ORDER))
        return 0
    if args.list_playbooks:
        try:
            from app import playbook_engine
        except ImportError as exc:
            print(f"error: {exc} (pip install -r requirements.txt)", file=sys.stderr)
            return 1
        pbs = playbook_engine.load_playbooks()
        print(f"playbooks: {len(pbs)} valid")
        for pb in pbs:
            print(f"  - {pb.id} [{pb.category}/{pb.severity}] auto_try={pb.auto_try}")
        return 0
    if args.chains:
        if not args.project:
            print("--chains needs --project", file=sys.stderr)
            return 2
        from app import chains as chains_module
        from app import playbook_engine
        from app.scheduler import resolve_project

        project = resolve_project(args.project)
        findings = chains_module.current_findings(project.db_path)
        scores = {(s.finding_id, s.playbook_id): s.score for s in
                  playbook_engine.match_all(
                      playbook_engine.load_playbooks(), findings)}
        matches = chains_module.match_and_record(
            project, findings=findings, scores=scores)
        if not matches:
            print(f"[i] no chains in {len(findings)} current finding(s); "
                  "a chain needs a disclosure AND the host it names")
            return 0
        print(f"[+] {len(matches)} chain(s) from {len(findings)} current finding(s):")
        for match in matches:
            for line in match.render():
                print(line)
        print("    [i] correlation only — approve each step in the review queue.")
        return 0
    if args.backfill_captures:
        if not args.project:
            print("--backfill-captures needs --project", file=sys.stderr)
            return 2
        from app import endpoint_capture
        from app.scheduler import resolve_project

        project = resolve_project(args.project)
        stats = endpoint_capture.backfill(project, session_name=args.session)
        print(f"[+] capture backfill: {stats}")
        return 0
    if args.resume is not None:
        if not args.project:
            print("--resume needs --project (which interrupted scan to resume?)",
                  file=sys.stderr)
            return 2
        from app.scheduler import resolve_project

        project = resolve_project(args.project)
        scan = db.get_scan(project.db_path, args.resume)
        if scan is None:
            print(f"error: no scan {args.resume} in project {args.project}",
                  file=sys.stderr)
            return 2
        if scan["status"] not in ("running", "partial", "failed"):
            print(f"error: scan {args.resume} is {scan['status']} — resume is only "
                  f"for interrupted, partial or failed scans; start a fresh scan instead",
                  file=sys.stderr)
            return 2
        done = db.checkpoint_done(project.db_path, args.resume)
        print(f"[+] resuming scan {args.resume}: skipping {sorted(done) or 'none'}")
        # Original run configuration is restored by run_scan; do not broaden it.
        raw_argv = list(argv) if argv is not None else sys.argv[1:]
        if "--collectors" in raw_argv:
            resume_collectors = (
                sorted(COLLECTORS)
                if args.collectors.strip().lower() == "all"
                else [c.strip() for c in args.collectors.split(",") if c.strip()]
            )
        else:
            resume_collectors = None
            if not db.get_meta(project.db_path, f"scan_config:{args.resume}"):
                print("legacy scan has no saved plan; provide --collectors explicitly", file=sys.stderr)
                return 2
        scan_target = scan.get("target") or project.root_target
        scan_id = run_scan(target_project(project, scan_target),
                           resume_collectors, scan_id=args.resume,
                           max_workers=workers)
        _print_suggestions(project, scan_id)
        return 0
    if not args.target and not args.targets:
        print("--target is required (passive recon still needs an operator target)",
              file=sys.stderr)
        return 2
    raw_targets: list[str] = []
    if args.target:
        raw_targets.append(args.target)
    if args.targets:
        for line in args.targets.splitlines():
            raw_targets.extend(part for part in line.split(",") if part.strip())
    targets = [part.strip() for part in raw_targets if part.strip()]
    if not targets:
        print("--target is required (passive recon still needs an operator target)",
              file=sys.stderr)
        return 2
    collectors = (
        sorted(COLLECTORS)
        if args.collectors.strip().lower() == "all"
        else [c.strip() for c in args.collectors.split(",") if c.strip()]
    )
    from app.scan import dry_run as _dry_run

    if args.dry_run:
        project = None
        target_input = args.target or ""
        if args.project:
            from app.config import PROJECTS_DIR as _PD
            from app.scheduler import resolve_project

            if (_PD / args.project / "project.db").exists():
                project = resolve_project(args.project)
                target_input = ""
        if not target_input and project is None:
            print("--dry-run needs --target or an existing --project",
                  file=sys.stderr)
            return 2
        preview = _dry_run(target_input, project,
                           [c for c in collectors if c in COLLECTORS],
                           profile=args.perf_profile)
        _print_dry_run(preview)
        return 0
    try:
        project = ensure_project(targets[0], args.project)
        targets = set_project_targets(project, targets)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"[+] project : {project.name} ({project.project_dir})")
    print(f"[+] target  : {project.root_target}")
    print(f"[+] targets : {', '.join(targets)}")
    print(f"[+] scope   : {project.scope_path} (passive recon — no match needed to run)")
    print(f"[+] profile : {args.perf_profile}")
    if args.signup_url:
        return _signup_account(project, args)
    from app.runtime import project_lock
    scan_ids: list[tuple[str, int]] = []
    with project_lock(project.project_dir):
        # Inside the lock: the login writes the session store, which is project
        # state, and the scan that consumes it must not start before it lands.
        login_session = _authenticate(project, args)
        print(f"[+] session : {args.session or login_session or 'anonymous (no cookies)'}")
        if args.budget_rate is not None:
            # The one operator knob the lab needed and the CLI did not have:
            # changing the per-host ceiling meant editing the project DB by
            # hand (measured 2026-12-13). Validation lives in target_budget.
            from app import target_budget
            current = target_budget.get(project)
            try:
                saved = target_budget.save(project, args.budget_rate,
                                           current["burst"], current["inflight"])
            except ValueError as exc:
                print(f"error: --budget-rate refused: {exc}", file=sys.stderr)
                return 2
            print(f"[+] budget  : {saved['rate']}/s per host "
                  f"(burst {saved['burst']}, inflight {saved['inflight']})")
        _apply_nuclei_opts(project, args)
        from app import localdb, project_settings
        if getattr(args, "post_allow", None):
            targets = [t.strip() for t in args.post_allow.split(",") if t.strip()]
            project_settings.set(project, "post_allow", targets)
            print(f"[+] post   : {', '.join(targets)} (saved in settings.json)")
        try:
            with localdb.local_scan(project, enabled=getattr(args, "local_db", False)):
                for target in project_targets(project):
                    target_scan_id = db.create_scan(project.db_path, target=target)
                    run_scan(target_project(project, target), collectors,
                             scan_id=target_scan_id, max_workers=workers,
                             session=args.session or login_session)
                    scan_ids.append((target, target_scan_id))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    n_hosts = db.count_table(project.db_path, "hosts")
    n_eps = db.count_table(project.db_path, "endpoints")
    n_tech = db.count_table(project.db_path, "tech_stack")
    n_find = db.count_table(project.db_path, "findings")
    for target, target_scan_id in scan_ids:
        target_status = db.get_scan(project.db_path, target_scan_id)["status"]
        print(f"[+] target {target}: scan {target_scan_id} {target_status}")
    print(f"[+] totals — hosts={n_hosts} endpoints={n_eps} "
          f"tech={n_tech} findings={n_find}")
    print(f"[+] db: {project.db_path}")
    if scan_ids:
        _print_suggestions(project, scan_ids[-1][1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
