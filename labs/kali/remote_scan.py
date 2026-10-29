"""Drive the Udjat dashboard that runs on the Kali box, over HTTP only.

The checkout is a shared folder: code edited here is already the code Kali
executes. What must happen **on Kali** is the running of a scan — that is the
machine with katana/hakrawler and the lab network — and its only interface is
the dashboard's HTTP API.

Auth: HTTP Basic, user `operator`, password = the server's
`UDJAT_ACCESS_TOKEN`. The token is read from the environment first, then from
`.kali-token` in the repo root (git-ignored). It is never printed.

    python labs/kali/remote_scan.py ping
    python labs/kali/remote_scan.py scan --target ginandjuice.shop \
        --project real-ginandjuice-kali --profile low --wait
    python labs/kali/remote_scan.py results --project real-ginandjuice-kali \
        --scan-id 1 --out labs/real-world/results-kali-ginandjuice.json

`scan` prints the scan id and, with --wait, polls the JSON status endpoint
until the scan row is done/partial/failed. `results` stores the raw API
payloads next to the numbers so a reviewer can re-derive them.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASE = os.environ.get("UDJAT_REMOTE", "http://192.168.8.49:8000")
TOKEN_FILE = ROOT / ".kali-token"

DEFAULT_COLLECTORS = ("crawler", "crawl_modes", "live_hosts", "tech_fingerprint")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the 302 so its Location carries the new project / scan id."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def token() -> str:
    value = os.environ.get("UDJAT_ACCESS_TOKEN", "").strip()
    if value:
        return value
    if TOKEN_FILE.exists():
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    raise SystemExit(
        "no token: set UDJAT_ACCESS_TOKEN or create .kali-token in the repo root "
        "with the server's token (one line). The dashboard answers 401 without it.")


def request(base: str, path: str, method: str = "GET", form: dict | None = None,
            timeout: int = 120) -> tuple[int, dict, bytes]:
    url = base.rstrip("/") + path
    data = urllib.parse.urlencode(form, doseq=True).encode() if form else None
    req = urllib.request.Request(url, data=data, method=method)
    basic = base64.b64encode(("operator:" + token()).encode()).decode()
    req.add_header("Authorization", "Basic " + basic)
    req.add_header("Accept", "application/json, text/markdown, text/html;q=0.9")
    # The server's write path can demand a same-origin Origin
    # (UDJAT_REQUIRE_ORIGIN=1); sending the dashboard's own origin satisfies
    # both modes and is what a browser tab on that host would send.
    req.add_header("Origin", base.rstrip("/"))
    if data:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as res:
            return res.status, dict(res.headers), res.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()
    except urllib.error.URLError as exc:
        raise SystemExit(f"cannot reach {url}: {exc.reason}") from None


def json_body(status: int, body: bytes) -> dict:
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise SystemExit(f"expected JSON, got HTTP {status}: {body[:200]!r}") from None


def cmd_ping(args) -> int:
    status, headers, body = request(args.base, "/", timeout=10)
    print(f"base       {args.base}")
    print(f"HTTP       {status}")
    print(f"server     {headers.get('server', '?')}")
    print(f"realm      {headers.get('www-authenticate', '-')}")
    print(f"auth       {'ok' if status in (200, 302) else 'rejected'}")
    print(f"body head  {body[:80]!r}")
    return 0 if status in (200, 302) else 2


def cmd_restart(args) -> int:
    """Reload the server so edits made in the shared folder take effect."""
    form = {"confirm": "on"}
    if args.force:
        form["force"] = "on"
    status, headers, body = request(args.base, "/system/restart", method="POST",
                                    form=form, timeout=30)
    text = body.decode("utf-8", "replace")
    # Success is either the 303 redirect or the 200 page with `restarting=True`;
    # a refusal is 400 (no confirmation) or 409 (job running).
    refused = status in (400, 409)
    if not refused and "scans/fuzz jobs are running" in text:
        refused = True
    if not refused and status in (200, 302, 303):
        print(f"restart    requested (HTTP {status}) — the server respawns and "
              "reloads Python sources")
        return 0
    if status == 409 or "running" in text:
        raise SystemExit("restart refused: a scan/fuzz job is running; wait or pass --force")
    raise SystemExit(f"restart refused: HTTP {status} {text[:300]!r}")


def cmd_scan(args) -> int:
    form = {"target": args.target, "scope_mode": "auto",
            "include_subdomains": "on" if args.subdomains else "off",
            "perf_profile": args.profile, "fuzz_mode": "off"}
    form["collectors"] = list(args.collectors)
    status, headers, body = request(args.base, f"/projects/{args.project}/scan",
                                    method="POST", form=form)
    if status not in (302, 303):
        raise SystemExit(f"scan refused: HTTP {status} {body[:300]!r}")
    location = headers.get("location") or headers.get("Location") or ""
    scan_id = None
    for part in location.split("/"):
        if part.isdigit():
            scan_id = int(part)
            break
    if scan_id is None:
        raise SystemExit(f"no scan id in redirect {location!r}")
    print(f"project    {args.project}")
    print(f"scan id    {scan_id}")
    print(f"live       {args.base}{location}")
    if not args.wait:
        return 0
    deadline = time.time() + args.max_wait
    while time.time() < deadline:
        time.sleep(args.interval)
        status, _, body = request(
            args.base, f"/api/projects/{args.project}/scans/{scan_id}/status",
            timeout=30)
        snap = json_body(status, body)
        scan = snap.get("scan") or {}
        print(f"  {scan.get('status'):8} findings={snap.get('counts', {}).get('findings')} "
              f"suggestions={snap.get('suggestions')} done={snap.get('done')}", flush=True)
        if snap.get("done"):
            return 0
    print("timed out waiting; the scan keeps running on the server")
    return 3


def cmd_results(args) -> int:
    out = Path(args.out) if args.out else None
    status, _, body = request(
        args.base, f"/api/projects/{args.project}/scans/{args.scan_id}/status")
    snap = json_body(status, body)
    status, _, findings_body = request(
        args.base, f"/api/projects/{args.project}/scans/{args.scan_id}/findings")
    findings = json_body(status, findings_body)
    status, _, report_body = request(
        args.base, f"/projects/{args.project}/report.md")
    report = report_body.decode("utf-8", "replace")

    kinds: dict[str, int] = {}
    for row in findings.get("findings", []):
        kinds[str(row.get("kind"))] = kinds.get(str(row.get("kind")), 0) + 1
    suggested = [line for line in report.splitlines()
                 if line.startswith("- [suggested] `")]
    print(f"project      {args.project}   scan {args.scan_id}")
    print(f"status       {(snap.get('scan') or {}).get('status')}")
    print(f"findings     {snap.get('counts', {}).get('findings')}  {kinds}")
    print(f"endpoints    {snap.get('counts', {}).get('endpoints')}")
    print(f"suggestions  {snap.get('suggestions')}")
    for line in suggested:
        print("  " + line)
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"status": snap, "findings": findings,
                                   "report_md": report}, indent=2), encoding="utf-8")
        print(f"wrote        {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT_BASE)
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ping")
    p.set_defaults(func=cmd_ping)

    p = sub.add_parser("restart")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_restart)

    p = sub.add_parser("scan")
    p.add_argument("--target", required=True)
    p.add_argument("--project", required=True)
    p.add_argument("--collectors", nargs="+", default=list(DEFAULT_COLLECTORS))
    p.add_argument("--profile", default="low", choices=("low", "balanced", "max"))
    p.add_argument("--subdomains", action="store_true")
    p.add_argument("--wait", action="store_true")
    p.add_argument("--interval", type=float, default=5.0)
    p.add_argument("--max-wait", type=float, default=1800.0)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("results")
    p.add_argument("--project", required=True)
    p.add_argument("--scan-id", type=int, required=True)
    p.add_argument("--out", default="")
    p.set_defaults(func=cmd_results)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
