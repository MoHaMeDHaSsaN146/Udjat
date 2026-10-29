"""Approve and run queued probes on the Kali dashboard, one at a time.

Every call goes through the same operator path a browser uses:
``GET .../approve`` (to confirm the prefilled form the server renders) then
``POST .../approve`` with the tool's own inputs, including its second
confirmation checkbox. Nothing here bypasses the approval gate; the script only
replaces clicking four forms by hand.

    python labs/kali/run_probes.py --project real-ginandjuice-kali3 \
        --probe 5 --probe 2 --probe 3 --probe 4 --interval 60

For each probe the script prints the URL/parameter it submitted, the HTTP
status, and — read back from the project DB, which is in the shared folder —
the match's final status and its recorded result line.
"""

from __future__ import annotations

import argparse
import base64
import json
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASE = "http://192.168.8.49:8000"


def token() -> str:
    path = ROOT / ".kali-token"
    if not path.exists():
        raise SystemExit("no .kali-token in the repo root")
    return path.read_text(encoding="utf-8").strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(base: str, path: str, method: str = "GET", form: dict | None = None,
            timeout: int = 60) -> tuple[int, dict, bytes]:
    url = base.rstrip("/") + path
    data = urllib.parse.urlencode(form, doseq=True).encode() if form else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Basic " + base64.b64encode(
        ("operator:" + token()).encode()).decode())
    req.add_header("Accept", "text/html, application/json")
    req.add_header("Origin", base.rstrip("/"))
    if data:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as res:
            return res.status, dict(res.headers), res.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def prefilled(base: str, project: str, match_id: int) -> dict:
    """Read the approve form's own defaults, so the POST submits what it showed."""
    status, _, body = request(base, f"/projects/{project}/suggestions/{match_id}/approve")
    text = body.decode("utf-8", "replace")
    if status != 200:
        raise SystemExit(f"approve page HTTP {status}: {text[:200]}")
    import re
    fields: dict[str, str] = {}
    for m in re.finditer(r'<input[^>]*name="([^"]+)"[^>]*>', text):
        tag, name = m.group(0), m.group(1)
        value = re.search(r'value="([^"]*)"', tag)
        if value:
            fields[name] = value.group(1)
    return fields


def set_own_param(url: str, name: str, value: str) -> str:
    """Give the probe's own parameter a benign value (the form prefills it empty)."""
    parts = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    pairs = [(k, value) if k == name else (k, v) for k, v in pairs]
    if not any(k == name for k, _ in pairs):
        pairs.append((name, value))
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path,
         urllib.parse.urlencode(pairs), ""))


def match_row(project: str, match_id: int) -> dict:
    path = ROOT / "projects" / project / "project.db"
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT * FROM playbook_matches WHERE id=?",
                           (match_id,)).fetchone()
        return dict(row) if row else {}
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=DEFAULT_BASE)
    ap.add_argument("--project", required=True)
    ap.add_argument("--probe", type=int, action="append", required=True,
                    help="match id to approve and run, in order")
    ap.add_argument("--interval", type=float, default=60.0,
                    help="seconds between probes (rate limiting)")
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--param-value", action="append", default=[],
                    metavar="NAME=VALUE",
                    help="benign value for the probe's own parameter "
                         "(repeatable; matched by parameter name)")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    log = []
    for index, mid in enumerate(args.probe):
        before = match_row(args.project, mid)
        fields = prefilled(args.base, args.project, mid)
        # The approve form prefills `param=` with an empty value (the finding's
        # stored URL is the form action, which carries no query). A differential
        # probe needs a real benign value, so it is supplied per parameter here.
        for item in args.param_value:
            name, _, value = item.partition("=")
            if name and name == fields.get("param", ""):
                fields["url"] = set_own_param(fields.get("url", ""), name, value)
        form = {"url": fields.get("url", ""), "param": fields.get("param", ""),
                "data": fields.get("data", ""),
                "cookie": fields.get("cookie", ""), "confirm": "on",
                "approved_by": "operator"}
        entry = {"match_id": mid, "playbook": before.get("playbook_id"),
                 "target": before.get("finding_value"), "form": form,
                 "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
        print(f"[{index + 1}/{len(args.probe)}] match {mid} "
              f"{before.get('playbook_id')} -> {form['url']} param={form['param']}",
              flush=True)
        t0 = time.time()
        try:
            status, _, body = request(
                args.base, f"/projects/{args.project}/suggestions/{mid}/approve",
                method="POST", form=form, timeout=args.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            status, body = -1, str(exc).encode()
        entry["http"] = status
        entry["seconds"] = round(time.time() - t0, 1)
        text = body.decode("utf-8", "replace")
        entry["page_head"] = text[:400]
        after = match_row(args.project, mid)
        entry["status"] = after.get("status")
        entry["result"] = after.get("result")
        print(f"    HTTP {status} in {entry['seconds']}s -> "
              f"{entry['status']}: {(entry['result'] or '')[:160]}", flush=True)
        log.append(entry)
        if index < len(args.probe) - 1:
            time.sleep(args.interval)
    payload = json.dumps(log, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        print(f"log -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
