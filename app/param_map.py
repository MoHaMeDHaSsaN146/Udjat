"""Which query parameters does an endpoint actually read? (GET only)

Why this is a capability and not a probe script
----------------------------------------------
Round 13 on ginandjuice.shop closed two cells with one measurement: 32 candidate
names on /catalog, and only two of them changed the page at all. Before that,
the honest answer to "is this class present on this route?" was "we do not know
which parameter to test", which is a discovery gap, not a detection gap.

The measurement is simple enough to be worth doing on any target:

* One baseline request without the candidate parameter.
* One request per name with a unique canary value.
* A name is **read** when the canary comes back, or when the page changes at
  all (length differs from the baseline). A name is **not read** when the
  response is indistinguishable from the baseline — that is the only way to say
  "this parameter does not exist here" without guessing.
* Optionally a second pass per name with the base64 of the canary, which finds
  endpoints that decode the value server-side before using it.

Rules that keep it honest
------------------------
* GET only. The one callable this module uses is injected, so a caller cannot
  smuggle a POST through it, and the CLI refuses any method but GET.
* Pacing and a name cap are parameters, not hardcoded: a live target gets the
  same conservative rate the rest of the product uses.
* No verdicts. A reflected value is reported with the 60 characters around it
  and a coarse context label (attribute / script / text) so a human or a
  browser probe can judge it. Reflection is not XSS and this module never says
  it is.
* Deterministic order and unique canaries, so two runs are comparable and a
  partially reflected page cannot be mistaken for a parameter hit.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

# Deliberately generic: link/redirect destinations, identifiers, search, paging,
# and the transport/debug names applications leak. Nothing site-specific.
VOCABULARY = (
    "id", "q", "query", "search", "searchTerm", "term", "keyword", "filter",
    "category", "type", "sort", "order", "page", "offset", "limit", "view",
    "productId", "itemId", "storeId", "userId", "orderId", "file", "path",
    "url", "uri", "next", "return", "returnUrl", "redirect", "redirect_uri",
    "callback", "continue", "target", "dest", "destination", "goto", "link",
    "href", "src", "ref", "data", "payload", "input", "value", "name", "title",
    "message", "content", "text", "email", "user", "username", "token", "state",
    "hash", "action", "mode", "lang", "locale", "theme", "format", "debug",
    "transport_url", "coupon", "sku", "encoded", "b64", "base64",
)

_ATTR_RX = re.compile(r"(?:href|src|action)\s*=\s*[\"'][^\"'>]*$", re.I)


def _with_param(url: str, name: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(
        parts.query, keep_blank_values=True) if k.lower() != name.lower()]
    query.append((name, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                    urllib.parse.urlencode(query),
                                    parts.fragment))


def _context(body: str, canary: str, window: int = 60) -> tuple[str, str]:
    """Where did the canary land? Coarse label plus the surrounding text."""
    at = body.find(canary)
    if at < 0:
        return "", ""
    start = max(0, at - window)
    snippet = " ".join(body[start:at + len(canary) + window].split())
    before = body[start:at]
    label = "text"
    if _ATTR_RX.search(before):
        label = "attribute"
    elif before.rfind("<script") > before.rfind("</script"):
        label = "script"
    return label, snippet


def discover(url: str, fetch, names=None, *, base64_pass: bool = False,
             pause: float = 0.0, max_names: int = 0,
             sleep=time.sleep, token: str = "") -> dict:
    """Map a URL's query parameters. ``fetch(url) -> (status, body)``."""
    picked = list(names if names is not None else VOCABULARY)
    if max_names and max_names > 0:
        picked = picked[:max_names]
    token = token or "udjat"

    base_status, base_body = fetch(url)
    if pause:
        sleep(pause)
    # A page that changes on its own (a token, a random figure) would make the
    # length signal fire for every name. Ask twice: if the baseline is not
    # stable, length changes stop counting and only a reflected canary does.
    base2_status, base2_body = fetch(url)
    if pause:
        sleep(pause)
    stable = base2_status == base_status and len(base2_body) == len(base_body)
    baseline = {"status": base_status, "len": len(base_body),
                "stable": stable}

    rows: list[dict] = []
    for i, name in enumerate(picked):
        canary = f"{token}{i:02d}canary"
        modes = [("raw", canary)]
        if base64_pass:
            modes.append(("base64", base64.b64encode(
                canary.encode()).decode()))
        for mode, value in modes:
            status, body = fetch(_with_param(url, name, value))
            if pause:
                sleep(pause)
            reflected = canary in body
            changed = stable and (status != base_status
                                  or len(body) != len(base_body))
            label, snippet = _context(body, canary) if reflected else ("", "")
            rows.append({
                "name": name,
                "mode": mode,
                "status": status,
                "len": len(body),
                "reflected": reflected,
                "changed": changed,
                "read": bool(reflected or changed),
                "note": "" if stable else "baseline unstable: length ignored",
                "context": label,
                "snippet": snippet,
            })

    read = [r for r in rows if r["read"]]
    reflected = [r for r in rows if r["reflected"]]
    return {
        "url": url,
        "baseline": baseline,
        "rows": rows,
        "read": sorted({r["name"] for r in read}),
        "reflected": sorted({r["name"] for r in reflected}),
    }


def render(result: dict) -> str:
    base = result["baseline"]
    lines = [f"baseline: HTTP {base['status']} · {base['len']} bytes",
             f"{'name':16s} {'mode':6s} {'http':>4s} {'len':>6s}  read  ctx"]
    if not base.get("stable", True):
        lines.append("note: baseline changed between two identical requests; "
                     "only reflected canaries count as read")
    for row in result["rows"]:
        lines.append(
            f"{row['name']:16s} {row['mode']:6s} {str(row['status']):>4s} "
            f"{row['len']:>6d}  {'yes' if row['read'] else 'no ':4s}  "
            f"{row['context'] or '-'}")
    lines.append("")
    lines.append("read: " + (", ".join(result["read"]) or "(none)"))
    lines.append("reflected: " + (", ".join(result["reflected"]) or "(none)"))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="param-map",
        description="read-only map of which query parameters an endpoint reads")
    p.add_argument("url", help="absolute http(s) URL; existing query is kept")
    p.add_argument("--scope", required=True, metavar="HOST",
                   help="host this run is allowed to touch (required, no default)")
    p.add_argument("--names", default="",
                   help="comma list; default: the built-in generic vocabulary")
    p.add_argument("--base64", action="store_true",
                   help="second pass per name with the base64 form of the canary")
    p.add_argument("--pause", type=float, default=0.6, metavar="SECONDS",
                   help="delay between requests (default 0.6)")
    p.add_argument("--max-names", type=int, default=0,
                   help="cap the vocabulary for a quick pass (0 = all)")
    p.add_argument("--json", default="", metavar="PATH",
                   help="write the full result as JSON to PATH")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    parts = urllib.parse.urlsplit(args.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        print("url must be absolute http(s)", file=sys.stderr)
        return 2
    if (parts.hostname or "").lower() != args.scope.strip().lower():
        print(f"host {parts.hostname!r} is not the declared scope "
              f"{args.scope!r}", file=sys.stderr)
        return 2

    from app import checks, runtime
    from app.models import Project

    def fetch(url: str) -> tuple[int, str]:
        status, _headers, body = checks._http("GET", url,
                                              follow_redirects=False)
        return status, body or ""

    names = [n.strip() for n in args.names.split(",") if n.strip()] or None
    # checks._http is budgeted and scope-checked, so it needs the same run
    # context a scan has. A throwaway project whose .scope is exactly the
    # declared host keeps the guard in the loop instead of bypassing it.
    with tempfile.TemporaryDirectory(prefix="udjat-param-map-") as tmp:
        work = Path(tmp)
        scope_line = args.scope.strip() + chr(10)
        (work / ".scope").write_text(scope_line, encoding="utf-8")
        project = Project(name="param-map", root_target=args.scope.strip(),
                          project_dir=work, db_path=work / "project.db",
                          scope_path=work / ".scope")
        with runtime.run_context(project):
            result = discover(args.url, fetch, names, base64_pass=args.base64,
                              pause=args.pause, max_names=args.max_names)
    print(render(result))
    if args.json:
        Path(args.json).write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
