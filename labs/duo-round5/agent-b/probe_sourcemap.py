"""Phase 5: is a JavaScript source map actually reachable on DVWA?

Round 4 measured only unauthenticated responses: `medium.js` 200, `medium.js.map`
404, `sourcemaps/` 302. A 302 on DVWA is the login gate, so it proved nothing
either way. This logs in, pins a security level, and asks the two questions that
settle it:

  1. Does the served JavaScript declare `//# sourceMappingURL=...`? If the bundle
     names a map, the map is supposed to be there and its absence is a crawler or
     a deployment gap; if it names nothing, nothing is expected.
  2. Which candidate map paths answer 200 with JavaScript-ish bytes, once the
     session is authenticated?

Recorded per level because DVWA swaps the served file per level.

    python labs/duo-round5/agent-b/probe_sourcemap.py --level medium
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import requests

BASE = "http://192.168.1.13"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0 Safari/537.36")

CANDIDATES = [
    "/vulnerabilities/javascript/source/medium.js",
    "/vulnerabilities/javascript/source/medium.js.map",
    "/vulnerabilities/javascript/source/high.js",
    "/vulnerabilities/javascript/source/high.js.map",
    "/vulnerabilities/javascript/source/low.js",
    "/vulnerabilities/javascript/source/low.js.map",
    "/vulnerabilities/javascript/sourcemaps/medium.js.map",
    "/vulnerabilities/javascript/sourcemaps/",
    "/vulnerabilities/javascript/",
]


def login(level: str) -> requests.Session:
    s = requests.Session()
    s.trust_env = False
    s.headers.update({"User-Agent": UA})
    r = s.get(f"{BASE}/login.php", timeout=15)
    tok = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", r.text)
    data = {"username": "admin", "password": "password", "Login": "Login"}
    if tok:
        data["user_token"] = tok.group(1)
    s.post(f"{BASE}/login.php", data=data, timeout=15)
    if "logout.php" not in s.get(f"{BASE}/index.php", timeout=15).text:
        raise SystemExit("login failed")
    r = s.get(f"{BASE}/security.php", timeout=15)
    tok = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]", r.text)
    data = {"security": level, "seclev_submit": "Submit"}
    if tok:
        data["user_token"] = tok.group(1)
    r = s.post(f"{BASE}/security.php", data=data, timeout=15)
    got = re.search(r'<option value="(\w+)" selected', r.text)
    if not got or got.group(1) != level:
        raise SystemExit(f"level not applied: {got.group(1) if got else '?'}")
    return s


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--level", default="medium")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    s = login(a.level)
    rows = []
    for path in CANDIDATES:
        r = s.get(BASE + path, timeout=20, allow_redirects=False)
        body = r.text if r.status_code == 200 else ""
        smap = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", body)
        row = {
            "path": path,
            "status": r.status_code,
            "ctype": r.headers.get("Content-Type", ""),
            "bytes": len(r.content),
            "sourceMappingURL": smap.group(1) if smap else None,
            "starts_JSON": body.lstrip()[:1] == "{",
            "head": body[:160].replace("\n", " ") if body else "",
        }
        rows.append(row)
        print(f"  {row['status']}  {path:52} {row['ctype'][:28]:28} "
              f"{row['bytes']:>7}B  map={row['sourceMappingURL']}")
        if row["sourceMappingURL"]:
            print(f"        declares: {row['sourceMappingURL']}")

    # A map that is declared but missing, or served but undeclared, are the two
    # outcomes that need different fixes.
    declared = [(r["path"], r["sourceMappingURL"]) for r in rows
                if r["sourceMappingURL"]]
    served_maps = [r for r in rows if r["path"].endswith(".map")
                   and r["status"] == 200 and r["starts_JSON"]]
    verdict = {
        "level": a.level,
        "declared_maps": [{"from": p, "url": u} for p, u in declared],
        "maps_served": [r["path"] for r in served_maps],
        "rows": rows,
    }
    if served_maps:
        verdict["conclusion"] = "source map exposed"
    elif declared:
        verdict["conclusion"] = ("declared but not served — the bundle names a map "
                                 "the server does not return")
    else:
        verdict["conclusion"] = ("no map declared and none served — the exposure "
                                 "cannot be produced by this target")
    print(f"\nconclusion: {verdict['conclusion']}")

    out = Path(a.out or (Path(__file__).parent / f"sourcemap-{a.level}.json"))
    out.write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
