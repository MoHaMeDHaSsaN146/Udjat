"""Replay the *stored* operator session through Udjat's own cookie path.

Proves whether app.sessions.jar_for produces a header DVWA accepts, without
involving the scanner. Prints the header (cookies masked) and the status for
two module URLs, plus the same two URLs with no cookies.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

for _v in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
           "all_proxy", "ALL_PROXY"):
    os.environ.pop(_v, None)

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import requests  # noqa: E402

from app import sessions  # noqa: E402
from app.models import Project  # noqa: E402


def mask(header: str) -> str:
    out = []
    for part in header.split(";"):
        name, _, val = part.strip().partition("=")
        out.append(f"{name}={val[:6]}…" if len(val) > 6 else f"{name}={val}")
    return "; ".join(out)


def main() -> int:
    name = sys.argv[1] if len(sys.argv) > 1 else "dvwal-sess-test"
    d = Path(REPO / "projects" / name)
    project = Project(name=name, root_target="192.168.1.13", project_dir=d,
                      db_path=d / "project.db", scope_path=d / ".scope")
    header = sessions.jar_for(project, "dvwa", "192.168.1.13", "http")
    print("jar_for ->", mask(header or "(empty)"))

    urls = ["/vulnerabilities/sqli/?id=1&Submit=Submit",
            "/vulnerabilities/xss_r/?name=hi"]
    for u in urls:
        for label, hdrs in (("with", {"Cookie": header} if header else {}), ("without", {})):
            r = requests.get("http://192.168.1.13" + u, headers=hdrs, timeout=15,
                             allow_redirects=False)
            print(f"  {label:8s} {u:46s} {r.status_code} "
                  f"loc={r.headers.get('Location', '')[:20]:20s} len={len(r.text)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
