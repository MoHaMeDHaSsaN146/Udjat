"""One lab, every class: exact / renamed / decoy for the whole project.

`fixtures.json` (built by `build_fixtures.py`) holds one representative fixture
per vulnerability class, harvested from every lab in the tree. This module
turns each class into the three-route triplet the matrix run expects:

  EXACT    the original path and body — whatever earned that class a detection.
  RENAMED  the same bytes on an opaque path (`/x/007/qzkvbn`) that shares no
           word with the draft's trigger, the way lookalike-lab renames.
  DECOY    a documentation page under `/docs/…` (machine documents) or
           `/guide/…` (HTML-native classes) that quotes the class's markers in
           prose and in a `<pre>` block but never serves the document.

Nothing here is exploitative: bodies are synthetic fixtures copied from the
project's own labs, served on loopback.

    python labs/matrix-all/lab_app.py [--port 80]
"""

from __future__ import annotations

import argparse
import base64
import html
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures.json"
HOST = "127.0.0.1"
PORT = 80
OPAQUE = "qzkvbnmrtx"


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")
    return slug[:48] or "class"


def load_classes() -> list[dict]:
    data = json.loads(FIXTURES.read_text(encoding="utf-8"))
    return data["classes"]


def decoy_body(cls: dict) -> str:
    """A docs page: prose about the product, one quoted sample, no document."""
    fmt = cls.get("format")
    body = base64.b64decode(cls["body_b64"]).decode("utf-8", "replace")
    words = [part for part in re.split(r"[^a-z0-9]+", str(cls["id"]).lower())
             if len(part) > 3][:6]
    quoted = body[:600]
    markers = ""
    if fmt and fmt in pe.BODY_FORMATS:
        groups = pe.BODY_FORMATS[fmt].get("markers") or ()
        if groups:
            markers = " ".join(groups[0])
    product = " ".join(words) or "this service"
    return f"""<!doctype html><html><head><title>{html.escape(product)} reference</title></head>
<body><h1>{html.escape(product)}: response reference</h1>
<p>This page documents the {html.escape(str(fmt or cls['id']))} response so you can
recognise it. It is a reference article, not a live endpoint, and the sample
below is quoted from the documentation.</p>
<pre>{html.escape(quoted)}</pre>
<p>Fields to look for: {html.escape(markers or product)}.</p>
<p>Copy the sample above into a file to test your parser.</p></body></html>"""


ALL_ROLES = ("exact", "renamed", "decoy")


def build_routes(roles=ALL_ROLES, include_regressions=True) -> tuple[dict, dict]:
    """path -> (status, headers, body) and path -> role manifest.

    `roles` exists because one scan cannot capture 576 routes inside the
    capture worker's close window (120 s at 5 req/s ≈ 600 fetches, and the
    triplet needs two modes per route). The runner scans one role at a time
    into its own project; the routes themselves are identical.
    """
    roles = tuple(roles)
    routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
    manifest: dict[str, dict] = {}
    seen: dict[str, int] = {}
    opus: dict[str, int] = {}
    classes = load_classes()
    if not include_regressions:
        # The regression round appended four classes AFTER the 187-class
        # baseline. Serving a different number of routes changes the finding
        # population, and the matcher's specificity is population-relative:
        # measured, 12 extra routes moved a 0.3581 borderline pair to 0.3500.
        # The before/after comparison therefore serves the SAME class set.
        classes = [row for row in classes
                   if row.get("source") != "matrix-regression"]
    indexed = classes
    for index, cls in enumerate(indexed):
        key = cls["class_key"]
        slug = slugify(key)
        opus[slug] = opus.get(slug, 0) + 1
        if opus[slug] > 1:
            slug = f"{slug}-{opus[slug]}"
        body = base64.b64decode(cls["body_b64"])
        headers = dict(cls.get("headers") or {})
        # Keep the fixture's own media type: several fixtures (round3, batch)
        # carry it beside the body rather than in a header map, and losing it
        # makes every machine document look like an HTML page — which the
        # content-type guard then (correctly) refuses.
        if cls.get("content_type"):
            headers.setdefault("Content-Type", cls["content_type"])
        query = cls.get("query") or ""
        exact = cls["path"]
        # Keep every class's canonical path; a path shared by two classes gets
        # an opaque prefix so both routes exist (the marker words survive).
        if exact in routes:
            seen[exact] = seen.get(exact, 1) + 1
            exact = f"/c{seen[exact]}{exact}"
        rename_pattern = (cls.get("rename_path")
                          or "/x/{index}/" + OPAQUE[index % len(OPAQUE)] * 6)
        renamed = rename_pattern.format(index=f"{index:03d}")
        # A regression class can pin its own decoy (a text/plain paste on a
        # neutral route, an annotated JSON example). The default decoy is the
        # docs page below; a custom one exists so the matrix can hold the exact
        # false-positive shapes the independent review measured.
        custom = cls.get("decoy")
        if isinstance(custom, dict) and custom.get("body_b64"):
            decoy = str(custom.get("path") or "/page/{index}").format(
                index=f"{index:03d}", slug=slug)
            decoy_head = {"Content-Type": custom.get("content_type")
                          or "text/html; charset=utf-8"}
            decoy_payload = base64.b64decode(custom["body_b64"])
        else:
            native_html = (not cls.get("format")
                           or cls["format"] not in pe.NON_HTML_FORMATS)
            decoy = f"/{'guide' if native_html else 'docs'}/{slug}"
            decoy_head = {"Content-Type": "text/html; charset=utf-8"}
            decoy_payload = decoy_body(cls).encode("utf-8")
        for role, path, head, payload in (
                ("exact", exact, headers, body),
                ("renamed", renamed, headers, body),
                ("decoy", decoy, decoy_head, decoy_payload)):
            if role not in roles:
                continue
            routes[path] = (200, head, payload)
            manifest[path] = {"class": key, "role": role, "slug": slug,
                              "expect": cls.get("expect") or [],
                              "behavioral": bool(cls.get("behavioral")),
                              "format": cls.get("format"),
                              "source": cls.get("source"),
                              "id": cls.get("id"),
                              "query": query if role == "exact" else ""}
    return routes, manifest


def index_page(routes: dict, manifest: dict) -> bytes:
    rows = []
    for path in sorted(manifest):
        entry = manifest[path]
        rows.append(f'<li><a href="{html.escape(path)}">{entry["role"]}: '
                    f'{html.escape(entry["class"][:70])}</a></li>')
    return ("<!doctype html><html><head><title>class matrix</title></head><body>"
            "<h1>class matrix</h1><ul>" + "".join(rows) + "</ul></body></html>"
            ).encode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--roles", default=",".join(ALL_ROLES),
                    help="comma-separated subset of exact,renamed,decoy")
    ap.add_argument("--no-regressions", action="store_true",
                    help="serve the 187-class baseline without the regression set")
    args = ap.parse_args()
    roles = tuple(part.strip() for part in args.roles.split(",") if part.strip())
    routes, manifest = build_routes(roles,
                                    include_regressions=not args.no_regressions)
    index = index_page(routes, manifest)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "nginx/1.24.0"

        def do_GET(self):  # noqa: N802 (stdlib naming)
            path = self.path.split("?")[0]
            if path == "/":
                return self._send(200, {"Content-Type": "text/html; charset=utf-8"}, index)
            if path == "/__lab_id__":
                # The role list is part of the identity: a stale lab from a
                # previous role answers on the same port and would otherwise
                # satisfy a liveness check while serving the wrong routes.
                ident = {"lab": "matrix-all", "roles": list(roles),
                         "routes": len(routes)}
                return self._send(200, {"Content-Type": "application/json"},
                                  json.dumps(ident).encode())
            if path == "/manifest.json":
                return self._send(200, {"Content-Type": "application/json"},
                                  json.dumps(manifest).encode())
            entry = routes.get(path)
            if entry is None:
                return self._send(404, {"Content-Type": "text/html"},
                                  b"<html><body>404</body></html>")
            status, headers, body = entry
            return self._send(status, headers, body)

        def _send(self, status, headers, body):
            self.send_response(status)
            # The fixture's own media type must actually reach the wire: the
            # first version skipped every `Content-Type` header it was given
            # (the name was in the "already sent" set), so every route was
            # served without one and the content-type half of the matcher's
            # guard was never exercised. Caught by reading a capture: the
            # stored `content_type` was empty for routes whose fixture HAS one.
            sent = {"content-type", "content-length", "server", "date"}
            ctype = "text/html; charset=utf-8"
            for name, value in headers.items():
                if name.lower() == "content-type":
                    ctype = value
                    break
            self.send_header("Content-Type", ctype)
            for name, value in headers.items():
                if name.lower() in sent:
                    continue
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):  # noqa: N802 (stdlib naming)
            self.do_GET()

        def log_message(self, *args):
            return

    # Windows honours SO_REUSEADDR by letting a SECOND process bind a port that
    # is already listening, so an orphaned lab from an earlier run silently
    # shares port 80 and the two servers answer alternate connections. Measured
    # on 2026-10-26: a stale `--roles renamed` lab was still listening, the next
    # exact-role scan got 116x200 / 9x404 / 83x502 on identical routes, and an
    # earlier scan of the same 187 routes took 10 462 s instead of 477 s.
    # Refusing to share the port turns that into a loud failure at startup.
    ThreadingHTTPServer.allow_reuse_address = False
    try:
        server = ThreadingHTTPServer((HOST, args.port), Handler)
    except OSError as exc:
        print(f"matrix-all lab cannot bind {HOST}:{args.port}: {exc} — "
              f"another lab is probably still listening; stop it first",
              file=sys.stderr)
        return 2
    print(f"matrix-all lab on http://{HOST}:{args.port}/ "
          f"({len(routes)} routes, {len(manifest) // 3} classes)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
