"""Local sink fixtures for the browser verifier.

Each path is one synthetic page: a vulnerable sink, a safe control, or a
library inventory.  Nothing here knows about DVWA or ginandjuice; these pages
exist so the instrumentation can be tested deterministically before it is
pointed at a real target.

  python labs/browser-lab/server.py --port 8765
  python -m unittest tests.test_browser_live
"""

from __future__ import annotations

import argparse
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGES: dict[str, tuple[str, str, dict[str, str]]] = {}

HTML = "text/html; charset=utf-8"
JS = "application/javascript; charset=utf-8"


def page(path: str, body: str, headers: dict[str, str] | None = None) -> None:
    PAGES[path] = (HTML, body, headers or {})


page("/dom_xss", """<!doctype html><html><body>
<div id="out"></div>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
document.getElementById('out').innerHTML = q;
</script>
</body></html>""")

page("/csti", """<!doctype html><html><body>
<div id="out"></div>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
const rendered = q.replace(/\\{\\{\\s*(\\d+)\\s*\\*\\s*(\\d+)\\s*\\}\\}/g,
  (_, a, b) => String(Number(a) * Number(b)));
document.getElementById('out').innerHTML = rendered;
</script>
</body></html>""")

page("/proto", """<!doctype html><html><body>
<div id="out">ok</div>
<script>
function setDeep(root, path, value) {
  let cur = root;
  for (let i = 0; i < path.length - 1; i++) {
    const key = path[i];
    if (!cur[key] || typeof cur[key] !== 'object') cur[key] = {};
    cur = cur[key];
  }
  cur[path[path.length - 1]] = value;
}
const parsed = {};
new URLSearchParams(location.search).forEach((value, key) => {
  const parts = key.replace(/\\]/g, '').split('[');
  setDeep(parsed, parts, value);
});
window.__parsed = parsed;
</script>
</body></html>""")

page("/redirect", """<!doctype html><html><body>
<p>redirecting</p>
<script>
const next = new URLSearchParams(location.search).get('q') || '';
if (next) location.href = next;
</script>
</body></html>""")

page("/links", """<!doctype html><html><body>
<a id="target" href="#close">open</a>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
if (q) document.getElementById('target').setAttribute('href', q);
</script>
</body></html>""")

page("/data_manip", """<!doctype html><html><body>
<input id="out">
<script>
const q = new URLSearchParams(location.search).get('q') || '';
document.getElementById('out').value = q;
</script>
</body></html>""")

page("/link_manip", """<!doctype html><html><body>
<a id="target" href="/safe">open</a>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
if (q) document.getElementById('target').href = q;
</script>
</body></html>""")

page("/click_redirect", """<!doctype html><html><body>
<a id="back" href="#" onclick="event.preventDefault(); location = new URLSearchParams(location.search).get('back') || '/';">Back</a>
</body></html>""")

page("/same_origin_href", """<!doctype html><html><body>
<a id="target" href="/safe">open</a>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
if (q) document.getElementById('target').setAttribute('href', '/catalog?q=' + q);
</script>
</body></html>""")

page("/clean", """<!doctype html><html><body>
<div id="out"></div>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
document.getElementById('out').textContent = q;
</script>
</body></html>""")

page("/csp", """<!doctype html><html><body>
<div id="out"></div>
<script nonce="nope">
const q = new URLSearchParams(location.search).get('q') || '';
document.getElementById('out').innerHTML = q;
</script>
</body></html>""", {"Content-Security-Policy": "script-src 'none'"})

page("/libs", """<!doctype html><html><body>
<script src="/static/jquery-1.12.4.min.js"></script>
<p>library page</p>
</body></html>""")

PAGES["/static/jquery-1.12.4.min.js"] = (
    JS,
    "window.jQuery = {fn: {jquery: '1.12.4'}};\n",
    {},
)


class Handler(BaseHTTPRequestHandler):
    server_version = "UdjatBrowserLab/1.0"

    def do_GET(self) -> None:  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        if path == "/reflected":
            # Server-side reflection: the value is in the response body from the
            # first byte, with no page script involved.  Executing it is
            # reflected XSS; a DOM-XSS finding here would be a misclassification.
            from urllib.parse import parse_qs, urlsplit

            q = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
            body = ("<!doctype html><html><body><div id=\"out\">" + q
                    + "</div></body></html>").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", HTML)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        entry = PAGES.get(path)
        if entry is None:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"not found")
            return
        ctype, body, headers = entry
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt: str, *args) -> None:  # silence test servers
        return


def serve(port: int = 0) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    server, _, url = serve(args.port)
    print(f"browser lab on {url} — Ctrl+C to stop")
    try:
        while True:
            server.handle_request()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
