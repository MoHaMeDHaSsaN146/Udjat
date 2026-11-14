"""Local HTTP lab for the six hackbot-write-up drafts (2026-10-28).

Positive fixtures are invented instances of each class; the two decoys are the
documentation-page shape that produced the last round's false positives. Every
body is synthetic. Nothing here is a copy of the reported target.

Routes are served on port 80 because the collectors build URLs from the
hostname alone.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"

SOURCEMAP = json.dumps({
    "version": 3,
    "file": "app.4f2a.js",
    "sources": ["webpack:///./src/api/client.ts",
                "webpack:///./src/auth/session.ts"],
    "sourcesContent": [
        "export const API_BASE = '/api/v2';\n"
        "export async function login(u, p) { return post('/auth', {u, p}); }\n",
        "const TOKEN_KEY = 'session.token';\n"
        "export function readToken() { return localStorage.getItem(TOKEN_KEY); }\n",
    ],
    "names": [],
    "mappings": "AAAA,SAAS;AACT",
}, indent=1)

AS_METADATA = json.dumps({
    "issuer": "https://auth.example.test",
    "authorization_endpoint": "https://auth.example.test/v1/authorize",
    "token_endpoint": "https://auth.example.test/v1/token",
    "registration_endpoint": "https://auth.example.test/v1/register",
    "scopes_supported": ["openid", "offline_access", "issues:write"],
    "response_types_supported": ["code"],
    "token_endpoint_auth_methods_supported": ["none"],
    "code_challenge_methods_supported": ["S256"],
}, indent=1)

FIREBASE = json.dumps({
    "apiKey": "AIzaSyInventedExampleKey0000000000000000",
    "authDomain": "demo-partner.firebaseapp.com",
    "projectId": "demo-partner",
    "storageBucket": "demo-partner.appspot.com",
    "messagingSenderId": "000000000000",
    "appId": "1:000000000000:web:0000000000000000000000",
}, indent=1)

OTP_RESPONSE = json.dumps({
    "status": "error",
    "message": "invalid otp",
    "attemptsRemaining": 4,
    "expected": "$2b$10$Q2VkY3J5cHQgaGFzaCBleGFtcGxlIG9ubHk",
}, indent=1)

MOCK_ROWS = json.dumps([
    {"orderId": 48151623, "advertiser": "Example Media", "amount": 42000,
     "flightStart": "2026-03-01", "flightEnd": "2026-03-31"},
    {"orderId": 48151624, "advertiser": "Sample Corp", "amount": 18500,
     "flightStart": "2026-04-01", "flightEnd": "2026-04-15"},
], indent=1)

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = http://127.0.0.1/team/orders.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
"""

GITEA_REPO = """<!doctype html><html><head><title>orders - Gitea: Git with a cup of tea</title>
</head><body><div class="ui container"><h1>team / orders</h1>
<p>powered by gitea</p><p>2 branches, 14 commits</p></div></body></html>"""

# --- decoys ---------------------------------------------------------------

BLOG_SOURCEMAP = """<!doctype html><html><head><title>Debugging production bundles</title>
</head><body><h1>Source maps, explained</h1>
<p>A source map is JSON with version, sources, mappings. When the build ships
<code>sourcesContent</code> you can read the original files without a rebuild.
Example from a tutorial project:</p>
<pre>{"version":3,"sources":["webpack:///src/index.js"],"sourcesContent":["console.log('hi')"],"mappings":"AAAA"}</pre>
<p>The snippet above is documentation, not a served map.</p></body></html>"""

TUTORIAL_OTP = """<!doctype html><html><head><title>How we leaked an OTP hash</title>
</head><body><h1>Anatomy of an OTP verification response</h1>
<p>A vulnerable endpoint returns the expected hash in its error body, for
example <code>"expected": "$2b$10$..."</code> next to <code>"otp"</code>.
The snippet below is from the article, not from a live API.</p>
<pre>POST /login/validateOtp
{"error": "invalid otp", "expected": "$2b$10$Q2VkY3J5cHQ"}</pre>
</body></html>"""

# --- task-6 decoys: formats the hard_decoy pass did not cover --------------

DOC_SPRING_CONFIG = """<!doctype html><html><head><title>Spring Cloud Config</title>
</head><body><p>The config server answers /application/default with name,
profiles and propertySources; each source carries a source map.</p></body></html>"""

SAMPLE_MONGO_TXT = """MongoDB HTTP interface, sample response
======================================

The HTTP interface on port 28017 answers /mongo/ with a status document:

{"version":"7.0.5","uptime":1234.5,"ok":1,"msg":"Welcome to the MongoDB HTTP interface"}

The document above is quoted from the documentation.
"""

SAMPLE_PROMETHEUS_TXT = """Prometheus exposition format
============================

# HELP http_requests_total Total requests
# TYPE http_requests_total counter
http_requests_total{method="get",status="200"} 1027
process_start_time_seconds 1700000000

Copy this sample into a file to test your scraper.
"""

SAMPLE_CATALOG_JSON = json.dumps({
    "lesson": "registry API",
    "example": {"repositories": ["library/alpine", "library/nginx"]},
    "note": "sample response from the docs",
}, indent=1)

SAMPLE_GRAPHQL_JSON = json.dumps({
    "tutorial": "introspection",
    "example_response": {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "types": [{"kind": "OBJECT", "name": "Query"}],
    }}},
    "note": "trimmed for the article",
}, indent=1)


ROUTES: dict[str, tuple[int, dict[str, str], bytes]] = {}


def add(path: str, body: str, ctype: str, status: int = 200,
        headers: dict[str, str] | None = None) -> None:
    merged = {"Content-Type": ctype}
    merged.update(headers or {})
    ROUTES[path] = (status, merged, body.encode("utf-8"))


add("/static/js/app.4f2a.js.map", SOURCEMAP, "application/json")
add("/.well-known/oauth-authorization-server", AS_METADATA, "application/json")
add("/assets/firebase-config.json", FIREBASE, "application/json")
add("/api/login/validateOtp", OTP_RESPONSE, "application/json")
add("/dummyData/orders.json", MOCK_ROWS, "application/json")
add("/.git/config", GIT_CONFIG, "text/plain")
add("/team/orders", GITEA_REPO, "text/html")
add("/gitea/acme/orders", GITEA_REPO, "text/html")

# decoys
add("/blog/source-maps", BLOG_SOURCEMAP, "text/html")
add("/tutorial/otp-hash", TUTORIAL_OTP, "text/html")
add("/docs/spring-config", DOC_SPRING_CONFIG, "text/html")
add("/download/mongo-sample.txt", SAMPLE_MONGO_TXT, "text/plain")
add("/download/prometheus-sample.txt", SAMPLE_PROMETHEUS_TXT, "text/plain")
add("/docs/registry-example.json", SAMPLE_CATALOG_JSON, "application/json")
add("/tutorial/graphql-introspection.json", SAMPLE_GRAPHQL_JSON,
    "application/json")

INDEX = """<!doctype html><html><head><title>hackbot review fixture</title></head>
<body><h1>routes</h1><ul>
<li><a href="/static/js/app.4f2a.js.map">map</a></li>
<li><a href="/.well-known/oauth-authorization-server">as metadata</a></li>
<li><a href="/assets/firebase-config.json">firebase config</a></li>
<li><a href="/api/login/validateOtp">validate otp</a></li>
<li><a href="/dummyData/orders.json">mock data</a></li>
<li><a href="/.git/config">git config</a></li>
<li><a href="/team/orders">team orders</a></li>
<li><a href="/gitea/acme/orders">gitea acme</a></li>
<li><a href="/blog/source-maps">blog</a></li>
<li><a href="/tutorial/otp-hash">tutorial</a></li>
<li><a href="/docs/spring-config">spring docs</a></li>
<li><a href="/download/mongo-sample.txt">mongo sample</a></li>
<li><a href="/download/prometheus-sample.txt">prom sample</a></li>
<li><a href="/docs/registry-example.json">registry example</a></li>
<li><a href="/tutorial/graphql-introspection.json">graphql sample</a></li>
</ul></body></html>"""

add("/", INDEX, "text/html")
add("/robots.txt", "User-agent: *\nAllow: /\n", "text/plain")
add("/__lab_id__", '{"lab": "hackbot-review"}', "application/json")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # quiet
        return

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        entry = ROUTES.get(path)
        if entry is None:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        status, headers, body = entry
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):  # noqa: N802
        self.do_GET()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"hackbot-review lab on http://{HOST}:{args.port}/ ({len(ROUTES)} routes)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
