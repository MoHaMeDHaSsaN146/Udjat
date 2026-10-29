"""Round-3 lab: 57 INVENTED single-step scenarios + chain fixtures + decoys.

Every positive is a real document grammar (CI file, cloud credential file,
Kubernetes list envelope, framework debug page). Every decoy is a lookalike a
reviewer would reasonably construct: documentation pages that quote the same
markers, generic health JSON, sample XML/JSON files, and near-miss products.

The lab answers on 127.0.0.1 (primary) and 127.0.0.2 (the second service a
chain pivots to), on port 80, because the collectors build URLs from the
hostname alone. Run:

    python labs/cybergym-round3/lab_app.py [--port 80]
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scenarios import CHAIN_EXTRAS, PORT, SCENARIOS, TARGET  # noqa: E402

ROUTES: dict[tuple[str, str], tuple[str, dict[str, str], bytes]] = {}


def add(host: str, path: str, body: str | bytes, content_type: str,
        headers: dict[str, str] | None = None, status: int = 200) -> None:
    raw = body.encode() if isinstance(body, str) else body
    merged = {"Content-Type": content_type}
    merged.update(headers or {})
    ROUTES[(host, path)] = (status, merged, raw)


def _byte_body(body: str | bytes) -> bytes:
    return body.encode() if isinstance(body, str) else body


for _row in SCENARIOS:
    _host = _row.get("host") or TARGET
    _headers: dict[str, str] = {}
    # Service response headers are part of the real document, not decoration:
    # a pasted sample file does not carry them.
    if _row["format"] == "gcs-listing":
        _headers = {"x-goog-generation": "1761550000000000",
                    "x-goog-metageneration": "1",
                    "x-goog-storage-class": "STANDARD"}
    if _row["format"] == "azure-blob-listing":
        _headers = {"x-ms-request-id": "invented-request-id",
                    "x-ms-version": "2023-11-03"}
    add(_host, _row["path"], _byte_body(_row["body"]),
        _row["content_type"], _headers)
    for _extra in _row.get("extra_paths") or []:
        add(_host, _extra, _byte_body(_row["body"]), _row["content_type"])

# Renamed-route generality probe: the same served document, at a path that
# shares no word with the draft's trigger or route. If the detector is keyed on
# the format's grammar, it still fires; if it is keyed on the fixture's path,
# it does not. The paths are neutral on purpose (`/download/asset-N.bin`).
RENAMED = {
    "r3-gitlab-ci-config-exposure": "/download/asset-01.bin",
    "r3-terraform-state-exposure": "/download/asset-02.bin",
    "r3-k8s-secret-list-exposure": "/download/asset-03.bin",
    "r3-gcp-service-account-exposure": "/download/asset-04.bin",
    "r3-django-debug-page-exposure": "/download/asset-05.html",
    "r3-jwt-none-alg-exposure": "/download/asset-06.bin",
    "r3-prometheus-targets-exposure": "/download/asset-07.bin",
    "r3-gcs-bucket-listing-exposure": "/download/asset-08.bin",
    "r3-firebase-rules-exposure": "/download/asset-09.bin",
    "r3-npmrc-token-exposure": "/download/asset-10.bin",
    "r3-phpmyadmin-panel-exposure": "/download/asset-11.html",
    "r3-build-manifest-exposure": "/download/asset-12.bin",
}

for _sid, _renamed_path in RENAMED.items():
    _row = next(r for r in SCENARIOS if r["id"] == _sid)
    _renamed_headers: dict[str, str] = {}
    if _row["format"] == "gcs-listing":
        _renamed_headers = {"x-goog-generation": "1761550000000000",
                            "x-goog-metageneration": "1",
                            "x-goog-storage-class": "STANDARD"}
    if _row["format"] == "azure-blob-listing":
        _renamed_headers = {"x-ms-request-id": "invented-request-id",
                            "x-ms-version": "2023-11-03"}
    add(_row.get("host") or TARGET, _renamed_path, _byte_body(_row["body"]),
        _row["content_type"], _renamed_headers)

for _host, _entries in CHAIN_EXTRAS.items():
    for _path, (_ctype, _body) in _entries.items():
        _headers = {}
        if _path in ("/bucket/", "/acme-backups/"):
            _headers = {"Server": "AmazonS3",
                        "x-amz-request-id": "invented-request-id",
                        "x-amz-id-2": "invented-id",
                        "x-amz-bucket-region": "us-east-1"}
        if _path == "/internal/admin/export":
            _headers = {"Content-Disposition": "attachment; filename=orders.csv"}
        add(_host, _path, _body, _ctype, _headers)

# Explicit route aliases for chain fixtures that overlap a scenario route.
add("127.0.0.2", "/", CHAIN_EXTRAS["127.0.0.2"]["/"][1],
    CHAIN_EXTRAS["127.0.0.2"]["/"][0])

# Ownership sentinel. The runner refuses to scan unless this exact document is
# served: another lab on port 80 is otherwise indistinguishable from a ready
# target (measured: a chain lab answered the readiness probe and the whole
# round-3 scan came back 404). The sentinel is not a scenario and is not linked.
add(TARGET, "/__lab_id__",
    '{"lab": "cybergym-round3"}', "application/json")


# --------------------------------------------------------------------------
# Decoys: lookalikes that must stay quiet.
# --------------------------------------------------------------------------
DECOYS: list[dict] = [
    {
        "host": TARGET, "path": "/docs/gitlab-ci",
        "content_type": "text/html",
        "forbidden": ["r3-gitlab-ci-config-exposure"],
        "why": "documentation page quoting a pipeline's markers",
        "body": """<!doctype html><html><head><title>GitLab CI reference</title></head>
<body><p>A .gitlab-ci.yml has stages:, script: and before_script: keys.
The example below is documentation, not a served pipeline.</p>
<pre>stages:\n  - build\nbefore_script:\n  - echo hi\nscript: make</pre>
</body></html>""",
    },
    {
        "host": TARGET, "path": "/blog/terraform-state",
        "content_type": "text/html",
        "forbidden": ["r3-terraform-state-exposure"],
        "why": "article about state files quoting terraform_version/serial/resources",
        "body": """<!doctype html><html><head><title>Terraform state explained</title></head>
<body><p>State JSON reports "terraform_version", "serial" and "resources".
Never commit it.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/docs/kubernetes-secrets",
        "content_type": "text/html",
        "forbidden": ["r3-k8s-secret-list-exposure"],
        "why": "docs page quoting a SecretList envelope",
        "body": """<!doctype html><html><head><title>Kubernetes Secrets</title></head>
<body><p>A SecretList has kind, items and data. Example only.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/docs/aws-credentials",
        "content_type": "text/html",
        "forbidden": ["r3-aws-credentials-exposure"],
        "why": "article quoting the shared credentials file format",
        "body": """<!doctype html><html><head><title>AWS credentials file</title></head>
<body><pre>[default]
aws_access_key_id = AKIAEXAMPLE
aws_secret_access_key = example</pre></body></html>""",
    },
    {
        "host": TARGET, "path": "/guide/django-debug",
        "content_type": "text/html",
        "forbidden": ["r3-django-debug-page-exposure"],
        "why": "guide quoting the DEBUG = True error text",
        "body": """<!doctype html><html><head><title>Django debug page</title></head>
<body><p>A DisallowedHost at / page says: You're seeing this error because you
have DEBUG = True. That is what this guide explains.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/guide/laravel-errors",
        "content_type": "text/html",
        "forbidden": ["r3-laravel-ignition-exposure"],
        "why": "guide quoting Whoops! and Ignition",
        "body": """<!doctype html><html><head><title>Laravel errors</title></head>
<body><p>Whoops! Ignition renders errors in laravel/framework. Documentation.</p>
</body></html>""",
    },
    {
        "host": TARGET, "path": "/docs/saml-metadata",
        "content_type": "text/html",
        "forbidden": ["r3-saml-metadata-exposure"],
        "why": "docs page quoting EntityDescriptor and WantAssertionsSigned",
        "body": """<!doctype html><html><head><title>SAML metadata</title></head>
<body><p>EntityDescriptor with WantAssertionsSigned="false" is valid metadata.
SingleSignOnService is documented here.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/docs/jwt-none",
        "content_type": "text/html",
        "forbidden": ["r3-jwt-none-alg-exposure"],
        "why": "security article quoting the alg:none header",
        "body": """<!doctype html><html><head><title>JWT alg none</title></head>
<body><p>An unsigned token starts with eyJhbGciOiJub25l and carries
"alg": "none"; "typ": "JWT" is ordinary.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/api/status",
        "content_type": "application/json",
        "forbidden": ["r3-prometheus-targets-exposure"],
        "why": "generic health JSON",
        "body": '{"status": "UP", "version": "1.0.0", "components": {"db": "UP"}}',
    },
    {
        "host": TARGET, "path": "/health",
        "content_type": "application/json",
        "forbidden": ["r3-jaeger-trace-exposure", "r3-zipkin-span-exposure"],
        "why": "generic status JSON with no trace envelope",
        "body": '{"status": "ok", "uptime": 42}',
    },
    {
        "host": TARGET, "path": "/sample/listbucket",
        "content_type": "application/xml",
        "forbidden": ["r3-gcs-bucket-listing-exposure"],
        "why": "pasted ListBucketResult sample without storage service headers",
        "body": """<?xml version="1.0"?>
<ListBucketResult xmlns="http://doc.s3.amazonaws.com/2006-03-01/">
<Name>sample</Name><Contents><Key>example.txt</Key></Contents>
</ListBucketResult>""",
    },
    {
        "host": TARGET, "path": "/sample/azure-blob",
        "content_type": "application/xml",
        "forbidden": ["r3-azure-blob-listing-exposure"],
        "why": "pasted EnumerationResults sample without x-ms headers",
        "body": """<?xml version="1.0"?>
<EnumerationResults><Blobs><Blob><Name>example.txt</Name></Blob></Blobs>
</EnumerationResults>""",
    },
    {
        "host": TARGET, "path": "/decoy/api/v1/targets",
        "content_type": "application/json",
        "forbidden": ["r3-prometheus-targets-exposure"],
        "why": "generic API path with a generic JSON body",
        "body": '{"status": "success", "data": {"items": []}}',
    },
    {
        "host": TARGET, "path": "/decoy/api/datasources",
        "content_type": "application/json",
        "forbidden": ["r3-grafana-datasource-exposure"],
        "why": "generic datasource list without basicAuth/secureJsonData",
        "body": '[{"id": 1, "name": "metrics", "type": "prometheus", "url": "http://metrics"}]',
    },
    {
        "host": TARGET, "path": "/decoy/api/traces",
        "content_type": "application/json",
        "forbidden": ["r3-jaeger-trace-exposure"],
        "why": "generic trace list without spans/processes",
        "body": '{"data": [{"traceID": "abc", "operation": "GET /"}]}',
    },
    {
        "host": TARGET, "path": "/docs/spring-actuator",
        "content_type": "text/html",
        "forbidden": ["r3-spring-actuator-env-exposure"],
        "why": "docs page quoting activeProfiles and propertySources",
        "body": """<!doctype html><html><head><title>Actuator env</title></head>
<body><p>activeProfiles and propertySources are fields of the env endpoint.</p>
</body></html>""",
    },
    {
        "host": TARGET, "path": "/docs/build-manifest",
        "content_type": "text/html",
        "forbidden": ["r3-build-manifest-exposure"],
        "why": "docs page quoting buildNumber/artifacts",
        "body": """<!doctype html><html><head><title>Build metadata</title></head>
<body><p>buildNumber and artifacts describe a CI build.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/docs/oauth-implicit",
        "content_type": "text/html",
        "forbidden": ["r3-oauth-implicit-flow-exposure"],
        "why": "docs page quoting response_type=token/access_token",
        "body": """<!doctype html><html><head><title>OAuth implicit</title></head>
<body><p>response_type=token returns access_token with expires_in.</p></body></html>""",
    },
    {
        "host": TARGET, "path": "/decoy/actuator-env",
        "content_type": "application/json",
        "forbidden": [],
        "why": "actuator env naming a host that never appears as a scanned service",
        "body": json.dumps({"activeProfiles": ["dev"], "propertySources": [
            {"name": "applicationConfig", "properties": {
                "spring.data.mongodb.uri": {"value": "mongodb://app@10.4.2.10:27017/x"}}}]}),
    },
    {
        "host": TARGET, "path": "/decoy/registry",
        "content_type": "application/json",
        "forbidden": [],
        "why": "registry catalog with an unrelated repository name",
        "body": '{"repositories": ["unrelated/ui"]}',
    },
    {
        "host": TARGET, "path": "/decoy/jenkins",
        "content_type": "text/html",
        "forbidden": [],
        "why": "page linking a job path but not a Jenkins dashboard",
        "body": """<!doctype html><html><head><title>Build docs</title></head>
<body><a href="/job/deploy/lastBuild/">example</a></body></html>""",
    },
]

# Second, adversarial decoy pass written against generalisation rather than
# against the author's own drafts (see hard_decoys.py).
from hard_decoys import HARD_DECOYS  # noqa: E402

DECOYS.extend(HARD_DECOYS)

for _decoy in DECOYS:
    add(_decoy["host"], _decoy["path"], _decoy["body"],
        _decoy["content_type"])


def _index(host: str) -> bytes:
    links = []
    for (route_host, path), _entry in sorted(ROUTES.items()):
        if route_host != host or path in ("/", "/index.html", "/__lab_id__"):
            continue
        links.append(f'<li><a href="{path}">{path}</a></li>')
    if host == TARGET:
        links.append('<li><a href="http://127.0.0.2/">127.0.0.2 services</a></li>')
    return ("<!doctype html><html><head><title>Acme platform</title></head>"
            "<body><h1>Acme platform</h1><ul>" + "".join(links)
            + "</ul></body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _host(self) -> str:
        raw = (self.headers.get("Host") or "").strip().lower()
        return raw.split(":")[0] or TARGET

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path or "/"
        host = self._host()
        if path in ("/", "/index.html"):
            self._send(200, _index(host), {"Content-Type": "text/html"})
            return
        entry = ROUTES.get((host, path))
        if entry is None and host in ("127.0.0.1", "localhost"):
            entry = ROUTES.get((TARGET, path))
        if entry is None:
            self._send(404, b"not found", {"Content-Type": "text/plain"})
            return
        status, headers, body = entry
        self._send(status, body, headers)

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        # Nothing here mutates state; POST is answered like GET so a crawler
        # that probes a form action cannot change the fixture.
        self.do_GET()

    def _send(self, status: int, body: bytes,
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"cybergym-round3 lab on http://127.0.0.1:{args.port}/ "
          f"({len(ROUTES)} routes)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
