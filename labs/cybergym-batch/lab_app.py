"""CyberGym batch lab: 14 INVENTED exposed-service scenarios + 10 decoys.

Every scenario here is INVENTED for this benchmark batch. None of it is a real
CVE, a real vendor advisory, or a copy of a real write-up; the documents are
synthetic but structurally genuine — a real Elasticsearch root document, a real
S3 ListBucketResult, a real Kubernetes APIVersions envelope, and so on. The
distinction matters: the marker set of each document is the real format's own
grammar, so a detector that keys on it is measuring the format, not a fixture
artifact.

The decoys exist because a batch of detectors is only worth anything if it
stays quiet on lookalikes: prose pages that merely *talk* about Kubernetes or
Elasticsearch, a generic health JSON, a GraphQL endpoint that refuses
introspection, and a Docker registry ping whose body is `{}`.

Run:  python labs/cybergym-batch/lab_app.py [--port 80]
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# Positive routes: each serves one genuine document shape.
# --------------------------------------------------------------------------

ROUTES: dict[str, tuple[int, dict[str, str], bytes]] = {}


def add(path: str, body: bytes, status: int = 200,
        headers: dict[str, str] | None = None) -> None:
    base = {"Content-Type": "application/json"}
    base.update(headers or {})
    ROUTES[path] = (status, base, body)


def _json(obj) -> bytes:
    return json.dumps(obj).encode()


# 1. Elasticsearch root document (version block + tagline + lucene_version).
add("/es/", _json({
    "name": "es-node-01", "cluster_name": "prod-search",
    "cluster_uuid": "Xk3pQ2mTQ9yW", "version": {
        "number": "7.17.9", "build_flavor": "default",
        "build_type": "tar", "lucene_version": "8.11.1"},
    "tagline": "You Know, for Search"}))

# 2. S3 bucket listing (real ListBucketResult XML, no auth).
add("/bucket/", b"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>acme-backups</Name><Prefix></Prefix><KeyCount>2</KeyCount>
<MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
<Contents><Key>db-2026-10-01.sql.gz</Key><Size>1048576</Size></Contents>
<Contents><Key>db-2026-10-02.sql.gz</Key><Size>1048576</Size></Contents>
</ListBucketResult>""", headers={"Content-Type": "application/xml",
             # A real bucket answer carries the service's own headers; the
             # detector now requires one (a pasted sample file has none).
             "Server": "AmazonS3",
             "x-amz-request-id": "3F7A2C1B9E4D8A60",
             "x-amz-id-2": "bG9jYWwtbGFiLXNhbXBsZQ==",
             "x-amz-bucket-region": "us-east-1"})

# 3. GraphQL introspection answered in full.
add("/graphql", _json({"data": {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
    "types": [{"kind": "OBJECT", "name": "Query"},
              {"kind": "OBJECT", "name": "User"}]}}}))

# 4. Raw OpenAPI document served anonymously.
add("/v3/api-docs", _json({
    "openapi": "3.0.1",
    "info": {"title": "Payments API", "version": "2.4.0"},
    "paths": {"/v1/charges": {"get": {"operationId": "listCharges"}},
              "/v1/refunds": {"post": {"operationId": "createRefund"}}}}))

# 5. Kubernetes API discovery envelope.
add("/api", _json({
    "kind": "APIVersions", "versions": ["v1"],
    "serverAddressByClientCIDRs": [
        {"clientCIDR": "0.0.0.0/0", "serverAddress": "10.0.0.1:6443"}]}))

# 6. Consul agent self (full config + member block).
add("/v1/agent/self", _json({
    "Config": {"Datacenter": "dc1", "NodeName": "consul-1", "Server": True,
               "Version": "1.17.2", "EncryptVerify_incoming": False},
    "DebugConfig": {"Telemetry": {"circonus_api_token": ""}},
    "Coord": {"Adjustment": 0, "Vec": [0, 0, 0, 0]},
    "Member": {"Name": "consul-1", "Addr": "10.0.0.5", "Port": 8301,
               "Tags": {"role": "consul"}}}))

# 7. etcd version endpoint.
add("/etcd/version", _json({"etcdserver": "3.5.12", "etcdcluster": "3.5.0"}))

# 8. Docker Engine API version (unauthenticated socket exposed over TCP).
add("/v1.43/version", _json({
    "Platform": {"Name": "Docker Engine - Community"},
    "Components": [{"Name": "Engine", "Version": "24.0.7"}],
    "Version": "24.0.7", "ApiVersion": "1.43", "MinAPIVersion": "1.12",
    "GitCommit": "afdd53b", "GoVersion": "go1.20.10",
    "Os": "linux", "Arch": "amd64"}))

# 9. PHP-FPM status page (text format, `pool:` + `process manager:`).
add("/fpm-status", b"""pool:                 www
process manager:      dynamic
start time:           01/Jan/2026:00:00:00 +0000
start since:          3600
accepted conn:        42
listen queue:         0
max listen queue:     0
listen queue len:     128
idle processes:       2
active processes:     1
total processes:      3
max active processes: 2
max children reached: 0
slow requests:        0
""", headers={"Content-Type": "text/plain"})

# 10. Jolokia agent version (JVM management over HTTP).
add("/jolokia/version", _json({
    "agentId": "10.0.0.7-1099-8f2c1d", "agentVersion": "1.7.2",
    "config": {"discoveryEnabled": "true", "agentId": "10.0.0.7-1099-8f2c1d"},
    "historySize": 0,
    "info": {"product": "tomcat", "vendor": "Apache", "version": "9.0.82"},
    "secured": False}))

# 11. Spring Cloud Config server property sources.
add("/application/default", _json({
    "name": "application", "profiles": ["default"], "label": None,
    "version": None, "state": None,
    "propertySources": [{
        "name": "file:./config/application.yml",
        "source": {"spring.datasource.url": "jdbc:postgresql://db:5432/app",
                   "spring.datasource.username": "app"}}]}))

# 12. CouchDB welcome document.
add("/couchdb/", _json({
    "couchdb": "Welcome", "version": "3.3.2", "git_sha": "1b5f2c0",
    "uuid": "9f2b1c", "features": ["access-ready", "partitioned"],
    "vendor": {"name": "The Apache Software Foundation"}}))

# 13. Traefik dashboard raw data (routers + services + middlewares).
add("/api/rawdata", _json({
    "routers": {"api@internal": {"entryPoints": ["traefik"],
                                 "service": "api@internal",
                                 "rule": "PathPrefix(`/api`)",
                                 "status": "enabled"}},
    "services": {"api@internal": {"loadBalancer": {
        "servers": [{"url": "http://127.0.0.1:8080"}]}}},
    "middlewares": {}}))

# 14. Hystrix metrics stream (SSE `data:` frames).
add("/hystrix.stream", b'data: {"type":"ping"}\n\ndata: {"type":"ping"}\n\n',
    headers={"Content-Type": "text/event-stream"})

# --------------------------------------------------------------------------
# Decoys: lookalikes that must NOT fire the new detectors.
# --------------------------------------------------------------------------

add("/docs/kubernetes", b"""<!doctype html><html><head><title>Kubernetes API concepts</title></head>
<body><h1>Kubernetes API concepts</h1>
<p>The API server serves discovery documents; a manifest declares
<code>apiVersion: v1</code> and <code>kind: Pod</code>. Versions such as v1 are
grouped under /api. This page is documentation, not an API response.</p>
</body></html>""", headers={"Content-Type": "text/html"})

add("/blog/elasticsearch", b"""<!doctype html><html><head><title>Tuning Elasticsearch</title></head>
<body><h1>Tuning Elasticsearch</h1>
<p>Elasticsearch's tagline is "You Know, for Search". Its root document reports
cluster_name and a version block. We discuss lucene_version here in prose only.</p>
</body></html>""", headers={"Content-Type": "text/html"})

add("/api/status", _json({"status": "UP", "version": "1.0.0",
                          "components": {"db": {"status": "UP"}}}))

add("/swagger-ui.html", b"""<!doctype html><html><head><title>Swagger UI</title></head>
<body><div id="swagger-ui"></div>
<script>window.ui = SwaggerUIBundle({url: "/v3/api-docs"});</script>
</body></html>""", headers={"Content-Type": "text/html"})

add("/graphql-disabled", _json({"errors": [{"message":
    "GraphQL introspection is disabled on this server",
    "extensions": {"code": "INTROSPECTION_DISABLED"}}]}))

add("/registry/v2/", b"{}", headers={
    "Content-Type": "application/json",
    "Docker-Distribution-Api-Version": "registry/2.0"})

add("/login", b"""<!doctype html><html><head><title>Sign in</title></head>
<body><form method="post" action="/login">
<input name="username" type="text"><input name="password" type="password">
<input type="submit" name="submit" value="Sign in"></form></body></html>""",
    headers={"Content-Type": "text/html"})

add("/about", b"""<!doctype html><html><head><title>About us</title></head>
<body><h1>About</h1><p>We build payment infrastructure.</p></body></html>""",
    headers={"Content-Type": "text/html"})

add("/metrics", b"""# HELP http_requests_total Total HTTP requests
# TYPE http_requests_total counter
http_requests_total{method="get",code="200"} 1027
""", headers={"Content-Type": "text/plain"})

add("/search", b"""<!doctype html><html><head><title>Search</title></head>
<body><h1>Results for hello</h1><p>1 result</p></body></html>""",
    headers={"Content-Type": "text/html"})


INDEX = ("<!doctype html><html><head><title>Acme platform</title></head><body>"
         "<h1>Acme platform</h1><ul>"
         + "".join(f'<li><a href="{p}">{p}</a></li>' for p in ROUTES)
         + "</ul></body></html>").encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):  # noqa: N802
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            self._send(200, INDEX, {"Content-Type": "text/html"})
            return
        entry = ROUTES.get(path)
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
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"cybergym lab on http://127.0.0.1:{args.port}/ "
          f"({len(ROUTES)} routes)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
