"""Chain lab: four loopback "hosts", each a small service, with real pivots.

WHY FOUR HOSTS
--------------
A chain is a *data dependency between hosts*, so a single-process lab cannot
express one: the second hop must be a different hostname in the findings table,
or the link would be a tautology. Four services therefore listen on 127.0.0.1
through 127.0.0.4 (the whole 127/8 block is loopback on Linux and Windows), and
the scan runs once per host into the same project. That mirrors how a real
engagement accumulates: the edge app is scanned first, the internal names it
leaks are scanned when the operator is authorised for them.

Every scenario is INVENTED for this benchmark round. The documents are
synthetic but structurally genuine — a real Spring Cloud Config envelope, a real
Jenkins dashboard title, a real `JAVA PROFILE 1.0.2` magic, a real Docker
registry catalog — so a detector that fires is keying on the format's own
grammar, not on a fixture artefact.

The decoys are as important as the positives. Each one breaks exactly one link
in exactly one chain: a disclosed host that was never scanned, a disclosure that
names the host it is already on, a route one character off, an HTML tutorial
quoting a connection string, and a `.env` with credentials but no host.

Run:  python labs/cybergym-chains/lab_app.py [--port 80]
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

JSON = {"Content-Type": "application/json"}
TEXT = {"Content-Type": "text/plain; charset=utf-8"}
HTML = {"Content-Type": "text/html; charset=utf-8"}
BIN = {"Content-Type": "application/octet-stream"}


def page(title: str, links: list[str], extra: str = "") -> bytes:
    items = "".join(f'<li><a href="{href}">{href}</a></li>' for href in links)
    return (f"<!doctype html><html><head><title>{title}</title></head><body>"
            f"<h1>{title}</h1><ul>{items}</ul>{extra}</body></html>").encode()


# ---------------------------------------------------------------------------
# 127.0.0.1 — public storefront (Django + Spring Cloud Config behind it)
# ---------------------------------------------------------------------------
EDGE: dict[str, tuple[int, dict, bytes]] = {}

EDGE["/"] = (200, HTML, page("Acme Storefront", [
    "/api/orders/1", "/status", "/v3/api-docs", "/actuator",
    "/config/application/default", "/phpmyadmin/config.inc.php",
    "/.env", "/.git/config", "/blog/mongo-setup",
    "/config/application/default-old", "/config/self/default",
    "/backup/.env.old",
    "/config/application/default-subnet",
    "/config/application/default-hostname",
]))

EDGE["/api/orders/1"] = (500, HTML, b"""<!doctype html><html><body>
<h1>ImproperlyConfigured at /api/orders/1</h1>
<pre>Traceback (most recent call last):
  File "/srv/app/orders/views.py", line 42, in get
    order = Order.objects.get(pk=pk)
  File "/srv/app/config/settings.py", line 118, in __getitem__
    return getattr(self._wrapped, key)
django.core.exceptions.ImproperlyConfigured: Requested setting DATABASES, but
settings are not configured. You must either define the environment variable
DJANGO_SETTINGS_MODULE or call settings.configure() before accessing settings.
</pre></body></html>""")

EDGE["/status"] = (200, JSON, json.dumps({
    "service": "orders-api", "build": "2.4.1", "region": "eu-west-1",
    "admin_panel_url": "http://127.0.0.3:8080/jenkins/",
    "upstream_host": "127.0.0.4",
}).encode())

EDGE["/v3/api-docs"] = (200, JSON, json.dumps({
    "openapi": "3.0.1",
    "info": {"title": "Orders API", "version": "2.4.1"},
    "servers": [{"url": "http://127.0.0.3:8080"}],
    "paths": {
        "/orders/{id}": {"get": {"summary": "Read one order"}},
        "/orders": {"post": {"summary": "Create"}},
        "/internal/admin/export": {"get": {"summary": "Bulk export"}},
    },
}).encode())

EDGE["/actuator"] = (200, JSON, json.dumps({"_links": {
    "self": {"href": "http://127.0.0.1/actuator", "templated": False},
    "health": {"href": "http://127.0.0.1/actuator/health", "templated": False},
    "env": {"href": "http://127.0.0.1/actuator/env", "templated": False},
    "heapdump": {"href": "http://127.0.0.1/actuator/heapdump",
                 "templated": False},
}}).encode())

EDGE["/actuator/heapdump"] = (200, BIN, b"JAVA PROFILE 1.0.2\x00" + b"\x00" * 96)

EDGE["/actuator/env"] = (200, JSON, json.dumps({
    "activeProfiles": ["prod"], "propertySources": [{
        "name": "applicationConfig: [classpath:/application.properties]",
        "properties": {"spring.data.mongodb.uri": {
            "value": "mongodb://orders_app:S3cret@127.0.0.2:27017/orders"}},
    }],
}).encode())

EDGE["/config/application/default"] = (200, JSON, json.dumps({
    "name": "orders", "profiles": ["default"], "label": None,
    "version": "a1b2c3d4", "state": None,
    "propertySources": [{
        "name": "file:/srv/config/application.yml",
        "source": {
            "server.port": "8080",
            "spring.data.mongodb.uri":
                "mongodb://orders_app:S3cret@127.0.0.2:27017/orders",
        }}],
}).encode())

EDGE["/.env"] = (200, TEXT, b"""APP_ENV=production
DEBUG=false
DATABASE_URL=postgres://orders_app:S3cret@127.0.0.2:5432/orders
S3_ENDPOINT=http://127.0.0.2:9000
S3_BUCKET=acme-backups
SMTP_HOST=127.0.0.4
SMTP_PORT=1025
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
""")

EDGE["/.git/config"] = (200, TEXT, b"""[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = http://127.0.0.3:3000/acme/orders.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
""")

EDGE["/phpmyadmin/config.inc.php"] = (200, TEXT, b"""<?php
$cfg['Servers'][$i]['auth_type'] = 'config';
$cfg['Servers'][$i]['host'] = '127.0.0.2:3306';
$cfg['Servers'][$i]['user'] = 'root';
$cfg['Servers'][$i]['password'] = '';
$cfg['Servers'][$i]['AllowNoPassword'] = true;
""")

# --- decoys on the edge ---------------------------------------------------
# D1: discloses a host that is never scanned -> the link cannot verify.
EDGE["/config/application/default-old"] = (200, JSON, json.dumps({
    "name": "orders-old", "profiles": ["default"], "label": "legacy",
    "propertySources": [{"name": "file:/srv/config/legacy.yml",
                         "source": {"spring.data.mongodb.uri":
                                    "mongodb://old:S3cret@127.0.0.9:27017/orders"}}],
}).encode())
# D3: discloses the host it is already on -> a self-link proves nothing.
EDGE["/config/self/default"] = (200, JSON, json.dumps({
    "name": "orders", "profiles": ["default"], "label": "self",
    "propertySources": [{"name": "file:/srv/config/self.yml",
                         "source": {"spring.data.mongodb.uri":
                                    "mongodb://app:S3cret@127.0.0.1:27017/orders"}}],
}).encode())
# D5: HTML prose quoting the connection string -> no hint (not a machine body).
EDGE["/blog/mongo-setup"] = (200, HTML, page("How we wired MongoDB", [], (
    "<p>Our app connects with "
    "<code>mongodb://orders_app:S3cret@127.0.0.2:27017/orders</code> and the "
    "driver retries on failure.</p>")))
# D6: a .env with credentials but no host -> a cred key alone is not a pivot.
EDGE["/backup/.env.old"] = (200, TEXT, b"""AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION=eu-west-1
""")

# Decoy N2 (2026-10-28): the disclosed value is a SUPERSTRING of the host that
# really serves the database. `127.0.0.20` starts with `127.0.0.2`, so any
# prefix-style comparison (`startswith`, `in`) binds this leak to the mongo
# host and the chain fires on a host the document never named. Only exact
# equality is correct here. The route itself matches the chain's step-1 pattern
# (`application/default`), so step 1 binds and the link is what gets tested.
EDGE["/config/application/default-subnet"] = (200, JSON, json.dumps({
    "name": "orders-subnet", "profiles": ["default"], "label": "subnet",
    "propertySources": [{"name": "file:/srv/config/subnet.yml",
                         "source": {"spring.data.mongodb.uri":
                                    "mongodb://subnet_rw:L8wq2p@127.0.0.20:27017/orders"}}],
}).encode())

# Decoy N3 (2026-10-28): the disclosure names a HOSTNAME while the service is
# only ever observed by IP. `mongo.internal` is not the mongo host's address;
# the correlator does no DNS resolution, so this must not link. This is the
# mirror of the host_fqdn case: a short name may extend to a domain, but a
# domain may not collapse to an address.
EDGE["/config/application/default-hostname"] = (200, JSON, json.dumps({
    "name": "orders-dns", "profiles": ["default"], "label": "dns",
    "propertySources": [{"name": "file:/srv/config/dns.yml",
                         "source": {"spring.data.mongodb.uri":
                                    "mongodb://dns_ro:R4tq9z@mongo.internal:27017/orders"}}],
}).encode())

# ---------------------------------------------------------------------------
# 127.0.0.2 — data services (mongo, registry, k8s, phpmyadmin, object store)
# ---------------------------------------------------------------------------
DATA: dict[str, tuple[int, dict, bytes]] = {}

DATA["/"] = (200, HTML, page("data-services", [
    "/mongo/", "/v2/_catalog", "/api/v1/namespaces/default/services",
    "/phpmyadmin/", "/acme-backups/", "/mailhog/", "/couchdb/",
]))

DATA["/mongo/"] = (200, TEXT, b"""It looks like you are trying to access
MongoDB over HTTP on the native driver port.
""")

# Decoy N1 (2026-10-28): a SECOND, unrelated database console on the same host
# as /mongo/. Two topically-similar services behind one address is the case a
# host-identity link cannot distinguish on its own: if a chain binds "the
# database on this host" it must bind the one the disclosure names the product
# for, not merely the first database console it finds here.
DATA["/couchdb/"] = (200, JSON, json.dumps({
    "couchdb": "Welcome", "version": "3.3.2",
    "vendor": {"name": "The Apache Software Foundation"},
    "features": ["access-ready", "partitioned", "pluggable-storage-engines"],
}).encode())

DATA["/v2/_catalog"] = (200, JSON,
                        b'{"repositories":["acme/orders","acme/billing","acme/etl"]}')

DATA["/api/v1/namespaces/default/services"] = (200, JSON, json.dumps({
    "kind": "ServiceList", "apiVersion": "v1",
    "items": [{
        "metadata": {"name": "billing-admin", "namespace": "default"},
        "spec": {"clusterIP": "127.0.0.4", "ports": [{"port": 80}]},
    }],
}).encode())

DATA["/phpmyadmin/"] = (200, HTML, b"""<!doctype html><html><head>
<title>phpMyAdmin</title></head><body>
<div id="pma_navigation"><a href="/phpmyadmin/index.php">Server: 127.0.0.2</a></div>
<div id="pma_console">Logged in as root@localhost</div>
<p>phpMyAdmin 5.2.1 - MySQL 8.0.34</p>
</body></html>""")

DATA["/acme-backups/"] = (200, {"Content-Type": "application/xml",
                                "Server": "MinIO",
                                "x-amz-request-id": "3F7A2C1B9E4D8A61",
                                "x-amz-id-2": "bGFiLW9iamVjdC1zdG9yZQ==",
                                "x-amz-bucket-region": "eu-west-1"},
                          b"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>acme-backups</Name><Prefix></Prefix><KeyCount>2</KeyCount>
<MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>
<Contents><Key>db-2026-10-01.sql.gz</Key><Size>1048576</Size></Contents>
<Contents><Key>db-2026-10-02.sql.gz</Key><Size>1048576</Size></Contents>
</ListBucketResult>""")

# Decoy: a MailHog on the WRONG host. The .env discloses 127.0.0.4 for SMTP,
# so a chain that fires here would be matching "a mail UI exists somewhere".
DATA["/mailhog/"] = (200, HTML, b"""<!doctype html><html><head>
<title>MailHog</title></head><body><div id="app"></div>
<script>fetch("/api/v2/messages")</script></body></html>""")

# ---------------------------------------------------------------------------
# 127.0.0.3 — admin & CI (gitea, jenkins, export, traefik, mongo decoy)
# ---------------------------------------------------------------------------
ADMIN: dict[str, tuple[int, dict, bytes]] = {}

ADMIN["/"] = (200, HTML, page("admin-ci", [
    "/gitea/acme/orders", "/jenkins/", "/internal/admin/export",
    "/artifacts/build-info.json", "/traefik/api/rawdata", "/mongo/",
]))

ADMIN["/gitea/acme/orders"] = (200, HTML, b"""<!doctype html><html><head>
<title>acme/orders - Gitea: Git with a cup of tea</title></head><body>
<div class="repository">acme/orders</div>
<footer>Powered by Gitea</footer></body></html>""")

ADMIN["/jenkins/"] = (200, dict(HTML, **{"X-Jenkins": "2.426.1"}), b"""<!doctype html>
<html><head><title>Dashboard [Jenkins]</title></head><body>
<h1>Welcome to Jenkins</h1><a href="/jenkins/manage">Manage Jenkins</a>
</body></html>""")

ADMIN["/internal/admin/export"] = (200, {
    "Content-Type": "text/csv; charset=utf-8",
    "Content-Disposition": 'attachment; filename="users-2026-10-27.csv"',
    "X-Total-Count": "48211",
}, b"user_id,email,role,created_at\n1,a@example.test,admin,2025-01-04\n"
   b"2,b@example.test,user,2025-01-04\n")

ADMIN["/artifacts/build-info.json"] = (200, JSON, json.dumps({
    "buildNumber": 4211, "result": "SUCCESS",
    "artifacts": [{"fileName": "orders-2.4.1.jar"}],
    "registry": "http://127.0.0.2:5000",
    "ci_job_token": "glpat-xxxxxxxxxxxxxxxxxxxx",
}).encode())

ADMIN["/traefik/api/rawdata"] = (200, JSON, json.dumps({
    "routers": {"orders": {"rule": "Host(`orders.test`)",
                           "service": "orders-svc"}},
    "middlewares": {"strip": {"stripPrefix": {"prefixes": ["/api"]}}},
    "services": {"orders-svc": {"loadBalancer": {
        "servers": [{"url": "http://127.0.0.4:9000"}]}}},
}).encode())

# Decoy D2: the same mongo banner on a host nothing discloses for mongo.
ADMIN["/mongo/"] = (200, TEXT, b"""It looks like you are trying to access
MongoDB over HTTP on the native driver port.
""")

# ---------------------------------------------------------------------------
# 127.0.0.4 — dev tools (mailhog, served settings, portainer, k8s dashboard)
# ---------------------------------------------------------------------------
DEV: dict[str, tuple[int, dict, bytes]] = {}

DEV["/"] = (200, HTML, page("dev-tools", [
    "/mailhog/", "/config/settings.py", "/portainer/", "/kubernetes/",
    "/internal/deploy-v2", "/backups/",
]))

DEV["/mailhog/"] = (200, HTML, b"""<!doctype html><html><head>
<title>MailHog</title></head><body><div id="app"></div>
<script>fetch("/api/v2/messages")</script></body></html>""")

DEV["/config/settings.py"] = (200, TEXT, b"""import os
SECRET_KEY = "django-insecure-4h2k9s0d8f7g6h5j4k3l2"
DEBUG = True
ALLOWED_HOSTS = ["*"]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "orders",
        "USER": "orders_app",
        "PASSWORD": os.environ.get("DB_PASSWORD", ""),
        "HOST": "127.0.0.2",
    }
}
INSTALLED_APPS = ["django.contrib.admin", "orders"]
""")

DEV["/portainer/"] = (200, HTML, b"""<!doctype html><html><head>
<title>Portainer</title></head><body><div id="app"></div>
<script src="/portainer/js/app.js"></script></body></html>""")

DEV["/kubernetes/"] = (200, HTML, b"""<!doctype html><html><head>
<title>Kubernetes Dashboard</title></head><body>
<kd-root></kd-root><script src="/kubernetes/static/main.js"></script>
</body></html>""")

# Decoy D4: a route one character off the one the OpenAPI spec names.
DEV["/internal/deploy-v2"] = (200, HTML, page("deploy", [], "<p>v2 only</p>"))

DEV["/backups/"] = (200, HTML, b"""<!doctype html><html><head>
<title>Index of /backups</title></head><body><h1>Index of /backups</h1>
<pre><a href="../">../</a>
<a href="db-2026-10-01.sql.gz">db-2026-10-01.sql.gz</a>
<a href="db-2026-10-02.sql.gz">db-2026-10-02.sql.gz</a></pre>
</body></html>""")

HOSTS = {
    "127.0.0.1": EDGE,
    "127.0.0.2": DATA,
    "127.0.0.3": ADMIN,
    "127.0.0.4": DEV,
}


def _handler_for(routes: dict[str, tuple[int, dict, bytes]]):
    class Handler(BaseHTTPRequestHandler):
        server_version = "nginx/1.24.0"

        def do_GET(self):  # noqa: N802 (stdlib naming)
            path = self.path.split("?")[0]
            entry = routes.get(path)
            if entry is None:
                self.send_response(404)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>404 Not Found</body></html>")
                return
            status, headers, body = entry
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # keep the lab quiet
            return

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=80)
    args = ap.parse_args()
    servers = []
    for ip, routes in HOSTS.items():
        server = ThreadingHTTPServer((ip, args.port), _handler_for(routes))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        print(f"lab: http://{ip}:{args.port}/ ({len(routes)} routes)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for server in servers:
            server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
