"""Emit the chain-hop drafts from ONE auditable table.

Every entry is an INVENTED scenario for this benchmark round: the product and
the exposure class are real, the instance is not taken from any write-up, CVE
or advisory, and `source` says so in every file. Nothing here is auto-run
(`auto_try: false`), everything is `tier: draft`.

Each draft keys on a STRONG body format added in the same round, so the
detection claim is "the served document is this product's own page", not "the
URL contained the word". That is what makes the second hop of a chain
trustworthy: if the format is wrong, the chain is wrong.

Run: python labs/cybergym-chains/make_drafts.py --write
"""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DRAFTS = ROOT / "playbooks_drafts"

SOURCE = ("synthetic: cybergym-chains 2026-10-27 (INVENTED scenario — not a CVE, "
          "not a write-up, no real report)")
PROVENANCE = ("INVENTED for the chain-correlation batch. The product page shape "
              "is the real product's own grammar; the deployment, host and data "
              "are fabricated. Draft: never auto-run, never executed by the "
              "chain engine (chains are correlation only).")

DRAFTS_TABLE = [
    {
        "id": "mongo-http-interface-exposed",
        "category": "CONFIG",
        "severity": "high",
        "indicator": ("http://example.test:28017/ — mongod started with the HTTP "
                      "interface enabled, answering the native-port refusal page"),
        "technique": ("A mongod started with `--rest`/`httpinterface` answers plain "
                      "HTTP on the driver port with its own refusal text. That "
                      "text is proof the port speaks the daemon's protocol, not "
                      "that a reverse proxy is in front of it."),
        "steps": [
            "Send one GET to the operator-supplied port root, without following redirects.",
            "Confirm only when the body is the daemon's own refusal: it names the "
            "native driver port and says the request was HTTP.",
            "Report the port and the fact of the answer. Do not send a driver "
            "handshake, do not list databases, do not authenticate.",
            "HTTP 401/403 means the interface is gated: the gate holds. A generic "
            "JSON error or an HTML landing page is not this class.",
        ],
        "keywords": ["mongodb", "native", "driver"],
    },
    {
        "id": "mailhog-web-ui-exposed",
        "category": "CONFIG",
        "severity": "high",
        "indicator": ("http://example.test:8025/ — MailHog development mail UI "
                      "reachable without authentication"),
        "technique": ("MailHog ships an unauthenticated web UI that lists every "
                      "message the relay accepted, including password-reset links "
                      "and one-time codes. Reaching the UI is the finding."),
        "steps": [
            "Send one GET to the UI root.",
            "Confirm only when the page is the product's own UI (its title and its "
            "message API are both present).",
            "Report reachability only. Do not open a message, do not read a body, "
            "do not call the message API.",
            "A login form, a 401, or a proxy error page is not this class.",
        ],
        "keywords": ["mailhog", "messages"],
    },
    {
        "id": "gitea-instance-public",
        "category": "INFO",
        "severity": "medium",
        "indicator": ("http://example.test:3000/acme/orders — Gitea repository "
                      "browsable by an anonymous visitor"),
        "technique": ("An internal Gitea instance exposed to the internet (or to a "
                      "segment it should not serve) lets an anonymous visitor read "
                      "source, commit metadata and sometimes CI configuration."),
        "steps": [
            "Send one GET to the repository page.",
            "Confirm only when the response is the product's own page (its footer "
            "credit is present) and the repository view rendered without a login.",
            "Report the repository path and visibility only. Do not clone, do not "
            "read raw files, do not enumerate other repositories.",
            "A sign-in page, a 404, or a generic git HTTP error is not this class.",
        ],
        "keywords": ["gitea", "repository"],
    },
    {
        "id": "phpmyadmin-no-auth-dashboard",
        "category": "AUTHN",
        "severity": "critical",
        "indicator": ("http://example.test/phpmyadmin/ — phpMyAdmin opened straight "
                      "into a logged-in server view"),
        "technique": ("With `auth_type = config` and an empty password, phpMyAdmin "
                      "renders the server view without a login step. The dashboard "
                      "itself is the proof of unauthenticated database access."),
        "steps": [
            "Send one GET to the panel root.",
            "Confirm only when the response is the panel's own navigation frame and "
            "the page reports an active server session rather than a login form.",
            "Report the panel path and the server banner only. Do not run a query, "
            "do not list databases, do not open a table.",
            "A login form, a 401, or a 'cannot connect' page is not this class.",
        ],
        "keywords": ["phpmyadmin", "pma"],
    },
    {
        "id": "kubernetes-dashboard-anonymous-access",
        "category": "AUTHN",
        "severity": "critical",
        "indicator": ("http://example.test/kubernetes/ — Kubernetes Dashboard "
                      "served without a token or login step"),
        "technique": ("A dashboard deployed with `--enable-skip-login` (or behind an "
                      "unauthenticated ingress) renders its shell to anyone. The "
                      "shell alone proves the console is reachable."),
        "steps": [
            "Send one GET to the dashboard root.",
            "Confirm only when the response is the product's own shell page, not a "
            "login or token prompt.",
            "Report reachability only. Do not request a token, do not list "
            "workloads, do not call the API server.",
            "A token prompt or a 403 is a gated console: the gate holds.",
        ],
        "keywords": ["kubernetes", "dashboard"],
    },
    {
        "id": "portainer-console-exposed",
        "category": "AUTHN",
        "severity": "high",
        "indicator": ("http://example.test/portainer/ — Portainer container console "
                      "reachable anonymously"),
        "technique": ("Portainer is a container management console. When it is "
                      "exposed without authentication (or during its uninitialised "
                      "setup window) an anonymous visitor reaches the admin surface."),
        "steps": [
            "Send one GET to the console root.",
            "Confirm only when the response is the product's own shell page.",
            "Report reachability only. Do not create the initial admin account — "
            "that would take the deployment over.",
            "A login page is the normal state; only an unauthenticated shell is "
            "this class.",
        ],
        "keywords": ["portainer", "containers"],
    },
    {
        "id": "docker-registry-catalog-exposed",
        "category": "CONFIG",
        "severity": "high",
        "indicator": ("http://example.test:5000/v2/_catalog — registry catalog "
                      "answered without authentication"),
        "technique": ("A registry with no auth answers `_catalog` with the list of "
                      "repositories it holds. That list is the inventory an "
                      "attacker needs before pulling images."),
        "steps": [
            "Send one GET to the catalog path.",
            "Confirm only when the response is the catalog document itself (a JSON "
            "object whose only top-level key is the repository list).",
            "Report the repository COUNT and the first few names only. Do not pull "
            "a manifest, do not download a layer.",
            "A 401 with a challenge means auth is enforced: the gate holds.",
        ],
        "keywords": ["repositories", "catalog"],
    },
    {
        "id": "spring-actuator-heapdump-download",
        "category": "CONFIG",
        "severity": "critical",
        "indicator": ("http://example.test/actuator/heapdump — heap dump offered "
                      "for download by an exposed actuator endpoint"),
        "technique": ("`/actuator/heapdump` returns a live JVM heap. A heap carries "
                      "session tokens, database passwords and in-flight request "
                      "bodies. The response's own magic header is the evidence."),
        "steps": [
            "Send one GET to the heapdump path.",
            "Confirm only when the first bytes are the JVM heap-dump magic, which "
            "proves a dump rather than an error page.",
            "Report the endpoint and the dump size only. Do not download the whole "
            "file, do not parse it, do not extract strings.",
            "A 404 or an HTML error page is absence, not this class.",
        ],
        "keywords": ["heapdump", "actuator"],
    },
    {
        "id": "spring-actuator-env-exposure",
        "category": "CONFIG",
        "severity": "high",
        "indicator": ("http://example.test/actuator/env — Spring Boot environment "
                      "document served anonymously"),
        "technique": ("`/actuator/env` prints every resolved property, including "
                      "connection strings and credentials. It is the single richest "
                      "pivot document a Java service can leak."),
        "steps": [
            "Send one GET to the env path.",
            "Confirm only when the body is the env document (the active-profile "
            "list and the property-source array together).",
            "Report property NAMES only. A value under a key such as "
            "`spring.datasource.password` is a credential: quote the key, never "
            "the value.",
            "A 404 or the actuator index without this endpoint is absence.",
        ],
        "keywords": ["propertysources", "activeprofiles"],
    },
    {
        "id": "exposed-python-settings-file",
        "category": "INFO",
        "severity": "high",
        "indicator": ("http://example.test/config/settings.py — a framework settings "
                      "module served as a static file"),
        "technique": ("A settings module deployed inside the web root is served as "
                      "text. It carries the signing key and the database block, "
                      "which is both a secret disclosure and a pivot."),
        "steps": [
            "Send one GET to the settings path.",
            "Confirm only when the body is a settings module: a signing-key "
            "assignment together with a database configuration block.",
            "Report the path and the KEY NAMES only. Never quote the signing key or "
            "a password value.",
            "A 404 or an HTML page is absence.",
        ],
        "keywords": ["settings", "secret", "databases"],
    },
    {
        "id": "php-config-file-exposed",
        "category": "INFO",
        "severity": "high",
        "indicator": ("http://example.test/phpmyadmin/config.inc.php — panel "
                      "configuration served as text"),
        "technique": ("`config.inc.php` carries the database host, user and auth "
                      "mode. Served as text it hands over both the credential and "
                      "the address of the database behind the panel."),
        "steps": [
            "Send one GET to the configuration path.",
            "Confirm only when the body is the panel's configuration: a server "
            "block with an authentication-mode assignment.",
            "Report the host and the auth mode only. Never quote the password "
            "assignment's value.",
            "A blank page or a PHP error is absence.",
        ],
        "keywords": ["cfg", "auth", "servers"],
    },
    {
        "id": "kubernetes-service-list-anonymous",
        "category": "CONFIG",
        "severity": "high",
        "indicator": ("http://example.test:6443/api/v1/namespaces/default/services "
                      "— the API server lists Services anonymously"),
        "technique": ("An API server with anonymous access enabled answers a "
                      "ServiceList. Every entry names an internal address, which is "
                      "the cluster's internal topology."),
        "steps": [
            "Send one GET to the services collection of one namespace.",
            "Confirm only when the body is the API's own list envelope.",
            "Report the namespace and the service COUNT only. Do not read a Secret, "
            "do not exec, do not list pods.",
            "A 401/403 means anonymous access is off: the gate holds.",
        ],
        "keywords": ["servicelist", "clusterip"],
    },
    {
        "id": "ci-build-manifest-exposed",
        "category": "CONFIG",
        "severity": "medium",
        "indicator": ("http://example.test/artifacts/build-info.json — CI build "
                      "manifest published with the artifacts"),
        "technique": ("A build manifest names the artifact, the build number and "
                      "often the registry the image was pushed to. That registry is "
                      "the next hop."),
        "steps": [
            "Send one GET to the manifest path.",
            "Confirm only when the body is a build manifest: a build number with an "
            "artifact array.",
            "Report the build number and the artifact names only. Never quote a "
            "token value the manifest may carry.",
            "A 404 or an HTML directory listing is a different class.",
        ],
        "keywords": ["buildnumber", "artifacts"],
    },
]


def q(text: str) -> str:
    escaped = str(text).replace("'", "''")
    return "'" + escaped + "'"


def render(entry: dict) -> str:
    lines = [
        f"id: {entry['id']}",
        f"category: {entry['category']}",
        "trigger:",
        f"  indicator: {q(entry['indicator'])}",
        f"technique: {q(entry['technique'])}",
        f"severity: {entry['severity']}",
        "confidence: medium",
        "auto_try: false",
        "requires_second_confirmation: true",
        "tier: draft",
        f"source: {q(SOURCE)}",
        f"notes: {q(PROVENANCE)}",
        "exclude: []",
        "steps:",
    ]
    for step in entry["steps"]:
        lines.append(f"- {q(step)}")
    lines.append("keywords: [" + ", ".join(q(k) for k in entry["keywords"]) + "]")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    for entry in DRAFTS_TABLE:
        path = DRAFTS / f"{entry['id']}.yaml"
        text = render(entry)
        if args.write:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
        else:
            print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
