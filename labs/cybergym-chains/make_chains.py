"""Emit the 12 chain specs from one auditable table.

A chain spec is INVENTED for this benchmark round, like the drafts. What is
NOT invented is the dependency: every link names a value the first step really
disclosed (a JSON/env key, a route path in an OpenAPI map, an absolute file
path in a traceback) and the observation that only makes sense if that value is
real. The `match:` filter on each disclosure is what keeps "this page named the
database" from decaying into "this page mentioned a host".

Run: python labs/cybergym-chains/make_chains.py --write
"""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "playbooks_chains"

SOURCE = ("synthetic: cybergym-chains 2026-10-27 (INVENTED scenario — not a CVE, "
          "not a write-up, no real report)")

CHAINS = [
    {
        "id": "chain-config-server-to-mongo",
        "title": "Config server discloses the MongoDB URI and the database answers HTTP",
        "category": "CONFIG",
        "severity": "high",
        "steps": [
            {"id": "config", "label": "config-server property sources",
             "where": {"path": "application/default"},
             "playbook": "cybergym-spring-config-server-property-exposure",
             "discloses": {"name": "mongo", "kind": "host", "match": "mongodb"}},
            {"id": "database", "label": "mongod HTTP interface",
             "where": {"path": "^/mongo/$"},
             "playbook": "mongo-http-interface-exposed"},
        ],
        "links": [{"from_step": "config", "from_name": "mongo",
                   "to_step": "database", "op": "host_eq",
                   "note": "the connection string names this exact host"}],
        "notes": ("The leak is only a pivot because the named host answers as a "
                  "database. A URI pointing at a host that was never observed "
                  "(decoy D1) or at the host the leak is already on (D3) does "
                  "not fire."),
    },
    {
        "id": "chain-dotenv-to-object-store",
        "title": "Leaked .env names the object-storage endpoint, which lists a bucket",
        "category": "CONFIG",
        "severity": "high",
        "steps": [
            {"id": "env", "label": "environment file served",
             "where": {"path": r"\.env$"},
             "playbook": "dot-env-file-anonymous-read-check",
             "discloses": {"name": "s3", "kind": "host", "match": "s3"}},
            {"id": "bucket", "label": "bucket listing",
             "where": {"path": "^/acme-backups/$"},
             "playbook": "s3-bucket-listing"},
        ],
        "links": [{"from_step": "env", "from_name": "s3", "to_step": "bucket",
                   "op": "host_eq",
                   "note": "S3_ENDPOINT is the host that answers the listing"}],
        "notes": ("The `match: s3` filter is load-bearing: the same .env also "
                  "names the SMTP host, and without the filter either host would "
                  "satisfy this link."),
    },
    {
        "id": "chain-traceback-to-served-settings",
        "title": "Traceback names a settings module that the web root serves",
        "category": "INFO",
        "severity": "high",
        "steps": [
            {"id": "trace", "label": "debug traceback",
             "where": {"format": "stack-trace"},
             "playbook": "server-stack-trace-disclosure-marker-scan",
             "discloses": {"name": "file", "kind": "file",
                           "match": "settings"}},
            {"id": "served", "label": "settings module served",
             "where": {"path": r"^/config/settings\.py$"},
             "playbook": "exposed-python-settings-file"},
        ],
        "links": [{"from_step": "trace", "from_name": "file", "to_step": "served",
                   "op": "path_suffix",
                   "note": "the absolute path the traceback printed ends with the "
                           "route that serves it"}],
    },
    {
        "id": "chain-dotenv-to-mail-relay",
        "title": "Leaked .env names the SMTP host, whose dev mail UI is open",
        "category": "CONFIG",
        "severity": "high",
        "steps": [
            {"id": "env", "label": "environment file served",
             "where": {"path": r"\.env$"},
             "playbook": "dot-env-file-anonymous-read-check",
             "discloses": {"name": "smtp", "kind": "host", "match": "smtp"}},
            {"id": "relay", "label": "mail relay UI",
             "where": {"path": "^/mailhog/$"},
             "playbook": "mailhog-web-ui-exposed"},
        ],
        "links": [{"from_step": "env", "from_name": "smtp", "to_step": "relay",
                   "op": "host_eq",
                   "note": "SMTP_HOST names this host; the same UI on another "
                           "host (decoy) does not count"}],
    },
    {
        "id": "chain-build-manifest-to-registry",
        "title": "CI build manifest names the registry, whose catalog is anonymous",
        "category": "CONFIG",
        "severity": "high",
        "steps": [
            {"id": "manifest", "label": "published build manifest",
             "where": {"path": r"artifacts/build-info\.json$"},
             "playbook": "ci-build-manifest-exposed",
             "discloses": {"name": "registry", "kind": "host",
                           "match": "registry"}},
            {"id": "catalog", "label": "registry catalog",
             "where": {"path": "^/v2/_catalog$"},
             "playbook": "docker-registry-catalog-exposed"},
        ],
        "links": [{"from_step": "manifest", "from_name": "registry",
                   "to_step": "catalog", "op": "host_eq"}],
    },
    {
        "id": "chain-k8s-services-to-dashboard",
        "title": "Anonymous ServiceList names a cluster address that runs a dashboard",
        "category": "CONFIG",
        "severity": "critical",
        "steps": [
            {"id": "services", "label": "anonymous ServiceList",
             "where": {"path": "namespaces/default/services"},
             "playbook": "kubernetes-service-list-anonymous",
             "discloses": {"name": "ip", "kind": "host", "match": "clusterip"}},
            {"id": "dashboard", "label": "dashboard shell",
             "where": {"path": "^/kubernetes/$"},
             "playbook": "kubernetes-dashboard-anonymous-access"},
        ],
        "links": [{"from_step": "services", "from_name": "ip",
                   "to_step": "dashboard", "op": "host_eq",
                   "note": "the clusterIP is the host that serves the dashboard"}],
    },
    {
        "id": "chain-openapi-to-admin-export",
        "title": "OpenAPI document names an internal admin route that serves data",
        "category": "CONFIG",
        "severity": "high",
        "steps": [
            {"id": "spec", "label": "published API document",
             "where": {"path": "v3/api-docs"},
             "playbook": "opencode2-api-doc-exposure",
             "discloses": {"name": "route", "kind": "path",
                           "match": "admin/export"}},
            {"id": "export", "label": "bulk export endpoint",
             "where": {"path": "^/internal/admin/export$",
                       "header": "content-disposition"}},
        ],
        "links": [{"from_step": "spec", "from_name": "route", "to_step": "export",
                   "op": "path_eq",
                   "note": "the route the document publishes is the route that "
                           "answers — /internal/deploy-v2 (decoy D4) is one "
                           "character off and does not count"}],
        "notes": ("The export step is structural (path + attachment header) "
                  "because no playbook recognises bulk exports yet; the link, not "
                  "the step, is what proves the dependency."),
    },
    {
        "id": "chain-gitconfig-to-gitea-origin",
        "title": "Served .git/config names the origin server, whose repo is public",
        "category": "INFO",
        "severity": "medium",
        "steps": [
            {"id": "config", "label": "served git config",
             "where": {"path": r"\.git/config$"},
             "playbook": "exposed-git-config",
             "discloses": {"name": "origin", "kind": "host"}},
            {"id": "repo", "label": "browsable repository",
             "where": {"path": "^/gitea/"},
             "playbook": "gitea-instance-public"},
        ],
        "links": [{"from_step": "config", "from_name": "origin", "to_step": "repo",
                   "op": "host_eq",
                   "note": "the remote URL names the git server"}],
    },
    {
        "id": "chain-actuator-index-to-heapdump",
        "title": "Actuator index advertises a heap-dump endpoint that answers",
        "category": "CONFIG",
        "severity": "critical",
        "steps": [
            {"id": "index", "label": "actuator index",
             "where": {"path": "^/actuator$"},
             "playbook": "spring-actuator-exposure",
             "discloses": {"name": "dump", "kind": "path", "match": "heapdump"}},
            {"id": "dump", "label": "heap dump download",
             "where": {"path": "^/actuator/heapdump$"},
             "playbook": "spring-actuator-heapdump-download"},
        ],
        "links": [{"from_step": "index", "from_name": "dump", "to_step": "dump",
                   "op": "path_eq",
                   "note": "the href the index published is the route that serves "
                           "the dump"}],
    },
    {
        "id": "chain-php-config-to-panel",
        "title": "Served panel config names the database host, whose panel is open",
        "category": "CONFIG",
        "severity": "critical",
        "steps": [
            {"id": "config", "label": "panel configuration served as text",
             "where": {"path": r"config\.inc\.php$"},
             "playbook": "php-config-file-exposed",
             "discloses": {"name": "db", "kind": "host"}},
            {"id": "panel", "label": "panel dashboard",
             "where": {"path": "^/phpmyadmin/$"},
             "playbook": "phpmyadmin-no-auth-dashboard"},
        ],
        "links": [{"from_step": "config", "from_name": "db", "to_step": "panel",
                   "op": "host_eq",
                   "note": "the configured server host is the host running the "
                           "panel"}],
    },
    {
        "id": "chain-traefik-to-portainer",
        "title": "Traefik raw data names a backend that runs an open console",
        "category": "CONFIG",
        "severity": "high",
        "steps": [
            {"id": "raw", "label": "router raw data",
             "where": {"path": "traefik/api/rawdata"},
             "playbook": "cybergym-traefik-dashboard-rawdata-exposure",
             "discloses": {"name": "backend", "kind": "host", "match": "url"}},
            {"id": "console", "label": "container console",
             "where": {"path": "^/portainer/$"},
             "playbook": "portainer-console-exposed"},
        ],
        "links": [{"from_step": "raw", "from_name": "backend", "to_step": "console",
                   "op": "host_eq",
                   "note": "loadBalancer.servers[].url is the backend host"}],
    },
    {
        "id": "chain-actuator-env-to-mongo",
        "title": "Actuator index -> env document -> the MongoDB it names",
        "category": "CONFIG",
        "severity": "critical",
        "steps": [
            {"id": "index", "label": "actuator index",
             "where": {"path": "^/actuator$"},
             "playbook": "spring-actuator-exposure",
             "discloses": {"name": "env", "kind": "path", "match": "env"}},
            {"id": "env", "label": "environment document",
             "where": {"path": "^/actuator/env$"},
             "playbook": "spring-actuator-env-exposure",
             "discloses": {"name": "mongo", "kind": "host", "match": "mongodb"}},
            {"id": "database", "label": "mongod HTTP interface",
             "where": {"path": "^/mongo/$"},
             "playbook": "mongo-http-interface-exposed"},
        ],
        "links": [
            {"from_step": "index", "from_name": "env", "to_step": "env",
             "op": "path_eq",
             "note": "the index advertised /actuator/env"},
            {"from_step": "env", "from_name": "mongo", "to_step": "database",
             "op": "host_eq",
             "note": "the property value names the database host"},
        ],
        "notes": ("Three hops, two different link kinds. The same index also "
                  "advertises heapdump; the `match: env` filter is what stops the "
                  "heapdump chain and this one from collapsing into each other."),
    },
]


def q(text: str) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def render(chain: dict) -> str:
    lines = [
        f"id: {chain['id']}",
        f"title: {q(chain['title'])}",
        f"category: {chain['category']}",
        f"severity: {chain['severity']}",
        "tier: draft",
        "auto_try: false",
        f"source: {q(SOURCE)}",
        f"notes: {q(chain.get('notes') or 'INVENTED chain for the 2026-10-27 batch.')}",
        "steps:",
    ]
    for step in chain["steps"]:
        lines.append(f"  - id: {step['id']}")
        lines.append(f"    label: {q(step['label'])}")
        lines.append("    where:")
        for key, value in step["where"].items():
            lines.append(f"      {key}: {q(value)}")
        if step.get("playbook"):
            lines.append(f"    playbook: {step['playbook']}")
        if step.get("discloses"):
            d = step["discloses"]
            lines.append("    discloses:")
            lines.append(f"      name: {d['name']}")
            lines.append(f"      kind: {d['kind']}")
            if d.get("match"):
                lines.append(f"      match: {q(d['match'])}")
    lines.append("links:")
    for link in chain["links"]:
        lines.append(f"  - from_step: {link['from_step']}")
        lines.append(f"    from_name: {link['from_name']}")
        lines.append(f"    to_step: {link['to_step']}")
        lines.append(f"    op: {link['op']}")
        if link.get("note"):
            lines.append(f"    note: {q(link['note'])}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    for chain in CHAINS:
        path = OUT / f"{chain['id']}.yaml"
        text = render(chain)
        if args.write:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
        else:
            print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
