"""Generate playbooks_chains/chain-*.yaml for the round-3 chain batch.

Each chain is a declared data dependency, not co-occurrence: the `discloses`
value on the earlier step is the exact value that `where` on the later step
requires (or the link op checks). The generated files are validated by
``app.chains.ChainSpec`` at load time.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.chains import ChainSpec  # noqa: E402

OUT = ROOT / "playbooks_chains"
SOURCE = ("synthetic: cybergym-round3-2026-10-27 (INVENTED chain — not a CVE, "
          "not a write-up, no real report)")


def step(id, label, where, *, playbook=None, discloses=None):
    row = {"id": id, "label": label, "where": where}
    if playbook:
        row["playbook"] = playbook
    if discloses:
        row["discloses"] = discloses
    return row


def link(a, name, b, op, note=""):
    return {"from_step": a, "from_name": name, "to_step": b, "op": op,
            "note": note}


CHAINS = [
    {
        "id": "chain-actuator-env-to-mongo-http",
        "title": "Spring env leak names the MongoDB service",
        "category": "CONFIG", "severity": "high",
        "steps": [
            step("leak", "actuator/env discloses spring.data.mongodb.uri",
                 {"path": r"^/actuator/env$", "format": "spring-actuator-env"},
                 playbook="spring-actuator-env-exposure",
                 discloses={"name": "mongo", "kind": "host",
                            "match": "mongodb"}),
            step("db", "MongoDB HTTP interface reachable",
                 {"host": "127.0.0.2", "path": r"^/mongo/$",
                  "format": "mongo-http-interface"},
                 playbook="mongo-http-interface-exposed"),
        ],
        "links": [link("leak", "mongo", "db", "host_eq")],
    },
    {
        "id": "chain-dotenv-to-mongo-http",
        "title": ".env leak names the MongoDB service",
        "category": "CONFIG", "severity": "high",
        "steps": [
            step("leak", ".env discloses MONGO_URI",
                 {"path": r"^/backup/\.env$"},
                 discloses={"name": "mongo", "kind": "host",
                            "match": "mongo"}),
            step("db", "MongoDB HTTP interface reachable",
                 {"host": "127.0.0.2", "path": r"^/mongo/$",
                  "format": "mongo-http-interface"},
                 playbook="mongo-http-interface-exposed"),
        ],
        "links": [link("leak", "mongo", "db", "host_eq")],
    },
    {
        "id": "chain-traceback-to-settings-file",
        "title": "Traceback names a settings file the web root serves",
        "category": "ERR", "severity": "high",
        "steps": [
            step("trace", "Python traceback names /srv/app/config/settings.py",
                 {"path": r"^/api/orders/1$", "format": "stack-trace"},
                 playbook="server-stack-trace-disclosure-marker-scan",
                 discloses={"name": "settings", "kind": "file",
                            "match": r"settings\.py$"}),
            step("served", "settings.py served at /config/settings.py",
                 {"path": r"^/config/settings\.py$",
                  "format": "python-settings"},
                 playbook="exposed-python-settings-file"),
        ],
        "links": [link("trace", "settings", "served", "path_suffix",
                       "the file basename is the path the web root serves")],
    },
    {
        "id": "chain-s3-object-to-private-key",
        "title": "S3 listing names a private key object",
        "category": "CONFIG", "severity": "critical",
        "steps": [
            step("listing", "ListBucketResult names backups/deploy/id_rsa",
                 {"path": r"^/bucket/$", "format": "s3-listing"},
                 playbook="s3-bucket-listing",
                 discloses={"name": "key", "kind": "object",
                            "match": "id_rsa"}),
            step("key", "the object is served as an OpenSSH key",
                 {"path": r"^/bucket/backups/deploy/id_rsa$",
                  "format": "private-key"},
                 playbook="private-key-material-exposure"),
        ],
        "links": [link("listing", "key", "key", "object_suffix",
                       "the disclosed object key is the path under the bucket")],
    },
    {
        "id": "chain-registry-repo-to-build-manifest",
        "title": "Registry catalog names a repository with build metadata",
        "category": "CONFIG", "severity": "high",
        "steps": [
            step("catalog", "registry catalog names payments/api",
                 {"path": r"^/v2/_catalog$",
                  "format": "docker-registry-catalog"},
                 playbook="docker-registry-catalog-exposed",
                 discloses={"name": "repo", "kind": "repo",
                            "match": "payments"}),
            step("build", "build manifest for the disclosed repository",
                 {"path": r"^/v2/payments/api/builds/latest$",
                  "format": "build-manifest"},
                 playbook="ci-build-manifest-exposed"),
        ],
        "links": [link("catalog", "repo", "build", "repo_path",
                       "the repository name is the path segment")],
    },
    {
        "id": "chain-service-list-to-dashboard",
        "title": "Service list names the dashboard service and its ClusterIP",
        "category": "CONFIG", "severity": "high",
        "steps": [
            step("list", "ServiceList names kubernetes-dashboard",
                 {"path": r"^/api/v1/namespaces/prod/services$",
                  "format": "k8s-service-list"},
                 playbook="kubernetes-service-list-anonymous",
                 discloses={"name": "svc", "kind": "name",
                            "match": "kubernetes-dashboard"}),
            step("detail", "Service object names its ClusterIP",
                 {"path": r"^/api/v1/namespaces/prod/services/"
                          r"kubernetes-dashboard$",
                  "format": "k8s-service"},
                 discloses={"name": "cluster_ip", "kind": "host",
                            "match": "clusterip"}),
            step("dashboard", "dashboard reachable at the ClusterIP",
                 {"host": "127.0.0.2", "path": r"^/dashboard/$",
                  "format": "kubernetes-dashboard"}),
        ],
        "links": [
            link("list", "svc", "detail", "name_in_path",
                 "the disclosed service name is the detail path segment"),
            link("detail", "cluster_ip", "dashboard", "host_eq",
                 "the Service's ClusterIP is the dashboard host"),
        ],
    },
    {
        "id": "chain-traefik-route-to-actuator",
        "title": "Traefik router rule names an unlinked actuator path",
        "category": "CONFIG", "severity": "high",
        "steps": [
            step("route", "rawdata router rule names /internal/ops/actuator",
                 {"path": r"^/api/rawdata$", "format": "traefik-rawdata"},
                 playbook="cybergym-traefik-dashboard-rawdata-exposure",
                 discloses={"name": "route", "kind": "path",
                            "match": r"^/internal/ops"}),
            step("actuator", "actuator index at the disclosed route",
                 {"path": r"^/internal/ops/actuator$",
                  "format": "spring-actuator"}),
        ],
        "links": [link("route", "route", "actuator", "path_eq")],
    },
    {
        "id": "chain-git-config-to-gitea",
        "title": "Git remote URL names the Gitea host",
        "category": "CONFIG", "severity": "medium",
        "steps": [
            step("config", ".git/config names the origin host",
                 {"path": r"^/\.git/config$", "format": "git-config"},
                 playbook="exposed-git-config",
                 discloses={"name": "origin", "kind": "host",
                            "match": "url"}),
            step("gitea", "Gitea repository at the disclosed host",
                 {"host": "127.0.0.2", "path": r"^/team/orders$",
                  "format": "gitea-instance"},
                 playbook="gitea-instance-public"),
        ],
        "links": [link("config", "origin", "gitea", "host_eq")],
    },
    {
        "id": "chain-config-server-to-mailhog",
        "title": "Config server names the MailHog service",
        "category": "CONFIG", "severity": "medium",
        "steps": [
            step("config", "spring.mail.host names 127.0.0.2",
                 {"path": r"^/application/default$",
                  "format": "spring-config-server"},
                 playbook="cybergym-spring-config-server-property-exposure",
                 discloses={"name": "mail", "kind": "host",
                            "match": "mail"}),
            step("mail", "MailHog UI at the disclosed host",
                 {"host": "127.0.0.2", "path": r"^/mailhog/$",
                  "format": "mailhog-ui"},
                 playbook="mailhog-web-ui-exposed"),
        ],
        "links": [link("config", "mail", "mail", "host_eq")],
    },
    {
        "id": "chain-jenkins-job-to-build-manifest",
        "title": "Jenkins dashboard links the build manifest it exposes",
        "category": "CONFIG", "severity": "medium",
        "steps": [
            step("dashboard", "Jenkins dashboard links /job/deploy/lastBuild/",
                 {"path": r"^/jenkins/$", "format": "jenkins-dashboard"},
                 playbook="r3-jenkins-dashboard-anonymous",
                 discloses={"name": "job", "kind": "path",
                            "match": "lastBuild"}),
            step("manifest", "build manifest at the linked job path",
                 {"path": r"^/job/deploy/lastBuild/api/json$",
                  "format": "build-manifest"},
                 playbook="ci-build-manifest-exposed"),
        ],
        "links": [link("dashboard", "job", "manifest", "path_prefix",
                       "the linked job path is a prefix of the API path")],
    },
    {
        "id": "chain-phpmyadmin-to-config",
        "title": "phpMyAdmin page links its own config.inc.php",
        "category": "CONFIG", "severity": "high",
        "steps": [
            step("panel", "phpMyAdmin page links config.inc.php",
                 {"path": r"^/pma/$", "format": "phpmyadmin-panel"},
                 playbook="phpmyadmin-no-auth-dashboard",
                 discloses={"name": "config", "kind": "path",
                            "match": r"config\.inc\.php$"}),
            step("config", "config.inc.php served with DB credentials",
                 {"path": r"^/pma/config\.inc\.php$",
                  "format": "php-config-file"},
                 playbook="php-config-file-exposed"),
        ],
        "links": [link("panel", "config", "config", "path_eq")],
    },
    {
        "id": "chain-gitea-raw-to-private-key",
        "title": "Gitea raw link names a committed private key",
        "category": "CONFIG", "severity": "critical",
        "steps": [
            step("repo", "Gitea repository page links its raw key",
                 {"host": "127.0.0.2", "path": r"^/team/orders$",
                  "format": "gitea-instance"},
                 playbook="gitea-instance-public",
                 discloses={"name": "raw", "kind": "path",
                            "match": "raw/branch"}),
            step("key", "raw private key object",
                 {"host": "127.0.0.2",
                  "path": r"^/team/orders/raw/branch/main/deploy/id_rsa$",
                  "format": "private-key"},
                 playbook="private-key-material-exposure"),
        ],
        "links": [link("repo", "raw", "key", "path_eq")],
    },
    {
        "id": "chain-build-artifact-to-private-key",
        "title": "Build manifest links the artifact that is a private key",
        "category": "CONFIG", "severity": "critical",
        "steps": [
            step("manifest", "build manifest links artifacts/142/id_rsa",
                 {"path": r"^/job/deploy/lastBuild/api/json$",
                  "format": "build-manifest"},
                 playbook="ci-build-manifest-exposed",
                 discloses={"name": "artifact", "kind": "path",
                            "match": "artifacts"}),
            step("key", "artifact served as a private key",
                 {"path": r"^/ci/artifacts/142/id_rsa$",
                  "format": "private-key"},
                 playbook="private-key-material-exposure"),
        ],
        "links": [link("manifest", "artifact", "key", "path_eq")],
    },
]


SKIP = frozenset({
    # Superseded by the other module's more complete versions (see Agent
    # Talk/First T/udjat_deepseek_round3.txt): their 3-hop actuator index and
    # their path-only traceback/served-settings and ServiceList/dashboard
    # specs already express the same dependency with more steps.
    "chain-actuator-env-to-mongo-http",
    "chain-traceback-to-settings-file",
    "chain-service-list-to-dashboard",
})


def main() -> int:
    OUT.mkdir(exist_ok=True)
    for data in CHAINS:
        if data["id"] in SKIP:
            continue
        data = {"tier": "draft", "auto_try": False, "source": SOURCE,
                "notes": ("INVENTED chain. Correlation only: every step is a "
                          "normal suggestion approved through the existing "
                          "audited path. No execution exists in this module."),
                **data}
        ChainSpec(**data)                 # fail here, not at scan time
        path = OUT / f"{data['id']}.yaml"
        path.write_text(yaml.safe_dump(data, sort_keys=False,
                                       allow_unicode=True, width=100),
                        encoding="utf-8")
        print("wrote", path.name)
    print(f"{len(CHAINS)} chain specs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
