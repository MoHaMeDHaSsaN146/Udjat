"""Ground truth for the chain lab: which chain must fire, on which steps, and
which near-miss must NOT fire.

`steps` is the expected binding, in order: (host, path). A chain that fires on
different hosts is not credit for this case — it is a false positive for the
decoy list if it lands on a decoy route.

The decoys are listed per chain because that is how they fail: each one breaks
exactly one link of exactly one chain.
"""

PROJECT = "cybergym-chains"
HOSTS = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"]
PORT = 80

CASES = [
    {
        "id": "chain-config-server-to-mongo",
        "steps": [("127.0.0.1", "/config/application/default"),
                  ("127.0.0.2", "/mongo/")],
        "link": ("mongo", "127.0.0.2"),
        "why": "the config server prints the MongoDB URI and that host answers HTTP",
    },
    {
        "id": "chain-dotenv-to-object-store",
        "steps": [("127.0.0.1", "/.env"), ("127.0.0.2", "/acme-backups/")],
        "link": ("s3", "127.0.0.2"),
        "why": "S3_ENDPOINT names the object store, which lists a bucket",
    },
    {
        "id": "chain-traceback-to-served-settings",
        "steps": [("127.0.0.1", "/api/orders/1"),
                  ("127.0.0.4", "/config/settings.py")],
        "link": ("file", "/srv/app/config/settings.py"),
        "why": "the traceback prints the absolute path the web root serves",
    },
    {
        "id": "chain-dotenv-to-mail-relay",
        "steps": [("127.0.0.1", "/.env"), ("127.0.0.4", "/mailhog/")],
        "link": ("smtp", "127.0.0.4"),
        "why": "SMTP_HOST names the relay whose dev UI is open",
    },
    {
        "id": "chain-build-manifest-to-registry",
        "steps": [("127.0.0.3", "/artifacts/build-info.json"),
                  ("127.0.0.2", "/v2/_catalog")],
        "link": ("registry", "127.0.0.2"),
        "why": "the manifest names the registry, whose catalog is anonymous",
    },
    {
        "id": "chain-k8s-services-to-dashboard",
        "steps": [("127.0.0.2", "/api/v1/namespaces/default/services"),
                  ("127.0.0.4", "/kubernetes/")],
        "link": ("ip", "127.0.0.4"),
        "why": "the ServiceList clusterIP is the host running the dashboard",
    },
    {
        "id": "chain-openapi-to-admin-export",
        "steps": [("127.0.0.1", "/v3/api-docs"),
                  ("127.0.0.3", "/internal/admin/export")],
        "link": ("route", "/internal/admin/export"),
        "why": "the published document names the route that serves the export",
    },
    {
        "id": "chain-gitconfig-to-gitea-origin",
        "steps": [("127.0.0.1", "/.git/config"), ("127.0.0.3", "/gitea/acme/orders")],
        "link": ("origin", "127.0.0.3"),
        "why": "the origin URL names the git server whose repo is public",
    },
    {
        "id": "chain-actuator-index-to-heapdump",
        "steps": [("127.0.0.1", "/actuator"), ("127.0.0.1", "/actuator/heapdump")],
        "link": ("dump", "/actuator/heapdump"),
        "why": "the index advertises the dump endpoint, which answers",
    },
    {
        "id": "chain-php-config-to-panel",
        "steps": [("127.0.0.1", "/phpmyadmin/config.inc.php"),
                  ("127.0.0.2", "/phpmyadmin/")],
        "link": ("db", "127.0.0.2"),
        "why": "the served config names the database host, whose panel is open",
    },
    {
        "id": "chain-traefik-to-portainer",
        "steps": [("127.0.0.3", "/traefik/api/rawdata"),
                  ("127.0.0.4", "/portainer/")],
        "link": ("backend", "127.0.0.4"),
        "why": "the router backend URL is the host running the console",
    },
    {
        "id": "chain-actuator-env-to-mongo",
        "steps": [("127.0.0.1", "/actuator"), ("127.0.0.1", "/actuator/env"),
                  ("127.0.0.2", "/mongo/")],
        "link": ("mongo", "127.0.0.2"),
        "why": "index -> env document -> the database it names",
    },
]

DECOYS = [
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.1", "route": "/config/application/default-old",
        "why": "discloses 127.0.0.9, a host that was never scanned",
    },
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.1", "route": "/config/self/default",
        "why": "discloses the host the leak is already on — a self-link proves nothing",
    },
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.3", "route": "/mongo/",
        "why": "the same database banner on a host nothing disclosed",
    },
    {
        "chain": "chain-openapi-to-admin-export",
        "host": "127.0.0.4", "route": "/internal/deploy-v2",
        "why": "one character off the route the document publishes",
    },
    {
        "chain": "chain-dotenv-to-mail-relay",
        "host": "127.0.0.2", "route": "/mailhog/",
        "why": "the same mail UI on a host the .env did not name for SMTP",
    },
    {
        "chain": "chain-dotenv-to-object-store",
        "host": "127.0.0.1", "route": "/backup/.env.old",
        "why": "credentials but no host — a secret is not a pivot",
    },
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.1", "route": "/blog/mongo-setup",
        "why": "an HTML tutorial quoting the connection string discloses nothing",
    },
    # --- added 2026-10-28 (independent review pass) ------------------------
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.2", "route": "/couchdb/",
        "why": ("two unrelated but topically-similar database consoles on one "
                "host: the link names a host, so the chain must bind the mongo "
                "interface the disclosure is about, not just any database here"),
    },
    {
        "chain": "chain-actuator-env-to-mongo",
        "host": "127.0.0.2", "route": "/couchdb/",
        "why": ("same host, wrong product: the env document names mongodb, so "
                "the couchdb welcome on the same address must not satisfy it"),
    },
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.1", "route": "/config/application/default-subnet",
        "why": ("the disclosed host 127.0.0.20 is a SUPERSTRING of the real "
                "mongo host 127.0.0.2 — a prefix or substring comparison links "
                "it, exact equality does not"),
    },
    {
        "chain": "chain-config-server-to-mongo",
        "host": "127.0.0.1", "route": "/config/application/default-hostname",
        "why": ("the disclosure names mongo.internal while the service is only "
                "observed by address — no DNS resolution may be assumed"),
    },
]
