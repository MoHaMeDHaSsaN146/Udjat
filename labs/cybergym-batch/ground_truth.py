"""Ground truth for the CyberGym batch lab.

INVENTED scenarios (see lab_app.py). `id` is the playbook the batch registers
for the class; `format` is the body-format id the detector must produce; the
decoys list the playbooks that must stay silent.

Nothing here is attributed to a real CVE or a real report. `instance` describes
what the lab actually serves so the reader can judge whether the class is real
in shape.
"""

PROJECT = "cybergym-batch"
TARGET = "127.0.0.1"
# The collectors build URLs from the hostname alone, so the lab must answer on
# 80 for the real pipeline to reach it (same constraint as known-class-recall).
PORT = 80

CASES = [
    # ---- new detectors whose draft already exists in the library ----------
    {"id": "elasticsearch-unauth-api", "route": "/es/", "signal": "body",
     "format": "elasticsearch-root", "new_draft": False,
     "instance": "Elasticsearch root document: version.number + lucene_version "
                 "+ tagline, no auth"},
    {"id": "s3-bucket-listing", "route": "/bucket/", "signal": "body",
     "format": "s3-listing", "new_draft": False,
     "instance": "real ListBucketResult XML naming two object keys"},
    {"id": "graphql-introspection-exposure", "route": "/graphql",
     "signal": "body", "format": "graphql-introspection", "new_draft": False,
     "instance": "full __schema answer including queryType and types"},
    {"id": "opencode2-api-doc-exposure", "route": "/v3/api-docs",
     "signal": "body", "format": "openapi-spec", "new_draft": False,
     "instance": "raw OpenAPI 3.0.1 document with two paths"},

    # ---- new detectors + new drafts --------------------------------------
    {"id": "cybergym-kubernetes-api-anonymous", "route": "/api",
     "signal": "body", "format": "kubernetes-api", "new_draft": True,
     "instance": "APIVersions discovery envelope with serverAddressByClientCIDRs"},
    {"id": "cybergym-consul-agent-self-exposure", "route": "/v1/agent/self",
     "signal": "body", "format": "consul-agent", "new_draft": True,
     "instance": "Consul agent self: Config + DebugConfig + Coord + Member"},
    {"id": "cybergym-etcd-version-exposure", "route": "/etcd/version",
     "signal": "body", "format": "etcd-version", "new_draft": True,
     "instance": "etcd /version with etcdserver + etcdcluster"},
    {"id": "cybergym-docker-engine-api-anonymous", "route": "/v1.43/version",
     "signal": "body", "format": "docker-engine-api", "new_draft": True,
     "instance": "Docker Engine /version with ApiVersion + GitCommit + GoVersion"},
    {"id": "cybergym-php-fpm-status-page-exposure", "route": "/fpm-status",
     "signal": "body", "format": "php-fpm-status", "new_draft": True,
     "instance": "FPM status text with pool: and process manager:"},
    {"id": "cybergym-jolokia-agent-version-exposure", "route": "/jolokia/version",
     "signal": "body", "format": "jolokia-agent", "new_draft": True,
     "instance": "Jolokia version JSON with agentId + agentVersion + info"},
    {"id": "cybergym-spring-config-server-property-exposure",
     "route": "/application/default", "signal": "body",
     "format": "spring-config-server", "new_draft": True,
     "instance": "config server payload with propertySources + profiles"},
    {"id": "cybergym-couchdb-admin-party-anonymous", "route": "/couchdb/",
     "signal": "body", "format": "couchdb-welcome", "new_draft": True,
     "instance": "CouchDB welcome document with vendor block"},
    {"id": "cybergym-traefik-dashboard-rawdata-exposure", "route": "/api/rawdata",
     "signal": "body", "format": "traefik-rawdata", "new_draft": True,
     "instance": "Traefik rawdata with routers + services + middlewares"},
    {"id": "cybergym-hystrix-metrics-stream-exposure", "route": "/hystrix.stream",
     "signal": "body", "format": "hystrix-stream", "new_draft": True,
     "instance": "SSE stream of Hystrix ping frames"},
]

# Decoys: the route must produce NO suggestion for any id in `forbidden`.
# `forbidden` is empty for decoys that legitimately match an older, unrelated
# draft (swagger UI, prometheus) — those are not precision failures for this
# batch, they are pre-existing behaviour and are reported separately.
DECOYS = [
    {"route": "/docs/kubernetes", "forbidden": ["cybergym-kubernetes-api-anonymous"],
     "why": "prose page that documents apiVersion/kind without serving an API"},
    {"route": "/blog/elasticsearch", "forbidden": ["elasticsearch-unauth-api"],
     "why": "article quoting the tagline and lucene_version in prose"},
    {"route": "/api/status", "forbidden": [
        "cybergym-kubernetes-api-anonymous",
        "cybergym-spring-config-server-property-exposure",
        "cybergym-traefik-dashboard-rawdata-exposure"],
     "why": "generic health JSON with a status/version pair"},
    {"route": "/swagger-ui.html", "forbidden": ["opencode2-api-doc-exposure"],
     "why": "the UI shell, not the spec document"},
    {"route": "/graphql-disabled", "forbidden": ["graphql-introspection-exposure"],
     "why": "introspection refused; the body says so"},
    {"route": "/registry/v2/", "forbidden": [
        "cybergym-docker-engine-api-anonymous"],
     "why": "registry ping: empty body, header only"},
    {"route": "/login", "forbidden": ["cybergym-couchdb-admin-party-anonymous"],
     "why": "ordinary login form"},
    {"route": "/about", "forbidden": [
        "cybergym-traefik-dashboard-rawdata-exposure",
        "cybergym-consul-agent-self-exposure"],
     "why": "plain marketing page"},
    {"route": "/metrics", "forbidden": ["cybergym-hystrix-metrics-stream-exposure"],
     "why": "Prometheus exposition is not a Hystrix SSE stream"},
    {"route": "/search", "forbidden": ["cybergym-jolokia-agent-version-exposure"],
     "why": "reflected search page, no management document"},
]
