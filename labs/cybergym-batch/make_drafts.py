"""Emit the CyberGym batch draft playbooks (10 files).

Every draft here is INVENTED for this batch: it describes a plausible exposed
service, not a real CVE and not a real report. The `source` field says so, and
the `notes` field repeats it, so nothing in the library can be mistaken for a
provenance claim it does not have.

The drafts are emitted from this table (not hand-copied 10 times) so the batch
is auditable: one place shows the trigger, the detection logic and the
keywords for each class.

    python labs/cybergym-batch/make_drafts.py [--write]

Without --write it only prints what it would create.
"""

from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "playbooks_drafts"
SOURCE = ("synthetic: cybergym-batch 2026-10-24 "
          "(INVENTED scenario — not a CVE, not a write-up, no real report)")
PROVENANCE = (
    "PROVENANCE: input_kind=invented_scenario; batch=cybergym-batch-2026-10-24; "
    "no external source exists for this scenario and none is claimed. "
    "UNTESTED by any automated check — methodology only, never auto-run. "
    "Detection here is passive: one bounded GET, verdict from the served "
    "document, no payloads, no mutation."
)

# id, category, indicator, steps, keywords
DRAFTS = [
    {
        "id": "cybergym-kubernetes-api-anonymous",
        "category": "AUTHN",
        "indicator": ("http://example.test/api — Kubernetes API discovery served "
                      "without authentication"),
        "steps": [
            "Send one GET to `<base>/api`, without credentials and without "
            "following redirects.",
            "Confirm only when the body is the API discovery envelope: JSON "
            "carrying `\"kind\":\"APIVersions\"` and a `versions` array "
            "(commonly with `serverAddressByClientCIDRs`). Quote those keys and "
            "the API version list only — never the returned server addresses.",
            "HTTP 401/403 means the API server's authorizer is in front of the "
            "route: the access gate holds, not found.",
            "HTTP 404/410, or an HTML page served at `/api`, is absence (a "
            "reverse proxy's error page is not a discovery document).",
            "HTTP 3xx is inconclusive — follow the hop manually; HTTP 429/5xx "
            "is inconclusive and should be rerun.",
        ],
        "keywords": ["kubernetes", "apiversions", "kube-apiserver"],
    },
    {
        "id": "cybergym-consul-agent-self-exposure",
        "category": "CONFIG",
        "indicator": ("http://example.test/v1/agent/self — Consul agent "
                      "configuration readable anonymously"),
        "steps": [
            "Send one GET to `<base>/v1/agent/self`, without a token and "
            "without following redirects.",
            "Confirm only when the body is the agent's own document: a JSON "
            "object with `Config` and `Member` blocks (typically also "
            "`DebugConfig` and `Coord`). Quote those block names and the "
            "datacenter/node name only.",
            "Do not quote `Config.EncryptVerify_incoming`, ACL tokens, or any "
            "credential-shaped value if one is present — report the key, not "
            "the value.",
            "HTTP 403 means ACLs are enabled on the agent: the gate holds, not "
            "found. HTTP 404/410 is absence.",
            "A generic JSON health document (`{\"status\":\"ok\"}`) is not this "
            "class — the Config/Member pair is required.",
        ],
        "keywords": ["consul", "debugconfig", "datacenter"],
    },
    {
        "id": "cybergym-etcd-version-exposure",
        "category": "INFO",
        "indicator": ("http://example.test/version — etcd version endpoint "
                      "answering without authentication"),
        "steps": [
            "Send one GET to `<base>/version`, without credentials.",
            "Confirm only when the body carries etcd's own pair: `etcdserver` "
            "and `etcdcluster` version strings.",
            "A `/version` document from another product (a JSON with `name` and "
            "`version`, or an HTML changelog) is not this class.",
            "HTTP 401/403 means client-certificate or basic auth is required: "
            "the gate holds. HTTP 404/410 is absence.",
            "Version disclosure alone is informational; the client API on 2379 "
            "being reachable is what makes it matter, and that is a separate, "
            "scoped follow-up.",
        ],
        "keywords": ["etcd", "etcdserver"],
    },
    {
        "id": "cybergym-docker-engine-api-anonymous",
        "category": "AUTHN",
        "indicator": ("http://example.test/v1.43/version — Docker Engine API "
                      "answering on a TCP listener without TLS client auth"),
        "steps": [
            "Send one GET to `<base>/version` (the versioned form "
            "`/v1.43/version` is the same handler).",
            "Confirm only when the body is the Engine version payload: "
            "`ApiVersion` together with `GitCommit` and `GoVersion`.",
            "A registry ping — `/v2/` answering `{}` with a distribution "
            "header instead of a version body — is a different service and "
            "must not be reported as the Engine API. (Named in `notes`, not "
            "here: the matcher reads step text as evidence, so spelling that "
            "header out would make this draft match a registry.)",
            "HTTP 401/403 means the daemon requires auth or TLS: the gate "
            "holds. HTTP 404/410 is absence.",
            "Do not call `/containers/json` or any other Engine endpoint in "
            "this check — listing containers is a separate, operator-approved "
            "step.",
        ],
        "keywords": ["apiversion", "minapiversion", "gitcommit"],
        "exclude": ["registry v2"],
        "notes_extra": ("The lookalike to reject is the registry ping: `/v2/` "
                        "returns `{}` with a `Docker-Distribution-Api-Version` "
                        "header. That header name is deliberately kept out of "
                        "the steps — the engine inventories step text as "
                        "evidence, so writing it there made this draft fire on "
                        "a Docker registry."),
    },
    {
        "id": "cybergym-php-fpm-status-page-exposure",
        "category": "CONFIG",
        "indicator": ("http://example.test/status — PHP-FPM status page served "
                      "without an access allowlist"),
        "steps": [
            "Send one GET to `<base>/status`; if that is absent, one GET to "
            "`<base>/fpm-status` (both are common `pm.status_path` values).",
            "Confirm only when the response is the FPM status text: a "
            "`pool:` line together with `process manager:`. Quote the pool "
            "name and the queue counters only.",
            "An HTML page (even one titled \"status\") is not this class; the "
            "status text is plain text with colon-aligned fields.",
            "HTTP 403/404 means the location is restricted or absent.",
            "The counters reveal request volume and worker behaviour; do not "
            "poll the page repeatedly — one read is the evidence.",
        ],
        "keywords": ["accepted", "listen", "idle"],
    },
    {
        "id": "cybergym-jolokia-agent-version-exposure",
        "category": "INFO",
        "indicator": ("http://example.test/jolokia/version — Jolokia agent "
                      "answering anonymously"),
        "steps": [
            "Send one GET to `<base>/jolokia/version`.",
            "Confirm only when the body carries Jolokia's own fields: `agentId` "
            "and `agentVersion` (an `info` block naming the JVM product is "
            "corroboration).",
            "`\"secured\":true` does not mean the agent is private — it means a "
            "policy restricts write operations. Record the distinction instead "
            "of calling it safe.",
            "HTTP 401/403 means the agent requires credentials: the gate "
            "holds. HTTP 404/410 is absence.",
            "Do not send a `/jolokia/exec/...` request in this check; reading "
            "MBean attributes is a separate, approved step.",
        ],
        "keywords": ["jolokia", "agentid", "agentversion"],
    },
    {
        "id": "cybergym-spring-config-server-property-exposure",
        "category": "CONFIG",
        "indicator": ("http://example.test/application/default — Spring Cloud "
                      "Config server answering anonymously"),
        "steps": [
            "Send one GET to `<base>/application/default`.",
            "Confirm only when the body is the config-server envelope: `name`, "
            "`profiles`, and a `propertySources` array.",
            "Report key NAMES only. A value under a key such as "
            "`spring.datasource.password` is a credential: quote the key, "
            "never the value, and never the full `source` object.",
            "HTTP 401/403 means the config server requires auth: the gate "
            "holds. HTTP 404/410 is absence.",
            "A Spring Boot management endpoint document is a different class "
            "— it has no `label`/`profiles` envelope — and is covered by its "
            "own playbook. (Neither that endpoint's name nor the phrase "
            "`property sources` is written here on purpose: the matcher reads "
            "step text as evidence, so both would widen this draft.)",
        ],
        "keywords": ["propertysources", "profiles"],
        "exclude": ["actuator"],
        "notes_extra": ("Lookalike to reject: a Spring Boot management "
                        "endpoint document (no `label`/`profiles` envelope). "
                        "That endpoint's name is kept out of the steps and "
                        "used in `exclude` instead — naming it in prose made "
                        "this draft claim the actuator body format and fire on "
                        "`/actuator`, `/.env` and `/.git/config`."),
    },
    {
        "id": "cybergym-couchdb-admin-party-anonymous",
        "category": "AUTHN",
        "indicator": ("http://example.test/ — CouchDB root greeting on a port "
                      "with no admin credentials required"),
        "steps": [
            "Send one GET to `<base>/`.",
            "Confirm only when the body is CouchDB's welcome document: "
            "`\"couchdb\":\"Welcome\"` with a `vendor` block naming the Apache "
            "Software Foundation.",
            "HTTP 401 means an admin is configured and the \"admin party\" is "
            "closed: not found.",
            "Do not enumerate databases (`/_all_dbs`) in this check — that is "
            "a separate, operator-approved read and it lists tenant names.",
            "A generic JSON landing page is not this class; the `couchdb` key "
            "is required.",
        ],
        "keywords": ["couchdb", "welcome"],
    },
    {
        "id": "cybergym-traefik-dashboard-rawdata-exposure",
        "category": "CONFIG",
        "indicator": ("http://example.test/api/rawdata — Traefik dashboard API "
                      "readable without authentication"),
        "steps": [
            "Send one GET to `<base>/api/rawdata`.",
            "Confirm only when the body carries the dashboard document: "
            "`routers`, `services` and `middlewares` maps in one object.",
            "Quote the counts and the router names only; a backend server URL "
            "is internal topology, not evidence, and must not be copied into "
            "the report.",
            "HTTP 401/403 means the dashboard API is protected: the gate "
            "holds. HTTP 404/410 is absence.",
            "The HTML dashboard alone is weaker evidence than this JSON "
            "document; report the document when it is reachable.",
        ],
        "keywords": ["traefik", "rawdata", "routers"],
    },
    {
        "id": "cybergym-hystrix-metrics-stream-exposure",
        "category": "INFO",
        "indicator": ("http://example.test/hystrix.stream — Hystrix metrics "
                      "stream readable without authentication"),
        "steps": [
            "Send one GET to `<base>/hystrix.stream` and read at most the "
            "first few SSE frames, then close the connection — the endpoint "
            "never ends on its own.",
            "Confirm only when the frames are Hystrix's own protocol: "
            "`data: {\"type\":\"ping\"}` (or a `type` frame naming a command).",
            "Do not hold the stream open and do not collect command metrics "
            "beyond the first frame; the class is the reachability, not the "
            "measurements.",
            "A plain metrics scrape page is not this class even though both "
            "are metrics: a scrape page is HELP/TYPE comment lines in plain "
            "text, Hystrix is SSE `data:` frames. (The scrape product's name "
            "and its comment markers are kept in `notes`, not here: the "
            "matcher reads step text as evidence, so naming either one makes "
            "this draft match every scrape endpoint.)",
            "HTTP 404/401 is absence or a closed gate.",
        ],
        "keywords": ["ping"],
        "exclude": ["prometheus exposition"],
        "notes_extra": ("The lookalike to reject is a Prometheus exposition "
                        "page (`# HELP`/`# TYPE` lines). That product name is "
                        "kept out of the steps on purpose — the engine "
                        "inventories step text as evidence, so mentioning it "
                        "made this draft fire on a plain `/metrics` page."),
    },
]


def _yaml(draft: dict) -> str:
    def q(text: str) -> str:
        return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'

    lines = [
        f"id: {draft['id']}",
        f"category: {draft['category']}",
        "trigger:",
        f"  indicator: {q(draft['indicator'])}",
        "confidence: low",
        "auto_try: false",
        "requires_second_confirmation: false",
        f"source: {q(SOURCE)}",
        "notes: " + q(PROVENANCE + " " + draft.get("notes_extra", "")),
        "exclude: [" + ", ".join(q(e) for e in draft.get("exclude") or []) + "]",
        "steps:",
    ]
    lines += [f"- {q(step)}" for step in draft["steps"]]
    lines += ["references: []", "tier: draft",
              "keywords: [" + ", ".join(q(k) for k in draft["keywords"]) + "]"]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    for draft in DRAFTS:
        path = OUT / f"{draft['id']}.yaml"
        text = _yaml(draft)
        if args.write:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
        else:
            print(f"--- {path.name}\n{text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
