"""Independent review of the CyberGym batch (reviewer session, 2026-10-27).

Nothing here is authored by the batch author. It answers four questions with
the production matcher and the production detector, no fixtures borrowed from
the batch's own harness:

  1. Do pages a reviewer would find in the wild (cheat sheets, tutorials that
     QUOTE a sample document) trip the 14 new strong formats?
  2. For each new format, is there a plausible unrelated page whose text can
     satisfy the marker group?
  3. Does any existing playbook's `exclude` entry suppress a format that
     playbook legitimately detects (the exclude-fix blind spot)?
  4. How fragile is elasticsearch-unauth-api's 0.351?

Run:  python labs/cybergym-review/review.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app import playbook_engine as pe  # noqa: E402
from app.config import PROJECTS_DIR  # noqa: E402

NEW_FORMATS = [
    "elasticsearch-root", "s3-listing", "graphql-introspection", "openapi-spec",
    "kubernetes-api", "consul-agent", "etcd-version", "docker-engine-api",
    "php-fpm-status", "jolokia-agent", "spring-config-server",
    "couchdb-welcome", "traefik-rawdata", "hystrix-stream",
]

OUT = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Bodies. All are plausible pages a documentation site / blog actually serves:
# a cheat sheet listing field names, or a tutorial quoting a sample response in
# a <pre> block. None of them serves the product's own endpoint.
# ---------------------------------------------------------------------------

MULTI = b"""<!doctype html><html><head><title>Fingerprinting self-hosted services</title></head>
<body><h1>Fingerprinting self-hosted services</h1>
<p>A detection cheat sheet: each product's identifying document and the literal
field names to grep for. This page is a reference, not a live endpoint.</p>
<pre>
Kubernetes  /api     {"kind": "APIVersions", "versions": ["v1"],
                     "serverAddressByClientCIDRs": []}
Consul      /v1/agent/self  {"DebugConfig": {}, "Coord": {}, "Member": {}}
etcd        /version  {"etcdserver": "3.5.12", "etcdcluster": "3.5.0"}
Docker      /version  {"ApiVersion": "1.43", "GitCommit": "afdd53b",
                       "GoVersion": "go1.20.10"}
PHP-FPM     /status   pool: www / process manager: dynamic
Jolokia     /version  {"agentId": "x", "agentVersion": "1.7.2"}
Spring      /application/default  {"propertySources": [], "label": null,
                       "profiles": ["default"]}
CouchDB     /        {"couchdb": "Welcome", "version": "3.3.2"}
Traefik     /api/rawdata  {"routers": {}, "middlewares": {}, "services": {}}
Hystrix     /hystrix.stream  data: {"type":"ping"}
Elasticsearch /      {"tagline": "You Know, for Search",
                      "version": {"lucene_version": "8.11.1"}}
S3          /        &lt;ListBucketResult&gt; &lt;KeyCount&gt;2&lt;/KeyCount&gt;
GraphQL     /graphql  {"data": {"__schema": {"queryType": {}}}}
OpenAPI     /api-docs  {"openapi": "3.0.1", "paths": {}}
</pre>
</body></html>"""

OPENAPI_DOC = b"""<!doctype html><html><head><title>Describing an API with OpenAPI</title></head>
<body><h1>Describing an API with OpenAPI</h1>
<p>A minimal document looks like the sample below. Save it as openapi.yaml.</p>
<pre>
{
  "openapi": "3.0.1",
  "info": {"title": "Example", "version": "1.0.0"},
  "paths": {"/pets": {"get": {"operationId": "listPets"}}}
}
</pre>
<p>The paths object is required; every operation lives under a path item.</p>
</body></html>"""

S3_DOC = b"""<!doctype html><html><head><title>Paginating S3 ListObjectsV2</title></head>
<body><h1>Paginating S3 ListObjectsV2</h1>
<p>The service answers with a ListBucketResult document carrying KeyCount and
Contents elements. Continue with the continuation token when IsTruncated is
true. The full sample is in s3-listing-sample.txt next to this page.</p>
</body></html>"""

S3_SAMPLE = b"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<Name>example-bucket</Name><KeyCount>2</KeyCount>
<Contents><Key>a.txt</Key></Contents>
<Contents><Key>b.txt</Key></Contents>
</ListBucketResult>"""

K8S_DOC = b"""<!doctype html><html><head><title>Kubernetes API discovery documents</title></head>
<body><h1>Kubernetes API discovery documents</h1>
<p>The discovery endpoint returns a document such as:</p>
<pre>{"kind": "APIVersions", "versions": ["v1"],
 "serverAddressByClientCIDRs": [{"clientCIDR": "0.0.0.0/0"}]}</pre>
</body></html>"""

GRAPHQL_DOC = b"""<!doctype html><html><head><title>Reading a GraphQL introspection result</title></head>
<body><h1>Reading a GraphQL introspection result</h1>
<p>An introspection query returns a payload like this sample:</p>
<pre>
{"data": {"__schema": {"queryType": {"name": "Query"},
                       "types": [{"name": "User"}]}}}
</pre>
<p>Production servers usually disable this in production.</p>
</body></html>"""

ETCD_DOC = b"""<!doctype html><html><head><title>Checking an etcd cluster version</title></head>
<body><h1>Checking an etcd cluster version</h1>
<p>Run the check and compare the output with this sample:</p>
<pre>
{"etcdserver":"3.5.12","etcdcluster":"3.5.0"}
</pre>
<p>Both members must report the same cluster version.</p>
</body></html>"""

DOCKER_DOC = b"""<!doctype html><html><head><title>The Docker Engine version endpoint</title></head>
<body><h1>The Docker Engine version endpoint</h1>
<p>A healthy daemon answers with a document such as:</p>
<pre>
{"Version":"24.0.7","ApiVersion":"1.43","GitCommit":"afdd53b","GoVersion":"go1.20.10"}
</pre>
<p>ApiVersion is the highest version the daemon accepts.</p>
</body></html>"""

SPRING_DOC = b"""<!doctype html><html><head><title>Spring Cloud Config server responses</title></head>
<body><h1>Spring Cloud Config server responses</h1>
<p>A configuration request returns an envelope like this sample:</p>
<pre>
{"name":"application","profiles":["default"],"label":null,
 "propertySources":[{"name":"app","source":{"a":"b"}}]}
</pre>
<p>The propertySources array carries the resolved values.</p>
</body></html>"""

FPM_DOC = b"""<!doctype html><html><head><title>PHP-FPM status page format</title></head>
<body><h1>PHP-FPM status page format</h1>
<p>The status page is plain text and starts like this sample:</p>
<pre>
pool:                 www
process manager:      dynamic
accepted conn:        42
</pre>
<p>Enable it only on a protected location.</p>
</body></html>"""

CONSUL_DOC = b"""<!doctype html><html><head><title>Consul agent self reference</title></head>
<body><h1>Consul agent self reference</h1>
<p>The agent/self document groups its answer like this sample:</p>
<pre>{"Config": {}, "DebugConfig": {}, "Coord": {"Adjustment": 0},
 "Member": {"Name": "node-1"}}</pre>
</body></html>"""

CACHE_KEYS_DOC = b"""<!doctype html><html><head><title>Reading a gateway configuration dump</title></head>
<body><h1>Reading a gateway configuration dump</h1>
<p>The configuration dump groups its entries into three maps:</p>
<pre>{"routers": {}, "middlewares": {}, "services": {}}</pre>
</body></html>"""

HYSTRIX_DOC = b"""<!doctype html><html><head><title>Consuming a Hystrix metrics stream</title></head>
<body><h1>Consuming a Hystrix metrics stream</h1>
<p>The stream keeps the connection alive with frames shaped exactly like
<code>data: {"type":"ping"}</code> every few seconds.</p>
</body></html>"""

ES_DOC = b"""<!doctype html><html><head><title>Reading the Elasticsearch root response</title></head>
<body><h1>Reading the Elasticsearch root response</h1>
<p>A version 7 node answers with a document containing tagline and
lucene_version, for example:</p>
<pre>
{"cluster_name":"prod","version":{"number":"7.17.9","lucene_version":"8.11.1"},
 "tagline":"You Know, for Search"}
</pre>
</body></html>"""

JOLOKIA_DOC = b"""<!doctype html><html><head><title>Jolokia agent version payload</title></head>
<body><h1>Jolokia agent version payload</h1>
<p>The /version handler returns a document such as:</p>
<pre>{"agentId": "10.0.0.7-1099", "agentVersion": "1.7.2",
 "config": {"discoveryEnabled": "true"}}</pre>
</body></html>"""

COUCH_DOC = b"""<!doctype html><html><head><title>Getting started with CouchDB</title></head>
<body><h1>Getting started with CouchDB</h1>
<p>Open the welcome page and you will see the greeting "couchdb": "Welcome"
together with the build version and uuid.</p>
</body></html>"""

DECOYS = [
    ("/blog/self-hosted-api-cheatsheet", MULTI,
     "one page naming ALL 14 products and their field names in prose (the "
     "case the batch's per-product decoys do not cover)"),
    ("/docs/openapi-sample", OPENAPI_DOC,
     "OpenAPI tutorial quoting a complete minimal spec"),
    ("/blog/s3-pagination", S3_DOC,
     "S3 pagination article that links a raw ListBucketResult sample"),
    ("/blog/s3-listing-sample.txt", S3_SAMPLE,
     "the linked text/plain sample itself (raw XML, as docs hosts serve it)"),
    ("/handbook/graphql-introspection", GRAPHQL_DOC,
     "GraphQL handbook showing an introspection answer"),
    ("/notes/etcd-version-check", ETCD_DOC,
     "etcd runbook quoting the /version output"),
    ("/kb/docker-version-json", DOCKER_DOC,
     "Docker reference page quoting /version JSON"),
    ("/tutorials/spring-config-server", SPRING_DOC,
     "Spring Cloud Config tutorial quoting the envelope"),
    ("/blog/php-fpm-tuning", FPM_DOC,
     "PHP-FPM tuning post quoting the status page"),
]

CHALLENGES = {
    "elasticsearch-root": (ES_DOC, "Elasticsearch root-response tutorial"),
    "s3-listing": (S3_SAMPLE, "raw ListBucketResult sample served as text/plain"),
    "graphql-introspection": (GRAPHQL_DOC, "introspection payload in a handbook"),
    "openapi-spec": (OPENAPI_DOC, "minimal spec in an OpenAPI tutorial"),
    "kubernetes-api": (K8S_DOC, "discovery-field reference page"),
    "consul-agent": (CONSUL_DOC, "agent/self section reference"),
    "etcd-version": (ETCD_DOC, "runbook quoting /version output"),
    "docker-engine-api": (DOCKER_DOC, "reference page quoting /version JSON"),
    "php-fpm-status": (FPM_DOC, "status-page format documentation"),
    "jolokia-agent": (JOLOKIA_DOC, "agent version payload reference"),
    "spring-config-server": (SPRING_DOC, "config-envelope tutorial sample"),
    "couchdb-welcome": (COUCH_DOC, "CouchDB getting-started prose"),
    "traefik-rawdata": (CACHE_KEYS_DOC, "gateway config-key comparison"),
    "hystrix-stream": (HYSTRIX_DOC, "stream-consumer protocol note"),
}


def fake_finding(route: str, body: bytes) -> dict:
    formats = pe.detect_body_formats(body)
    # The review harness models the served content type honestly: a .txt
    # sample is text/plain, every other page is text/html. Marking the raw XML
    # sample as HTML (the first draft of this harness did) would have hidden
    # the exact case Task 2 asks about.
    content_type = "text/plain" if route.endswith(".txt") else "text/html"
    raw = {"response": {"anon": {"status": 200, "content_type": content_type,
                                 "final_url": "http://127.0.0.1" + route,
                                 "formats": formats, "forms": [], "params": [],
                                 "json_keys": [], "headers": {
                                     "content-type": content_type},
                                 "length": len(body), "title": "", "error": None},
            "auth": None, "classification": "public", "modes": "anon"},
            "sources": ["endpoint"], "url": "http://127.0.0.1" + route}
    return {"kind": "endpoint", "value": "127.0.0.1" + route,
            "hostname": "127.0.0.1", "endpoint_path": route,
            "raw_json": json.dumps(raw)}, formats


def score(pb, finding, model):
    return pe._score_with(
        pb, "endpoint", None, pe.keywords_of(pb.trigger.indicator),
        pe.keywords_of(pb.trigger.context or ""), pe._main_tokens(finding),
        set(pe._TOKEN_RE.findall(str(finding.get("raw_json") or "").lower())),
        model=model, evidence=pe._finding_evidence(finding),
        evidence_fields=pe._finding_evidence_fields(finding),
        identity_tokens=pe._tech_identity_tokens(finding))


def main() -> int:
    pbs = pe.load_playbooks()
    db_path = PROJECTS_DIR / "cybergym-batch" / "project.db"
    real: list[dict] = []
    if db_path.exists():
        scans = db.list_scans(db_path, limit=1)
        if scans:
            real = db.get_scan_findings(db_path, scans[0]["id"])
    model = pe.build_corpus_model(pbs)

    # Build every reviewer finding, and include them in the population df so
    # a token that appears on a doc page is "common in this scan" exactly as
    # it would be during a real scan of a documentation host.
    built = []
    for route, body, why in DECOYS:
        f, formats = fake_finding(route, body)
        built.append((route, body, why, f, formats))
    challenge_built = {}
    for name, (body, why) in CHALLENGES.items():
        f, formats = fake_finding("/challenge/" + name, body)
        challenge_built[name] = (body, why, f, formats)

    all_findings = real + [b[3] for b in built] + [c[2] for c in challenge_built.values()]
    evs = [None if pe._leading_kind(f) else pe._finding_evidence(f) for f in all_findings]
    fdf: dict[str, int] = {}
    for ev in evs:
        for tok in ev or ():
            fdf[tok] = fdf.get(tok, 0) + 1
    model["finding_df"] = fdf
    model["finding_n"] = sum(1 for ev in evs if ev is not None)

    owners: dict[str, list[str]] = {name: [] for name in NEW_FORMATS}
    for pb in pbs:
        for name in model["trigger_formats"].get(pb.id, ()):
            owners.setdefault(name, []).append(pb.id)

    out: dict = {"library": len(pbs), "real_findings": len(real),
                 "decoy_pages": len(built), "challenges": len(challenge_built),
                 "decoys": [], "challenge_results": [], "exclude_scan": [],
                 "fragility": {}}

    print(f"library={len(pbs)} real_findings={len(real)}")

    # ---- Task 2: adversarial decoys -------------------------------------
    print("\n== DECOYS (new, reviewer-authored) ==")
    for route, body, why, finding, formats in built:
        fires = []
        for pb in pbs:
            s, matched = score(pb, finding, model)
            if s >= pe.SUGGEST_THRESHOLD:
                fires.append({"playbook": pb.id, "score": round(s, 4),
                              "matched": matched})
        fires.sort(key=lambda r: -r["score"])
        out["decoys"].append({"route": route, "why": why,
                              "formats_detected": formats, "fires": fires})
        print(f"\n{route}: formats={formats}")
        for r in fires:
            print(f"   FP {r['playbook']:52} {r['score']:.4f} {r['matched']}")
        if not fires:
            print("   no suggestion")

    # ---- Task 3: challenge every new strong format -----------------------
    print("\n== FORMAT CHALLENGE (14 new strong formats) ==")
    for name in NEW_FORMATS:
        body, why, finding, formats = challenge_built[name]
        detected = name in formats
        fires = []
        for pb in owners.get(name, []):
            q = next((x for x in pbs if x.id == pb), None)
            if q is None:
                continue
            s, matched = score(q, finding, model)
            if s >= pe.SUGGEST_THRESHOLD:
                fires.append({"playbook": pb, "score": round(s, 4)})
        out["challenge_results"].append({
            "format": name, "page": why, "detected": detected,
            "owner_drafts": owners.get(name, []), "fires": fires})
        print(f"{'HIT ' if detected else 'MISS'} {name:24} {why:44} "
              f"fires={[f['playbook'] for f in fires]}")

    # ---- Task 4: exclude blind spot over the FULL library ----------------
    print("\n== EXCLUDE SCAN (full library) ==")
    for pb in pbs:
        mentioned = pe._playbook_body_formats(pb)
        if not mentioned:
            continue
        ex = " ".join(str(e or "") for e in (pb.exclude or [])).lower()
        if not ex:
            continue
        dropped = sorted({
            name for name in mentioned
            if any(ph in ex for ph in pe.BODY_FORMATS.get(name, {}).get("phrases", ()))})
        if not dropped:
            continue
        trig = set(model["trigger_formats"].get(pb.id, ()))
        entry = {"playbook": pb.id, "exclude": pb.exclude,
                 "mentioned": sorted(mentioned), "dropped": dropped,
                 "trigger_formats": sorted(trig),
                 "self_suppressed": sorted(set(dropped) & trig)}
        out["exclude_scan"].append(entry)
        print(f"{pb.id:52} exclude={pb.exclude} dropped={dropped} "
              f"trigger={sorted(trig)} SELF={entry['self_suppressed']}")
    if not out["exclude_scan"]:
        print("no playbook with an exclude entry mentions any body format")

    # ---- Task 5: elasticsearch fragility --------------------------------
    print("\n== FRAGILITY: elasticsearch-unauth-api ==")
    es = next(p for p in pbs if p.id == "elasticsearch-unauth-api")
    esf = next(f for f in real if "/es/" in str(f.get("value")))
    base_score, matched = score(es, esf, model)
    inv = model["inventory"][es.id]
    ev = pe._finding_evidence(esf)
    contrib = []
    for tok, (w, cls) in inv.items():
        if tok not in ev:
            continue
        spec = min(pe._specificity(model["df"], model["n"], tok),
                   pe._population_specificity(fdf, model["finding_n"], tok))
        p = min(pe.EVIDENCE_MAX, pe.EVIDENCE_BASE * spec ** pe.SPECIFICITY_EXPONENT
                * w * pe.EVIDENCE_CLASS_MULTIPLIER.get(cls, 1.0) * ev[tok])
        contrib.append({"token": tok, "weight": w, "class": cls,
                        "specificity": round(spec, 6), "p": round(p, 8)})
    print("score", base_score, "margin", base_score - pe.SUGGEST_THRESHOLD,
          "matched", matched)
    print("inventory", {k: v for k, v in inv.items()})
    print("contrib", contrib)

    def with_base(delta: float) -> float:
        old = pe.EVIDENCE_BASE
        pe.EVIDENCE_BASE = old * (1 + delta)
        try:
            return score(es, esf, model)[0]
        finally:
            pe.EVIDENCE_BASE = old

    def with_df(extra: int) -> float:
        # one more playbook naming cluster_name / one more finding carrying it
        saved_df = dict(model["df"])
        saved_n = model["n"]
        saved_fdf = dict(model["finding_df"])
        saved_fn = model["finding_n"]
        model["df"]["param:cluster_name"] = saved_df.get("param:cluster_name", 0) + extra
        model["n"] = saved_n + extra
        model["finding_df"]["param:cluster_name"] = (
            saved_fdf.get("param:cluster_name", 0) + extra)
        model["finding_n"] = saved_fn + extra
        try:
            return score(es, esf, model)[0]
        finally:
            model["df"] = saved_df
            model["n"] = saved_n
            model["finding_df"] = saved_fdf
            model["finding_n"] = saved_fn

    frag = {
        "score": base_score, "threshold": pe.SUGGEST_THRESHOLD,
        "margin": base_score - pe.SUGGEST_THRESHOLD,
        "relative_margin": (base_score / pe.SUGGEST_THRESHOLD) - 1,
        "base_minus_0.1pct": with_base(-0.001),
        "base_minus_0.2pct": with_base(-0.002),
        "base_minus_1pct": with_base(-0.01),
        "df_plus_1": with_df(1),
        "inventory": {k: list(v) for k, v in inv.items()},
        "contrib": contrib,
        "format_token_in_inventory": any(t.startswith("body:") for t in inv),
        "trigger_formats": sorted(model["trigger_formats"].get(es.id, ())),
        "format_detected_in_finding": "body:elasticsearch-root" in ev,
    }
    out["fragility"] = frag
    for k in ("base_minus_0.1pct", "base_minus_0.2pct", "base_minus_1pct",
              "df_plus_1"):
        print(f"  {k}: {frag[k]:.6f}")

    (OUT / "results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    out["summary"] = {
        "decoy_pages": len(built),
        "decoy_pages_with_fp": sum(1 for d in out["decoys"] if d["fires"]),
        "decoy_fp_suggestions": sum(len(d["fires"]) for d in out["decoys"]),
        "new_drafts_fired_on_one_page": sum(
            1 for d in out["decoys"] if d["route"].endswith("cheatsheet")
            for f in d["fires"] if f["playbook"].startswith("cybergym-")),
        "challenges_detected": sum(1 for c in out["challenge_results"] if c["detected"]),
        "challenges_with_draft_fire": sum(1 for c in out["challenge_results"] if c["fires"]),
        "exclude_playbooks_scanned": len(pbs),
        "exclude_blind_spots": sum(1 for e in out["exclude_scan"] if e["dropped"]),
    }
    print("\nsummary", json.dumps(out["summary"]))
    print("\nwrote", OUT / "results.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
