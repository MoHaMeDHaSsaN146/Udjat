"""Spot-check shipped playbooks against synthetic findings (before/after)."""
from __future__ import annotations
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from app import playbook_engine as pe  # noqa: E402

LIB = {pb.id: pb for pb in pe.load_playbooks()}
CASES = [
    ("lfi-traversal-probe", "/download?file=report.pdf", "/download"),
    ("ssrf-oob-probe", "/fetch?url=https://internal.example", "/fetch"),
    ("open-redirect-probe", "/login?next=/home", "/login"),
    ("sqlmap-injection-probe", "/item?id=1", "/item"),
    ("cors-live-probe", "access-control-allow-origin *", None),
    ("graphql-introspection-exposure", "/graphql", "/graphql"),
    ("xxe-oob-probe", "/sitemap.xml", "/sitemap.xml"),
    ("command-injection-probe", "/tools/ping?host=127.0.0.1", "/tools/ping"),
    ("oauth-redirect-uri-check", "/oauth/authorize?redirect_uri=x&response_type=code",
     "/oauth/authorize"),
    ("session-fixation-check", "/login", "/login"),
    ("http-methods-xst", "OPTIONS allowed on live host", None),
    ("jwt-alg-none-bypass", "JWT token found in Authorization header", None),
]


def legacy(pb, f):
    ind = pe.keywords_of(pb.trigger.indicator)
    for t in pb.keywords:
        if t not in ind:
            ind.append(t)
    ctx = pe.keywords_of(pb.trigger.context)
    return pe._score_with(pb, str(f.get("kind", "")), None, ind, ctx,
                          pe._main_tokens(f),
                          set(pe._TOKEN_RE.findall(f["raw_json"].lower())))


print("| playbook | before | after | still below? |")
print("|---|---|---|---|")
for pid, value, path in CASES:
    pb = LIB[pid]
    f = {"id": 1, "hostname": "example.test", "kind": "endpoint",
         "value": value, "endpoint_path": path, "category": "CONFIG",
         "raw_json": "{}"}
    b = legacy(pb, f)[0]
    a = pe.match_score(pb, f)[0]
    print(f"| {pid} | {b:.2f} | {a:.2f} | {'YES' if a < pe.SUGGEST_THRESHOLD else 'no'} |")
