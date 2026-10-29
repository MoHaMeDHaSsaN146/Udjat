"""Throwaway: print the fixture records that name the five duplicate bands."""
import json
from pathlib import Path

d = json.loads(Path("labs/matrix-all/fixtures.json").read_text(encoding="utf-8"))
keys = ("id", "format", "path", "expect", "top_draft", "class_key",
        "behavioral", "roles")
for c in d["classes"]:
    blob = json.dumps(c)
    if any(w in blob for w in ("etcd", "crossdomain", "graphql-suggestions",
                               "saml", "cors")):
        print(json.dumps({k: c.get(k) for k in keys}, ensure_ascii=False))
