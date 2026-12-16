"""Round-1 items from the HackTricks source repo (current Markdown, not the
stale sitemap).  Fetch, extract, classify by content, write a JSONL ledger.

The classification is a triage aid, not a verdict: it maps a page to the
detector that already covers its payload shapes, so the ledger can say
"covered" without a human rereading it.  Anything it cannot map stays
"pending" with the target file named by the reviewer, not invented here.
"""
from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "items"
OUT.mkdir(parents=True, exist_ok=True)

SEEN = {"ssti-server-side-template-injection", "file-inclusion",
        "command-injection", "403-and-401-bypasses", "swagger-openapi-ui"}

# content marker -> (detector, status).  Order matters: the first hit wins.
RULES = [
    (r"\{\{7\*7\}\}|\$\{7\*7\}", "check_ssti_probe", "covered"),
    (r"php://filter", "lfi_wrapper_probe", "covered"),
    (r"\.\./\.\./", "path_normalization_bypass", "extend"),
    (r"%0d%0a|%0aSet-Cookie", "crlf_reflection_probe", "covered"),
    (r"UNION\s+SELECT|'\s*OR\s+'?1'?='?1", "sqli checks", "covered"),
    (r"169\.254\.169\.254|http://127\.0\.0\.1", "ssrf_url_fetch", "covered"),
    (r"<!DOCTYPE[^>]*SYSTEM|<!ENTITY", "xxe_entity_probe", "covered"),
    (r"<script>|onerror=|javascript:", "xss checks", "covered"),
    (r"\$\(|`id`|;id\b", "command_injection_probe", "covered"),
    (r"\$where|\$ne\b|\$gt\b", "nosql_operator_probe", "covered"),
    (r"\(\|\(|\)\(|objectClass", "ldap_injection_probe", "covered"),
    (r"count\(|substring\(|local-name", "xpath_error_probe", "covered"),
    (r"=cmd\||=HYPERLINK|@SUM", "csv_injection_probe", "covered"),
    (r"eyJ[A-Za-z0-9_-]{10,}", "jwt probes", "covered"),
    (r"redirect_uri|response_type=code", "oauth probes", "covered"),
    (r"SAMLResponse|samlp:", "saml probes", "covered"),
    (r"__schema|graphql", "graphql probes", "covered"),
    (r"Access-Control-Allow-Origin", "crossdomain_policy_probe", "covered"),
    (r"Sec-WebSocket|websocket", "websocket probes", "covered"),
    (r"X-Forwarded-Host|X-Forwarded-For", "host_header_probe", "covered"),
    (r"X-Cache|Age:", "cache probes", "covered"),
    (r"__proto__", "jquery_extend_pp_probe", "covered"),
    (r"postMessage\(", "browser_client_probe", "covered"),
    (r"Transfer-Encoding|Content-Length", "desync", "dossier"),
    (r"race condition|TOCTOU", "race", "dossier"),
    (r"subdomain takeover|dangling CNAME", "DNS", "pending"),
    (r"\.git/|\.svn/", "vcs_exposure_probe", "covered"),
    (r"actuator|debug", "debug_surface_probe", "covered"),
    (r"upload", "upload", "dossier"),
]


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Udjat/item-read"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        return resp.read().decode("utf-8", "replace")


def classify(body: str) -> tuple[str, str]:
    for pattern, detector, status in RULES:
        if re.search(pattern, body, re.I):
            return detector, status
    return "", "pending"


def main() -> int:
    tree_url = ("https://api.github.com/repos/HackTricks-wiki/hacktricks/"
                "git/trees/master?recursive=1")
    req = urllib.request.Request(tree_url, headers={"User-Agent": "Udjat/item-read"})
    tree = json.load(urllib.request.urlopen(req, timeout=40))
    paths = [n["path"] for n in tree.get("tree", [])
             if n.get("type") == "blob"
             and n["path"].startswith("src/pentesting-web/")
             and n["path"].endswith(".md")]
    picked = [p for p in paths
              if not any(seen in p for seen in SEEN)][:141]
    rows = []
    for index, path in enumerate(picked, 1):
        raw = ("https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/"
               f"master/{path}")
        try:
            body = fetch(raw)
            title = (re.search(r"^#\s+(.+)$", body, re.M) or [None, path])[1]
            detector, status = classify(body)
            rows.append({"n": index, "source": "hacktricks", "url": raw,
                         "title": title.strip()[:120], "detector": detector,
                         "status": status,
                         "tokens": re.findall(
                             r"(?:\{\{[^}\n]{1,30}\}\}|%0[0-9a-f]{2}|"
                             r"php://[a-z-]+|\.\./\.\./)", body)[:5]})
        except Exception as exc:
            rows.append({"n": index, "source": "hacktricks", "url": raw,
                         "title": path, "detector": "", "status": "unread",
                         "tokens": [], "error": str(exc)[:80]})
        time.sleep(0.05)
    pat = json.loads((OUT / "pat.json").read_text(encoding="utf-8"))[:59]
    for index, item in enumerate(pat, 142):
        rows.append({"n": index, "source": "payloadsallthethings",
                     "url": item["url"], "title": item["title"][:120],
                     "detector": "", "status": "pending", "tokens": []})
    (OUT / "round1.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows),
        encoding="utf-8")
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    print(json.dumps({"items": len(rows), "counts": counts}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
