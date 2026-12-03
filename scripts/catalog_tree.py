"""Render the research catalog as a standalone HTML tree.

Root = WSTG category, branch = source, leaf = pattern.  A pattern's category is
read from its mapping (a capability's ``CATEGORY`` constant or a playbook's
``category:``); mappings that cover several categories are ``MULTI`` and
dossiers without a machine-readable category stay ``UNCLASSIFIED`` rather than
being guessed.

Colour is the catalog status: implemented (green), dossier (amber),
reference_only (grey).  A dot marks the nine implementations and the dossiers
added during the 2026-12 reading waves.
"""
from __future__ import annotations

import argparse
import html
import re
from collections import Counter, defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "app" / "data" / "research_sources.yaml"
DEFAULT_OUT = ROOT / "docs" / "catalog-tree.html"

ORDER = ("INFO", "CONFIG", "IDENT", "AUTHN", "AUTHZ", "SESS", "INPVAL",
         "ERR", "CRYPT", "CRYPST", "BUSLOGIC", "CLIENT", "MULTI",
         "UNCLASSIFIED", "REFERENCE")
LABELS = {
    "INFO": "Information gathering", "CONFIG": "Configuration",
    "IDENT": "Identity management", "AUTHN": "Authentication",
    "AUTHZ": "Authorization", "SESS": "Session management",
    "INPVAL": "Input validation", "ERR": "Error handling",
    "CRYPT": "Cryptography", "CRYPST": "Cryptography",
    "BUSLOGIC": "Business logic", "CLIENT": "Client-side",
    "MULTI": "Cross-category engine checks",
    "UNCLASSIFIED": "Dossiers without a machine-readable category",
    "REFERENCE": "Reference-only catalogue rows",
}
NEW_IMPLEMENTED = {
    "headless-browser", "encoding-transformations",
    "external-variable-modification", "tabnabbing", "css-injection",
    "orm-leak", "unicode-codepoint-truncation", "h2c-smuggling",
    "a2a-agent-card",
}

MODULE_CATEGORY = re.compile(r'^CATEGORY\s*=\s*"([A-Z]+)"', re.M)
VALID = frozenset(ORDER)
ALIASES = {"API": "CONFIG", "SERVER": "CONFIG", "CRYPT": "CRYPST"}


def _normalise(category: str) -> str:
    category = ALIASES.get(category, category)
    return category if category in VALID else "MULTI"


def category_for(mapping: str) -> str:
    if not mapping:
        return "REFERENCE"
    path = ROOT / mapping
    if mapping.endswith(".py") and path.exists():
        match = MODULE_CATEGORY.search(path.read_text(encoding="utf-8", errors="replace"))
        if match:
            return _normalise(match.group(1))
        if mapping.startswith("app/browser"):
            return "CLIENT"
        if mapping.startswith("app/collectors"):
            return "INFO"
        if mapping.startswith("app/checks.py") or mapping.startswith("app/active_web.py"):
            return "MULTI"
        if mapping.startswith("app/desync.py"):
            return "CONFIG"
        if mapping.startswith("app/authz_matrix.py"):
            return "AUTHZ"
        if mapping.startswith("app/nvd_feed.py") or mapping.startswith("app/watchlist"):
            return "REFERENCE"
        return "MULTI"
    if mapping.endswith((".yaml", ".yml")) and path.exists():
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            category = str(data.get("category") or "").upper()
            if category:
                return _normalise(category)
        except yaml.YAMLError:
            pass
        return "MULTI"
    if mapping.startswith("docs/CHECK_DOSSIER"):
        return "UNCLASSIFIED"
    return "UNCLASSIFIED" if mapping else "REFERENCE"


def is_new(pattern: dict) -> bool:
    if pattern["name"] in NEW_IMPLEMENTED:
        return True
    if pattern.get("status") != "dossier":
        return False
    for reference in pattern.get("references") or []:
        if str(reference.get("date_added") or "") >= "2026-12-01":
            return True
    return False


def load() -> list[dict]:
    data = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    rows: list[dict] = []
    for source in data["sources"]:
        for pattern in source.get("patterns") or []:
            rows.append({
                "source": source["id"],
                "source_name": source.get("name") or source["id"],
                "name": pattern["name"],
                "status": pattern["status"],
                "mapping": pattern.get("mapping") or "",
                "category": category_for(pattern.get("mapping") or ""),
                "new": is_new(pattern),
                "note": pattern.get("note") or "",
            })
    return rows


CSS = """
:root{--bg:#0f172a;--panel:#111c33;--line:#24324d;--text:#e6edf7;
--muted:#93a4c0;--green:#2fbf71;--amber:#e0a526;--grey:#7b879b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;padding:28px}
h1{font-size:26px;margin:0 0 6px}p.sub{color:var(--muted);margin:0 0 18px}
.legend{display:flex;gap:18px;flex-wrap:wrap;margin:0 0 20px;color:var(--muted)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.green{background:var(--green)}.amber{background:var(--amber)}.grey{background:var(--grey)}
.new{color:#7dd3fc;font-weight:700}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:22px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:10px 16px;min-width:120px}.card b{display:block;font-size:22px}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;
margin:8px 0;padding:8px 12px}details details{background:#0d1729}
summary{cursor:pointer;font-weight:600}summary .count{color:var(--muted);font-weight:400}
details details summary{font-weight:500;color:#c7d2e5}
ul.pats{list-style:none;margin:6px 0 4px;padding:0 0 0 6px}
ul.pats li{padding:3px 0;border-bottom:1px dashed #1d2a42;display:flex;
gap:10px;align-items:baseline}ul.pats li:last-child{border:0}
.badge{font-size:11px;text-transform:uppercase;letter-spacing:.04em;
padding:1px 7px;border-radius:99px;border:1px solid}
.badge.implemented{color:var(--green);border-color:var(--green)}
.badge.dossier{color:var(--amber);border-color:var(--amber)}
.badge.reference_only{color:var(--grey);border-color:var(--grey)}
.map{color:var(--muted);font-size:12px;margin-left:auto;max-width:46%;
overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.note{color:var(--muted);font-size:12px;display:block;margin:2px 0 0 0}
footer{color:var(--muted);margin-top:26px;font-size:12px}
"""


def render(rows: list[dict]) -> str:
    counts = Counter(row["status"] for row in rows)
    by_category: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_category[row["category"]].append(row)
    categories = [key for key in ORDER if key in by_category]
    categories += sorted(key for key in by_category if key not in ORDER)
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<title>Udjat catalog tree — 133 patterns</title>",
        f"<style>{CSS}</style></head><body>",
        f"<h1>Udjat research catalog — {len(rows)} patterns</h1>",
        "<p class=\"sub\">Root: WSTG category &rarr; source &rarr; pattern. "
        "Status is the catalog status, not a verdict.</p>",
        "<div class=\"cards\">",
        f"<div class=\"card\"><b>{len(rows)}</b>patterns</div>",
        f"<div class=\"card\"><b>{counts.get('implemented', 0)}</b>implemented</div>",
        f"<div class=\"card\"><b>{counts.get('dossier', 0)}</b>dossier</div>",
        f"<div class=\"card\"><b>{counts.get('reference_only', 0)}</b>reference only</div>",
        f"<div class=\"card\"><b>{sum(1 for r in rows if r['new'])}</b>new in reading waves</div>",
        "</div>",
        "<div class=\"legend\">",
        "<span><i class=\"dot green\"></i>implemented</span>",
        "<span><i class=\"dot amber\"></i>dossier (manual)</span>",
        "<span><i class=\"dot grey\"></i>reference only</span>",
        "<span class=\"new\">&#9679; added during the 2026-12 reading waves</span>",
        "</div>",
    ]
    for category in categories:
        group = by_category[category]
        label = LABELS.get(category, category)
        parts.append(f"<details><summary>{html.escape(label)} "
                     f"<span class=\"count\">— {len(group)} patterns</span></summary>")
        by_source: dict[str, list[dict]] = defaultdict(list)
        for row in group:
            by_source[row["source"]].append(row)
        for source in sorted(by_source):
            patterns = sorted(by_source[source], key=lambda r: (r["status"], r["name"]))
            parts.append(f"<details><summary>{html.escape(source)} "
                         f"<span class=\"count\">— {len(patterns)}</span></summary>"
                         "<ul class=\"pats\">")
            for row in patterns:
                marker = " <span class=\"new\">&#9679;</span>" if row["new"] else ""
                note = (f"<span class=\"note\">{html.escape(row['note'][:220])}</span>"
                        if row["note"] else "")
                parts.append(
                    "<li><span class=\"badge "
                    f"{row['status']}\">{html.escape(row['status'].replace('_', ' '))}</span>"
                    f"<span>{html.escape(row['name'])}{marker}{note}</span>"
                    f"<span class=\"map\" title=\"{html.escape(row['mapping'])}\">"
                    f"{html.escape(row['mapping'])}</span></li>")
            parts.append("</ul></details>")
        parts.append("</details>")
    parts.append("<footer>Generated from app/data/research_sources.yaml by "
                 "scripts/catalog_tree.py. Categories come from the mapped "
                 "capability/playbook; MULTI and UNCLASSIFIED are stated, not guessed."
                 "</footer></body></html>")
    return "\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    rows = load()
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render(rows), encoding="utf-8")
    print(f"wrote {target}: {len(rows)} patterns, "
          f"{Counter(r['status'] for r in rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
