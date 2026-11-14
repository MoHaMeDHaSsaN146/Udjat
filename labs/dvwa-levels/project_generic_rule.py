"""Projection only: would a route-scoped generic-field rule recover the misses?

The bridge (scan._bridge_form_inputs) asks _input_candidates for the inputs of
an endpoint, then _input_playbook maps each one to a probe class. Generic field
names are dropped before that mapping, which is why DVWA's reflected-XSS
(`name`), brute-force (`username`) and DOM-XSS (`default`) pages never queue a
probe.

This script does NOT change app/scan.py. It calls the real _input_candidates,
then applies the proposed rule in the test only, and reports what would change.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import scan  # noqa: E402

# Route words that name a vulnerability class. A page whose PATH says "this is
# the XSS exercise" is the one place where a field called `name` is mechanism
# evidence rather than a label.
VULN_ROUTE_RE = None
import re  # noqa: E402

VULN_ROUTE_RE = re.compile(
    r"(?:^|/)(?:xss|sqli|sql|blind|brute|force|login|fi|lfi|rfi|upload|"
    r"csrf|redirect|exec|cmd|inject|traversal|ssrf|xxe|deserial|include)"
    r"(?:[_\-.]|/|$)", re.I)


def rows():
    """Representative endpoint-inventory rows (shape taken from DVWA captures)."""
    def row(path, fields, params=(), query=""):
        return {"path": path, "params": list(params), "query": query,
                "forms": [{"fields": [{"name": n, "type": t} for n, t in fields],
                           "action": path, "method": "get"}]}
    return [
        ("xss_r", row("/vulnerabilities/xss_r/", [("name", "text")])),
        ("xss_d", row("/vulnerabilities/xss_d/", [("default", "select")])),
        ("brute", row("/vulnerabilities/brute/",
                      [("username", "text"), ("password", "password")])),
        ("sqli (lone id)", row("/vulnerabilities/sqli/", [("id", "text")])),
        ("fi", row("/vulnerabilities/fi/", [], params=[{"name": "page"}],
                   query="page=include.php")),
        # --- controls: ordinary application pages that must stay silent ---
        ("blog search", row("/search", [("q", "text")])),
        ("contact form", row("/contact", [("name", "text"),
                                          ("email", "email"),
                                          ("message", "textarea")])),
        ("newsletter", row("/newsletter", [("name", "text"),
                                           ("email", "email")])),
        ("comment box", row("/post/42/comment", [("author", "text"),
                                                 ("body", "textarea")])),
        ("profile", row("/account/profile", [("name", "text"),
                                             ("email", "email")])),
    ]


def proposed(row):
    """_input_candidates, but a generic field survives when the route names a
    vulnerability class. Everything else is unchanged."""
    out = scan._input_candidates(row)
    have = {c["name"].lower() for c in out}
    route_says_vuln = bool(VULN_ROUTE_RE.search(row.get("path") or ""))
    if not route_says_vuln:
        return out
    for form in row.get("forms") or ():
        for f in form.get("fields") or ():
            name = str(f.get("name") or "").strip()
            ftype = str(f.get("type") or "text").lower()
            if not name or ftype in ("hidden", "submit", "button", "reset",
                                     "image", "password", "select"):
                continue
            if name.lower() in have:
                continue
            have.add(name.lower())
            out.append({"name": name, "type": ftype,
                        "action": form.get("action") or row.get("path"),
                        "method": form.get("method") or "get",
                        "action_path": row.get("path"), "post_fields": []})
    return out


print(f"{'route':16s} {'now':42s} {'proposed'}")
print("-" * 100)
for label, r in rows():
    a = [(c["name"], scan._input_playbook(c["name"], c["type"])) for c in scan._input_candidates(r)]
    b = [(c["name"], scan._input_playbook(c["name"], c["type"])) for c in proposed(r)]
    fa = ", ".join(f"{n}->{p or '-'}" for n, p in a) or "(none)"
    fb = ", ".join(f"{n}->{p or '-'}" for n, p in b) or "(none)"
    mark = "" if fa == fb else "   <== CHANGED"
    print(f"{label:16s} {fa:42s} {fb}{mark}")
