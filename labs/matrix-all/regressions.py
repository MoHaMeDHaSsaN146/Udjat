"""Permanent regressions for the doc-copy guard (added 2026-10-28).

Three engine changes in this round are only trustworthy if the matrix keeps
measuring them after the round ends, so the two cases the last independent
review built as one-off adversarial files become ordinary matrix classes:

  matrix-regression:doc-route-real-passwd
      A REAL /etc/passwd (seven service accounts) exposed on a route that
      reads as documentation because it names a CVE. The doc-route guard used
      to suppress the passwd-file format on that route and the page produced
      ZERO suggestions; the format is now allowed when the body carries the
      artifact's own structure (several colon records). The decoy is the same
      route shape quoting a two-line fragment, which must stay clean.

  matrix-regression:doc-route-real-reset-form
      A REAL password-reset form on a /docs/ route. The reset override is the
      one rule that may suggest from the route alone, so the doc guard bounded
      it; the bound now admits a page that actually serves a form with an
      email/password field. The decoy is a docs page that shows an escaped
      sample form, which must stay clean.

  matrix-regression:openapi-yaml-paste / openapi-json-annotated-example
      The OpenAPI YAML recognition fix (added for the lookalike lab) admitted
      two pastes: a text/plain YAML snippet on a neutral route and an
      application/json "example" document whose root carries a non-spec key.
      A served spec is a document media type (or a route that names the
      artifact) and, for JSON, a conforming root. The EXACT/RENAMED routes are
      the genuine spec and must keep firing.

`fixtures.json` is a generated file; this module is the durable input that the
installer merges into it, so re-running the harvest cannot silently drop these
classes.

    python labs/matrix-all/regressions.py          # install / refresh
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures.json"

SOURCE = "matrix-regression"

PASSWD_REAL = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "mysql:x:101:102:MySQL Server:/nonexistent:/bin/false\n"
    "deploy:x:1000:1000:Deploy:/home/deploy:/bin/bash\n"
)

PASSWD_FRAGMENT = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)

RESET_FORM = """<!doctype html><html><head><title>Reset your password</title></head>
<body><h1>Reset your password</h1>
<p>Enter the address you signed up with and we will send a reset link.</p>
<form method="post" action="/docs/password-reset">
<input name="email" type="email" placeholder="you@example.test">
<button type="submit">Send reset link</button></form></body></html>"""

RESET_FORM_GUIDE = """<!doctype html><html><head><title>Reset form reference</title></head>
<body><h1>The reset form</h1>
<p>Our reset endpoint answers with this form. The sample below is escaped on
purpose so it is not a live form on this page:</p>
<pre>&lt;form method="post" action="/docs/password-reset"&gt;
&lt;input name="email" type="email"&gt;&lt;button&gt;Send reset link&lt;/button&gt;
&lt;/form&gt;</pre>
<p>A real endpoint returns the form itself, not this listing.</p></body></html>"""

SPEC_YAML = """openapi: 3.0.3
info:
  title: Orders API
  version: 2.1.0
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      summary: list orders
  /orders/{id}:
    get:
      summary: read one order
"""

SPEC_JSON = json.dumps({
    "openapi": "3.0.3",
    "info": {"title": "Orders API", "version": "2.1.0"},
    "servers": [{"url": "https://api.example.test"}],
    "paths": {
        "/orders": {"get": {"summary": "list orders"}},
        "/orders/{id}": {"get": {"summary": "read one order"}},
    },
}, indent=2)

YAML_PASTE = """openapi: 3.0.3
info:
  title: Example
  version: 1.0.0
paths:
  /items: {}
"""

JSON_EXAMPLE = json.dumps({
    "note": "example API description used by our docs generator",
    "openapi": "3.0.0",
    "paths": {"/items": {"get": {"summary": "list items"}}},
    "info": {"title": "Example", "version": "1.0.0"},
}, indent=2)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


GIT_CONFIG_PROSE = (
    "The repository config begins with a [core] section holding bare = false "
    "and repositoryformatversion = 0, then a [remote \"origin\"] section.\n"
)


def _class(cid: str, path: str, ctype: str, body: str, expect: list[str],
           rename: str, *, decoy: dict, fmt: str | None = None,
           note: str = "") -> dict:
    return {
        "source": SOURCE,
        "id": cid,
        "class_key": cid,
        "format": fmt,
        "path": path,
        "query": "",
        "content_type": ctype,
        "headers": {"Content-Type": ctype},
        "body_b64": _b64(body),
        "note": note,
        "expect": list(expect),
        "behavioral": False,
        "rename_path": rename,
        "top_draft": expect[0] if expect else "",
        "signature": list(expect),
        "decoy": {
            "path": decoy["path"],
            "content_type": decoy["content_type"],
            "body_b64": _b64(decoy["body"]),
        },
    }


PASSWD_THREE = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "app:x:1001:1001:Service Account:/opt/app:/bin/false\n"
)

RESET_FORM_TABLE = """<!doctype html><html><head><title>Account recovery</title></head>
<body><h1>Account recovery</h1>
<table><tr><td>Account</td><td>
<form method="post" action="/docs/account/reset">
<input name="username" type="text" autocomplete="username">
<input name="new_password" type="password" autocomplete="new-password">
<button type="submit">Continue</button></form>
</td></tr></table></body></html>"""

RESET_GUIDE_TABLE = """<!doctype html><html><head><title>Recovery flow</title></head>
<body><h1>How account recovery works</h1>
<p>The recovery form asks for the account name and a new password. This page
explains the flow; it does not serve a form.</p></body></html>"""

SPEC_YAML_ALT = """swagger: "2.0"
info:
    title: Billing API
    version: "3.0"
host: api.example.test
schemes:
    - https
paths:
    /invoices:
        get:
            summary: list invoices
    /invoices/{id}:
        get:
            summary: read invoice
    /customers:
        get:
            summary: list customers
"""

GIT_CONFIG_ONE_SECTION = """[core]
\tbare = false
\trepositoryformatversion = 0
"""

REGRESSIONS: list[dict] = [
    _class(
        "matrix-regression:doc-route-real-passwd",
        "/docs/cve-2021-41773/apache", "text/plain; charset=utf-8", PASSWD_REAL,
        ["cve-2021-41773-apache-http-server-2-4-49-path-traversal"],
        "/alt/{index}/apache",
        fmt="passwd-file",
        note="real passwd on a CVE-named doc route (was 0 suggestions)",
        decoy={"path": "/docs/passwd-reference",
               "content_type": "text/plain; charset=utf-8",
               "body": PASSWD_FRAGMENT}),
    _class(
        "matrix-regression:doc-route-real-reset-form",
        "/docs/password-reset", "text/html; charset=utf-8", RESET_FORM,
        ["password-reset-user-enumeration"],
        "/alt/{index}/reset-credentials",
        note="real reset form on a doc route (was suppressed by the doc bound)",
        decoy={"path": "/docs/reset-form-guide",
               "content_type": "text/html; charset=utf-8",
               "body": RESET_FORM_GUIDE}),
    _class(
        "matrix-regression:openapi-yaml-paste",
        "/openapi.yaml", "text/yaml; charset=utf-8", SPEC_YAML,
        ["opencode2-api-doc-exposure", "swagger-ui-exposed"],
        "/x/{index}/qzkvbnmrtxqzkvbnmrtx",
        fmt="openapi-spec",
        note="genuine YAML spec; the paste beside it must stay clean",
        decoy={"path": "/p/{index}",
               "content_type": "text/plain; charset=utf-8",
               "body": YAML_PASTE}),
    # --- threshold variants (2026-10-28, second shape per threshold) ------
    # Every completeness threshold above was calibrated on ONE fixture. These
    # are deliberately different shapes for the same idea: a 3-record passwd
    # (the exact boundary) on a nested advisory path, a reset form laid out in
    # a table with different field names, an OpenAPI document served as
    # application/octet-stream behind a .yml route (no doc media type), and a
    # single-section git config (the minimum the grammar rule accepts).
    _class(
        "matrix-regression:variant-passwd-three-records",
        "/docs/advisory/apache-2-4-49", "text/plain; charset=utf-8",
        PASSWD_THREE,
        # No draft in the corpus claims /etc/passwd directly; the one consumer
        # of the passwd-file token is broad-htpasswd-served, at the weak-format
        # floor (0.35). The first version expected a non-existent draft
        # ("lfi-traversal-probe"), so the real scan scored this class False
        # while the evidence line already carried "passwd-file (body format)".
        ["broad-htpasswd-served"],
        "/alt/{index}/advisory",
        fmt="passwd-file",
        note=("passwd threshold at exactly 3 records, nested doc path; the "
              "format token is the assertion, the corpus attribution is weak"),
        decoy={"path": "/docs/advisory/passwd-fragment",
               "content_type": "text/plain; charset=utf-8",
               "body": PASSWD_FRAGMENT}),
    _class(
        "matrix-regression:variant-reset-form-table",
        "/docs/account/reset", "text/html; charset=utf-8", RESET_FORM_TABLE,
        ["password-reset-user-enumeration"],
        "/alt/{index}/account-recovery-reset",
        note="reset form inside a table, username + new_password fields",
        decoy={"path": "/docs/account/recovery-flow",
               "content_type": "text/html; charset=utf-8",
               "body": RESET_GUIDE_TABLE}),
    _class(
        "matrix-regression:variant-openapi-octet-yml",
        "/shared/spec.yml", "application/octet-stream", SPEC_YAML_ALT,
        ["opencode2-api-doc-exposure", "swagger-ui-exposed"],
        # A spec whose media type is not a document type is recognised BY its
        # route name, so the fair rename keeps the file name and changes the
        # directory (same rule build_fixtures uses for path-named classes).
        "/alt/{index}/spec.yml",
        fmt="openapi-spec",
        note="spec with a non-document media type, allowed by its .yml route",
        decoy={"path": "/shared/notes.txt",
               "content_type": "text/plain; charset=utf-8",
               "body": SPEC_YAML_ALT}),
    _class(
        "matrix-regression:variant-gitconfig-single-section",
        "/internal/config", "text/plain; charset=utf-8",
        GIT_CONFIG_ONE_SECTION,
        ["exposed-git-config"],
        "/alt/{index}/config",
        fmt="git-config",
        note="config with exactly one section on a neutral route",
        decoy={"path": "/docs/config-reference",
               "content_type": "text/plain; charset=utf-8",
               "body": GIT_CONFIG_PROSE}),
    _class(
        "matrix-regression:openapi-json-annotated-example",
        "/openapi.json", "application/json", SPEC_JSON,
        ["opencode2-api-doc-exposure", "swagger-ui-exposed"],
        "/x/{index}/qzkvbnmrtxqzkvbnmrtx",
        fmt="openapi-spec",
        note="genuine JSON spec; the annotated example beside it must stay clean",
        decoy={"path": "/page/{index}",
               "content_type": "application/json",
               "body": JSON_EXAMPLE}),
]


def install(target: Path = FIXTURES) -> tuple[int, int]:
    """Replace this module's classes in `target`; returns (added, replaced)."""
    data = json.loads(target.read_text(encoding="utf-8"))
    kept = [row for row in data.get("classes", [])
            if row.get("source") != SOURCE]
    by_key = {row["class_key"]: row for row in kept}
    added = replaced = 0
    for row in REGRESSIONS:
        if row["class_key"] in by_key:
            by_key[row["class_key"]] = row
            replaced += 1
        else:
            by_key[row["class_key"]] = row
            added += 1
    data["classes"] = list(by_key.values())
    target.write_text(json.dumps(data, indent=1), encoding="utf-8")
    return added, replaced


def main() -> int:
    added, replaced = install()
    data = json.loads(FIXTURES.read_text(encoding="utf-8"))
    print(f"regressions: +{added} new, {replaced} refreshed "
          f"({len(data['classes'])} classes total)")
    for row in data["classes"]:
        if row.get("source") == SOURCE:
            print(f"  {row['class_key']:56} {row['path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
