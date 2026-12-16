"""Is a configuration document served without a session?

Product deployments leave configuration endpoints reachable: a Drupal
configuration-sync YAML, a Joomla API config JSON, a Grafana datasource list.
The route is declared by the caller (a profile), never guessed, and the body
must be a structured document — JSON, YAML, properties or INI — that carries at
least one credential-shaped key with a value.

A random sibling path is read first; when it answers 2xx with a similar body
the route is a catch-all and the verdict is ``blocked`` rather than a finding.
Only key names are reported, never the values.  GET only, two requests.

* a structured document with a credential key -> ``confirmed``;
* a structured document without one -> ``candidate`` (the disclosure exists,
  the secret does not);
* an HTML page, an error or a catch-all -> ``negative``/``blocked``.
"""
from __future__ import annotations

import json
import re
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

from app.capabilities.base import Context, Result, text

NAME = "config_disclosure_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_CREDENTIAL = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|"
    r"db[_-]?(pass|password)|mail[._-]?pass|auth[_-]?key|"
    r"(validation|decryption|machine)[_-]?key)", re.I)
_KEY_VALUE = re.compile(r"^\s*[\"']?([A-Za-z0-9_.-]{2,64})[\"']?\s*[:=]\s*(.+)$")
# Credentials are often embedded inside a connection string rather than a
# dedicated key: Server=...;User Id=...;Password=...;
_EMBEDDED = re.compile(r"(?i)\b(password|pwd|secret|token|api[_-]?key)\s*=\s*[^;\s]+")
# A DSN carries the credential as user:password@host, not as a key=value pair.
_DSN = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^@\s]+@", re.I)


def _route(ctx: Context) -> str:
    spec = (ctx.profile.get("routes") or {}).get("config")
    if isinstance(spec, str):
        return spec.strip()
    if isinstance(spec, dict):
        return str(spec.get("path") or "").strip()
    return ""


def _walk_json(node, found: list[str], depth: int = 0) -> None:
    if depth > 5 or len(found) >= 50:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if _CREDENTIAL.search(str(key)) and value not in (None, "", [], {}):
                found.append(str(key))
            _walk_json(value, found, depth + 1)
    elif isinstance(node, list):
        for item in node[:20]:
            _walk_json(item, found, depth + 1)
    elif isinstance(node, str):
        match = _EMBEDDED.search(node)
        if match:
            found.append("value:" + match.group(1).lower())


def _walk_xml(node, found: list[str], depth: int = 0) -> None:
    if depth > 8 or len(found) >= 50:
        return
    tag = str(node.tag).rsplit("}", 1)[-1]
    if _CREDENTIAL.search(tag) and (node.text or "").strip():
        found.append(tag)
    for key, value in node.attrib.items():
        name = str(key).rsplit("}", 1)[-1]
        if _CREDENTIAL.search(name) and value:
            found.append(name)
        match = _EMBEDDED.search(str(value))
        if match:
            found.append("value:" + match.group(1).lower())
    for child in list(node)[:50]:
        _walk_xml(child, found, depth + 1)


def _with_dsn(found: list[str], body: str) -> list[str]:
    if _DSN.search(body[:60000]) and "value:dsn" not in found:
        found.append("value:dsn")
    return found


def _credential_keys(body: str) -> tuple[list[str], str]:
    stripped = body.strip()
    if stripped.startswith(("{", "[")):
        try:
            node = json.loads(stripped)
        except ValueError:
            node = None
        if node is not None:
            found: list[str] = []
            _walk_json(node, found)
            return _with_dsn(found, body), "json"
    if stripped.startswith("<") and not stripped.lower().startswith(
            ("<!doctype html", "<html")):
        try:
            root = ET.fromstring(stripped)
        except ET.ParseError:
            root = None
        if root is not None:
            found: list[str] = []
            _walk_xml(root, found)
            return _with_dsn(found, body), "xml"
    found = []
    for line in body.splitlines()[:500]:
        match = _KEY_VALUE.match(line)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if _CREDENTIAL.search(key) and value and value not in ("''", '""', "~"):
            found.append(key)
        if len(found) >= 50:
            break
    if found:
        return _with_dsn(found, body), "yaml-properties"
    return _with_dsn([], body), ""


def _structured(body: str) -> bool:
    stripped = body.strip()
    if stripped.startswith(("{", "[")):
        try:
            json.loads(stripped)
            return True
        except ValueError:
            return False
    if stripped.startswith("<"):
        if stripped.lower().startswith(("<!doctype html", "<html")):
            return False
        try:
            ET.fromstring(stripped)
            return True
        except ET.ParseError:
            return False
    return any(_KEY_VALUE.match(line) for line in body.splitlines()[:200])


def run(ctx: Context) -> list[Result]:
    route = _route(ctx)
    if not route:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No configuration route declared",
            "profile.routes.config (a path or {'path': ...}) is required; the "
            "probe never guesses a product's config endpoint")]
    url = ctx.url(route)
    route_path = route.split("?", 1)[0]
    control_path = route_path.rstrip("/").rsplit("/", 1)[0] + \
        f"/udjat-{uuid.uuid4().hex[:10]}"
    control = ctx.get(ctx.url(control_path), headers=ctx.headers)
    response = ctx.get(url, headers=ctx.headers)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The configuration route could not be reached",
            f"{route}: {response.get('error') or 'no response'}", url=url)]
    body = text(response)
    if int(control.get("status") or 0) == 200 and len(text(control)) > 0 \
            and text(control).strip() == body.strip():
        return [Result(
            NAME, CATEGORY, "blocked",
            "The route answers the same document for a random sibling path",
            f"{route}: the control {control_path} returns the same body, so "
            "the 200 is a catch-all, not a configuration document", url=url,
            status=status)]
    if status in (401, 403, 429):
        return [Result(
            NAME, CATEGORY, "blocked",
            "The configuration route answered a gate",
            f"{route}: status={status}", url=url, status=status)]
    if not 200 <= status < 300:
        return [Result(
            NAME, CATEGORY, "negative",
            "The configuration route did not return a document",
            f"{route}: status={status}", url=url, status=status)]
    keys, kind = _credential_keys(body)
    if keys:
        return [Result(
            NAME, CATEGORY, "confirmed",
            "A configuration document exposes credential-shaped keys",
            f"GET {route} -> {status}; format={kind}; keys={', '.join(keys[:8])}; "
            "values are not stored; the document is readable without a session",
            url=url, status=status,
            raw={"format": kind, "keys": keys[:20]})]
    if _structured(body):
        return [Result(
            NAME, CATEGORY, "candidate",
            "A structured configuration document is readable without a session",
            f"GET {route} -> {status}; format={kind or 'structured'}; no "
            "credential-shaped key found, so the disclosure is the finding",
            url=url, status=status, raw={"format": kind or "structured"})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The route does not return a configuration document",
        f"GET {route} -> {status}; body is not JSON/YAML/properties", url=url,
        status=status)]
