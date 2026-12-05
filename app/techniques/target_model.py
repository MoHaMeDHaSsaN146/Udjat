"""Target Model v1: the facts a planner may match a card against.

Derived only from rows collectors already wrote (endpoints, their query
parameters and captured forms).  Nothing here sends a request or guesses a
route.  Every fact is a yes/no about one concrete endpoint; an unknown
precondition is ``False``, so the runner skips the card instead of inventing
permission.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from app import db

_NUMERIC_SEGMENT = re.compile(r"/\d+(?:/|$)")
_UUID_SEGMENT = re.compile(
    r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)", re.I)
_STATIC = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|map|pdf|zip)$", re.I)
_UPLOAD_FIELD = re.compile(r"(?i)^(file|upload|attachment|document|image)")
_QUERY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")

#: Synonyms that mean the same shape of endpoint for matching purposes.
ARCHETYPE_ALIASES = {
    "html_document": "html_document",
    "html_page": "html_document",
    "page": "html_document",
    "parameterised_get": "parameterised_get",
    "query_parameter": "parameterised_get",
    "reflected_parameter": "parameterised_get",
    "rendered_parameter": "parameterised_get",
    "form_page": "form_page",
    "form_endpoint": "form_page",
    "form_post": "form_page",
    "search_endpoint": "search_endpoint",
    "login_endpoint": "login_endpoint",
    "login_form": "login_endpoint",
    "object_read": "object_read",
    "api_endpoint": "api_endpoint",
    "json_endpoint": "api_endpoint",
    "json_api": "api_endpoint",
    "graphql_endpoint": "graphql_endpoint",
    "graphql_query": "graphql_endpoint",
    "upload_endpoint": "upload_endpoint",
    "redirect_endpoint": "redirect_endpoint",
    "api_document": "api_document",
    "static_file": "static_file",
    "static_asset": "static_file",
}


@dataclass(frozen=True)
class EndpointFacts:
    url: str
    path: str
    method: str
    archetype: str
    params: tuple[str, ...] = ()
    forms: tuple[dict, ...] = ()
    host: str = ""
    source: str = ""

    @property
    def has_params(self) -> bool:
        return bool(self.params) or query_parameter(self.url) is not None

    @property
    def numeric_object(self) -> bool:
        return bool(_NUMERIC_SEGMENT.search(self.path)
                    or _UUID_SEGMENT.search(self.path))

    def to_dict(self) -> dict:
        return {"url": self.url, "path": self.path, "method": self.method,
                "archetype": self.archetype, "params": list(self.params),
                "host": self.host, "source": self.source}


def canonical(archetype: str) -> str:
    return ARCHETYPE_ALIASES.get(str(archetype or "").strip(), "other")


def query_parameter(url: str) -> str | None:
    """The first query parameter name in a URL, without importing urllib.

    A technique card writes ``query.{param}``; the name comes from the URL the
    collector already stored, never from a fixed ``q`` in the card.
    """
    text = str(url or "")
    _base, sep, rest = text.partition("?")
    if not sep:
        return None
    query = rest.split("#", 1)[0]
    for part in query.split("&"):
        name = part.split("=", 1)[0].strip()
        if name and _QUERY_NAME_RE.match(name):
            return name
    return None


def parameter_name(endpoint: EndpointFacts) -> str | None:
    """Prefer the URL's query name, then a parameter the collector recorded."""
    from_url = query_parameter(endpoint.url)
    if from_url:
        return from_url
    for name in endpoint.params:
        text = str(name or "").strip()
        if text and _QUERY_NAME_RE.match(text):
            return text
    return None


def infer_archetype(path: str, method: str = "GET",
                    params: tuple[str, ...] = (),
                    forms: tuple[dict, ...] = ()) -> str:
    """Classify one discovered route by its shape, not by its name alone."""
    low = (path or "/").lower()
    if "graphql" in low or "graphiql" in low:
        return "graphql_endpoint"
    if any(word in low for word in ("/login", "/signin", "/sign-in", "/auth/")):
        return "login_endpoint"
    if "upload" in low:
        return "upload_endpoint"
    if "redirect" in low or "returnurl" in low or "next=" in low:
        return "redirect_endpoint"
    if any(word in low for word in ("swagger", "openapi", "api-docs")):
        return "api_document"
    if _STATIC.search(low):
        return "static_file"
    if "search" in low or any(name in ("q", "query", "search")
                              for name in params):
        return "search_endpoint"
    if _NUMERIC_SEGMENT.search(low) or _UUID_SEGMENT.search(low):
        return "object_read"
    if low.startswith("/api") or "json" in low:
        return "api_endpoint"
    if any(_UPLOAD_FIELD.match(str(f.get("name") or ""))
           for form in forms for f in form.get("fields") or ()):
        return "upload_endpoint"
    if params:
        return "parameterised_get" if method.upper() == "GET" else "form_page"
    if forms:
        return "form_page"
    return "html_document"


def _fact(token: str, endpoint: EndpointFacts) -> bool:
    """One precondition, decided only from what the collectors stored."""
    low = endpoint.path.lower()
    if token in ("route_reachable", "page_reachable", "http_target",
                 "html_page_reachable", "protected_route_denied",
                 "route_path_known", "fixed_management_paths_only"):
        return endpoint.method.upper() in ("GET", "HEAD", "")
    if token in ("html_target", "response_is_html"):
        return endpoint.archetype != "static_file"
    if token == "https_target":
        return endpoint.url.startswith("https://")
    if token in ("query_parameter", "parameterised_get", "parameter_accepted",
                 "parameter_reflected", "parameter_is_reflected",
                 "reflected_or_stored_script", "html_injection_sink",
                 "parameter_reaches_a_query", "parameter_reaches_a_template",
                 "email_shaped_parameter", "reflection_point_known",
                 "rendered_or_reflected_output", "parameter_reaches_server_built_xml"):
        return endpoint.has_params
    if token in ("html_form_present", "login_form_present"):
        return bool(endpoint.forms)
    if token == "login_form_present":
        return bool(endpoint.forms) or endpoint.archetype == "login_endpoint"
    if token in ("upload_form_present", "upload_endpoint"):
        return endpoint.archetype == "upload_endpoint" or bool(endpoint.forms)
    if token in ("object_route_with_an_id", "object_id_is_sequential",
                 "known_object_id", "object_reuse_observable"):
        return endpoint.numeric_object
    if token in ("static_or_download_asset", "same_origin_script"):
        return (endpoint.archetype == "static_file"
                or bool(re.search(r"(?i)(download|assets?|static|files?|media)",
                                  endpoint.path)))
    if token == "url_parameter":
        return endpoint.has_params
    if token == "stylesheet_reachable":
        return endpoint.path.lower().endswith(".css")
    if token in ("graphql_endpoint_reachable", "graphql_endpoint_confirmed",
                 "introspection_enabled"):
        return endpoint.archetype == "graphql_endpoint"
    if token in ("api_definition_reachable", "definition_is_json"):
        return endpoint.archetype == "api_document"
    if token == "redirect_route_reachable":
        return endpoint.archetype == "redirect_endpoint"
    if token in ("config_route_reachable", "management_console",
                 "product_signature_in_body"):
        return endpoint.archetype != "html_document"
    if token in ("cors_headers_present", "csp_present",
                 "no_frame_policy_declared", "response_sets_a_cookie"):
        # The probe itself decides these; the precondition only asks for a
        # readable route, so a missing header is the finding, not a skip.
        return endpoint.method.upper() in ("GET", "HEAD", "")
    if token == "firebase_database_host":
        # A host assertion, so it is decidable from the inventory: the card
        # still never guesses the host, it only recognises a declared one.
        host = endpoint.host
        if not host and "://" in endpoint.url:
            host = endpoint.url.split("/", 3)[2]
        host = host.lower()
        return (host.endswith("firebaseio.com")
                or host.endswith("firebaseapp.com"))
    if token in ("json_merge_endpoint", "json_endpoint", "xml_body_accepted",
                 "post_body_accepted"):
        return endpoint.method.upper() == "POST"
    return False


def facts(endpoint: EndpointFacts, tokens: tuple[str, ...]) -> dict[str, bool]:
    return {token: _fact(token, endpoint) for token in tokens}


def _params(row: dict) -> tuple[str, ...]:
    """Every parameter the collector recorded, including the URL query.

    ``endpoint_params`` is the primary source; the endpoint's own ``query``
    column catches a route whose parameters were never extracted into the
    table.  The old version iterated a list of strings as if each were a
    (name, value) pair, so a populated query raised instead of adding names.
    """
    names: list[str] = []
    for entry in row.get("params") or ():
        name = entry.get("name") if isinstance(entry, dict) else entry
        if name and str(name) not in names:
            names.append(str(name))
    for part in str(row.get("query") or "").split("&"):
        name = part.split("=", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return tuple(names)


def endpoints(project, scan_id: int | None = None,
              limit: int = 500) -> list[EndpointFacts]:
    """Every discovered route as facts; never more than ``limit``."""
    try:
        inventory = db.list_endpoint_inventory(project.db_path, scan_id)
    except (OSError, ValueError):
        return []
    out: list[EndpointFacts] = []
    for row in inventory[:limit]:
        path = str(row.get("path") or "/")
        forms = tuple(row.get("forms") or ())
        params = _params(row)
        method = str(row.get("method") or "GET").upper()
        archetype = str(row.get("classification") or "") or infer_archetype(
            path, method, params, forms)
        out.append(EndpointFacts(
            url=str(row.get("origin") or "").rstrip("/") + path,
            path=path, method=method, archetype=archetype, params=params,
            forms=forms, host=str(row.get("hostname") or ""),
            source=str(row.get("source") or "")))
    return out


def for_project(project, scan_id: int | None = None) -> list[EndpointFacts]:
    return endpoints(project, scan_id)


__all__ = ["ARCHETYPE_ALIASES", "EndpointFacts", "canonical", "endpoints",
           "facts", "for_project", "infer_archetype", "parameter_name",
           "query_parameter"]
