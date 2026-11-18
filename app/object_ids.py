"""Generic object-identifier extraction from JSON bodies and route paths.

The authorization matrix needs real object identifiers to replay, but a
scanner that looks for one benchmark's field name is lab-specific and
forbidden. This module implements the generic grammar instead:

* a field is an identifier when its name is ``id``/``uuid``/``guid``, ends in
  ``Id``/``ID`` (camel case) or ``_id``/``_uuid``/``_guid`` (snake/kebab),
  and does not name credential material (``idToken`` is a token, not an id);
* a value is an identifier when it is a positive integer, a bounded numeric
  string, a UUID, or a short digit-bearing token on an id-named field;
* numeric/UUID path segments are identifiers too, typed by the static segment
  before them (``/vehicle/42/location`` -> vehicle).

Extraction is pure and bounded: no I/O, no credentials, and a hard cap so a
hostile response cannot turn one GET into an unbounded record set. The caller
decides which session received the record and how it is stored.
"""
from __future__ import annotations

import re

MAX_IDS = 200
MAX_DEPTH = 8
MAX_NODES = 5000
MAX_VALUE = 128
MAX_LIST = 100

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$")
_NUMERIC_RE = re.compile(r"^[1-9][0-9]{0,18}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{1,63}$")
_CREDENTIAL_WORD_RE = re.compile(
    r"(token|secret|password|passwd|hash|session|auth|nonce|csrf|otp)", re.I)
_PLACEHOLDER_RE = re.compile(
    r"<[^/<>]{1,60}>|\{[^{}/]{1,60}\}|(?<=/):[A-Za-z_][A-Za-z0-9_]{0,40}")


def singular(word: str) -> str:
    """Best-effort singular for a route or collection key (never raises)."""
    text = str(word or "").strip("_-")
    if not text:
        return ""
    lower = text.lower()
    if lower.endswith("ies") and len(text) > 3:
        return text[:-3] + "y"
    if lower.endswith(("sses", "shes", "ches", "xes", "zes")):
        return text[:-2]
    if lower.endswith("ses") and len(text) > 3:
        return text[:-2]
    if lower.endswith("s") and not lower.endswith("ss"):
        return text[:-1]
    return text


def is_id_field(name: str) -> bool:
    """True for generic identifier field names, false for credential fields."""
    text = str(name or "").strip()
    if not text:
        return False
    lower = text.lower()
    if _CREDENTIAL_WORD_RE.search(lower):
        return False
    if lower in ("id", "uuid", "guid", "pk", "objectid"):
        return True
    for suffix in ("_id", "-id", "_uuid", "-uuid", "_guid", "-guid"):
        if lower.endswith(suffix) and len(lower) > len(suffix):
            return True
    # camelCase carId / orderId / userID: the suffix is capitalised, which is
    # what separates it from words that merely end in the letters "id"
    # (paid, valid, void).
    if len(text) >= 3 and text[-2:] in ("Id", "ID") and text[-3].isalnum():
        return True
    return False


def id_value(value):
    """Normalised identifier text, or None when the value is not an id shape."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value) if 0 < value < 10 ** 18 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if (not text or len(text) > MAX_VALUE
            or any(char.isspace() for char in text)):
        return None
    if _UUID_RE.match(text) or _NUMERIC_RE.match(text):
        return text
    # A short opaque token on an id-named field (vehicle-42, ab12cd). It must
    # carry a digit, so a human-readable name cannot become an identifier.
    if _TOKEN_RE.match(text) and any(char.isdigit() for char in text):
        return text
    return None


def type_from_field(name: str) -> str:
    """Object type implied by an identifier field name (carId -> car)."""
    text = str(name or "").strip()
    if not text:
        return ""
    base = re.sub(r"(?i)(?:[_-]?(?:uuid|guid|id))$", "", text).strip("_-")
    if not base:
        return ""
    if base.lower() in ("object", "entity", "item", "row", "record", "pk"):
        return ""
    return singular(base)


def placeholders(route: str) -> list[str]:
    """Placeholder spellings in a route template, in order."""
    return [match.group(0) for match in _PLACEHOLDER_RE.finditer(str(route or ""))]


def substitute_one(route: str, value: str) -> list[tuple[str, str]]:
    """One concrete route per placeholder; empty for zero or several.

    A route with several placeholders cannot be filled from a single extracted
    identifier without inventing the other values, so it is left for a later
    stage instead of guessed.
    """
    route = str(route or "")
    matches = list(_PLACEHOLDER_RE.finditer(route))
    if len(matches) != 1:
        return []
    match = matches[0]
    name = match.group(0).strip("<>{}:").strip()
    return [(name, route[:match.start()] + str(value) + route[match.end():])]


def static_prefix(route: str) -> str:
    """Everything before the first placeholder, without a trailing slash."""
    route = str(route or "")
    match = _PLACEHOLDER_RE.search(route)
    return (route[:match.start()] if match else route).rstrip("/")


def affinity(source_route: str, template_route: str, object_type: str = "") -> bool:
    """Whether an object seen on ``source_route`` can belong to ``template_route``.

    Two generic relations are accepted: the template's static prefix is a
    prefix of the source route (``/api/v2/vehicle/<carId>/location`` vs
    ``/api/v2/vehicle/vehicles``), or the object type names a path token in
    either route (``order`` on ``/api/shop/orders/all``).
    """
    source = str(source_route or "").lower().strip()
    prefix = static_prefix(template_route).lower()
    if prefix and (source == prefix or source.startswith(prefix + "/")):
        return True
    word = singular(str(object_type or "")).lower()
    if word:
        # The type must belong to the TEMPLATE's own resource path. A type
        # found only in the source route (user on /api/v2/user/dashboard) must
        # never authorize substituting that id into /api/v2/vehicle/<id>/... .
        tokens = set(re.findall(r"[a-z0-9]+", prefix))
        if word in tokens or (word + "s") in tokens:
            return True
    return False


def path_ids(route: str) -> list[dict]:
    """Numeric/UUID literals in a route path, typed by the preceding segment."""
    route = str(route or "")
    parts = [part for part in route.split("/") if part]
    out: list[dict] = []
    seen: set[str] = set()
    for index, part in enumerate(parts):
        if not (_NUMERIC_RE.match(part) or _UUID_RE.match(part)):
            continue
        if part in seen:
            continue
        seen.add(part)
        previous = parts[index - 1] if index else ""
        type_hint = "" if placeholders("/" + previous) else singular(previous)
        out.append({"value": part, "field": "path", "object_type": type_hint,
                    "route": route, "source": "path"})
    return out


def extract(payload, route: str = "") -> list[dict]:
    """Identifier records found anywhere in a decoded JSON payload.

    Each record is ``{value, field, object_type, route, source}``. Values are
    genuine identifiers only; surrounding names, emails and free text are
    never collected.
    """
    out: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    nodes = [0]

    def add(value, field: str, type_hint: str) -> None:
        if len(out) >= MAX_IDS:
            return
        normal = id_value(value)
        if normal is None:
            return
        key = (normal, str(field), str(type_hint))
        if key in seen:
            return
        seen.add(key)
        out.append({"value": normal, "field": str(field)[:80],
                    "object_type": str(type_hint)[:80],
                    "route": str(route), "source": "body"})

    def walk(node, parent_type: str, depth: int) -> None:
        nodes[0] += 1
        if (depth > MAX_DEPTH or nodes[0] > MAX_NODES
                or len(out) >= MAX_IDS):
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str):
                    continue
                field_type = type_from_field(key) or parent_type
                if is_id_field(key) and isinstance(value, list):
                    for item in value[:MAX_LIST]:
                        if not isinstance(item, (dict, list)):
                            add(item, key, field_type)
                    continue
                if is_id_field(key) and not isinstance(value, (dict, list)):
                    add(value, key, field_type)
                if isinstance(value, dict):
                    walk(value, field_type, depth + 1)
                elif isinstance(value, list):
                    child_type = singular(key) or parent_type
                    for item in value[:MAX_LIST]:
                        if isinstance(item, (dict, list)):
                            walk(item, child_type, depth + 1)
        elif isinstance(node, list):
            for item in node[:MAX_LIST]:
                if isinstance(item, (dict, list)):
                    walk(item, parent_type, depth + 1)

    walk(payload, "", 0)
    if len(out) < MAX_IDS:
        existing = {(row["value"], row["field"]) for row in out}
        for row in path_ids(route):
            key = (row["value"], row["field"])
            if key in existing:
                continue
            existing.add(key)
            out.append(row)
            if len(out) >= MAX_IDS:
                break
    return out


__all__ = ["MAX_IDS", "singular", "is_id_field", "id_value", "type_from_field",
           "placeholders", "substitute_one", "static_prefix", "affinity",
           "path_ids", "extract"]
