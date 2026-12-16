"""Run one technique pack against a project, under an explicit policy.

Policy is stored per project and read at run time (never a compile-time
constant), because the operator asked for both behaviours:

* ``auto``   -- run every card that is executable now, in order, without asking;
* ``gated``  -- run read-only cards and STOP at anything that needs a separate
  confirmation (AUTHN/auth_attempt/second confirmation); those return a dossier;
* ``off``    -- plan only, send nothing.

Regardless of policy, a ``state_change`` or critical card never sends anything:
the runner turns it into a dossier.  Nothing here can widen that.

MATRIX CARDS
------------
A matrix card names roles, not credentials.  This module binds each role to a
session stored for the same host (``app/sessions.py``), writes the object
template (``{object}``) from the endpoint's numeric segment, and supplies two
controls: the owner reads the known object, and a far-away id is denied.  A
role with no session stays unmapped, and a baseline that is not 2xx with
content makes the run inconclusive instead of a finding.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from app import db, scope, sessions
from app.runtime import run_context
from app.technique_runner import (
    ControlSpec,
    TargetContext,
    TechniqueRunner,
)
from app.techniques import context as target_context
from app.techniques import target_model
from app.techniques.target_model import parameter_name

POLICY_KEY = "technique_policy"
POLICIES = ("auto", "gated", "off")
DEFAULT_POLICY = "gated"

_ANONYMOUS = frozenset({"anonymous", "anon", "guest", "unauth",
                        "unauthenticated"})
_OBJECT_SEGMENT = re.compile(r"/(\d+)(?=/|$)")


def _canonical_host(value: str) -> str:
    try:
        return sessions.canonical_host(value)
    except (ValueError, TypeError):
        return str(value or "").strip().lower()


def _split_url(url: str) -> tuple[str, str, str, str]:
    """``(scheme, netloc, path, query)`` without importing a transport module.

    ``app/techniques`` is transport-free by test, and that includes
    ``urllib.parse``; this split only needs the parts a technique card uses.
    """
    text = str(url or "")
    scheme, sep, rest = text.partition("://")
    if not sep:
        return "", text, "", ""
    netloc, slash, tail = rest.partition("/")
    path, _, query = tail.partition("?")
    return scheme.lower(), netloc.lower(), "/" + path if slash else "/", query


def _join_url(scheme: str, netloc: str, path: str,
              query: str = "") -> str:
    text = (f"{scheme}://{netloc}{path}" if scheme
            else f"{netloc}{path}")
    return f"{text}?{query}" if query else text


def identity_headers(project, pack, endpoint_url: str
                     ) -> dict[str, dict[str, str]]:
    """Map a matrix pack's identities to this host's stored sessions.

    A pack names roles (``a``, ``b``, ``anonymous``); the operator stores
    sessions by name.  A session whose name is the identity wins, otherwise
    sessions are assigned in stored order.  An anonymous identity never gets a
    session, and an identity with no session is left unmapped: the runner sees
    a cell it cannot attribute instead of borrowing another user's cookie.
    """
    if pack.probe.get("type") != "matrix":
        return {}
    scheme, netloc, _path, _query = _split_url(endpoint_url)
    host = _canonical_host(netloc)
    try:
        rows = sessions.list_sessions(project)
    except (OSError, ValueError):
        return {}
    usable = [row for row in rows
              if _canonical_host(str(row.get("host") or "")) == host]
    by_name = {str(row.get("name")) for row in usable}
    pool = [str(row.get("name")) for row in usable]
    out: dict[str, dict[str, str]] = {}
    used: set[str] = set()
    for identity in pack.probe.get("identities") or ():
        if str(identity).lower() in _ANONYMOUS:
            continue
        name = identity if identity in by_name else next(
            (candidate for candidate in pool if candidate not in used), None)
        if name is None:
            continue
        used.add(name)
        try:
            headers = sessions.headers_for(project, name, host, scheme)
        except (OSError, ValueError):
            headers = {}
        if headers:
            out[str(identity)] = headers
    return out


def matrix_facts(pack, mapped: dict[str, dict[str, str]],
                 object_ids: dict[str, str]) -> dict[str, bool]:
    """Facts only a stored session can establish, never a guess.

    ``identity_a_owns_object`` means "one identity and one object id exist to
    attempt the owner read"; the runner's baseline check is what decides
    ownership, and a non-2xx baseline makes the run inconclusive instead of a
    finding.
    """
    if pack.probe.get("type") != "matrix":
        return {}
    named = [identity for identity in mapped
             if str(identity).lower() not in _ANONYMOUS]
    facts: dict[str, bool] = {}
    if len(named) >= 2:
        facts["two_identities_available"] = True
        facts["identity_b_exists"] = True
    if named and "id" in object_ids:
        facts["identity_a_owns_object"] = True
    return facts


def object_ids(endpoint) -> dict[str, str]:
    """The object ids a matrix pack can address from one numeric path segment."""
    match = _OBJECT_SEGMENT.search(endpoint.path)
    if not match:
        return {}
    text = match.group(1)
    value = int(text)
    return {
        "id": text,
        "id-1": str(value - 1),
        "id+1": str(value + 1),
        # Two deliberately far ids for the mandatory "random ids must agree"
        # control.  If either happens to exist the control fails and the run
        # is inconclusive, which is the safe outcome.
        "missing": str(value + 900000),
        "missing2": str(value + 900001),
    }


def object_template(endpoint) -> str | None:
    """The endpoint with its numeric segment replaced by ``{object}``."""
    scheme, netloc, path, query = _split_url(endpoint.url)
    match = _OBJECT_SEGMENT.search(path)
    if not match:
        return None
    path = path[:match.start()] + "/{object}" + path[match.end():]
    return _join_url(scheme, netloc, path, query)


def _oob_config() -> tuple[str | None, Callable[[], int] | None]:
    """Operator-provided callback URL plus the counter file it writes.

    The application never opens a public listener by itself.  A real OOB run
    needs a reachable URL (a public tunnel or a separate listener) and a file
    whose integer content the listener increments; without both, the runner's
    OOB gate skips the card instead of claiming a clean negative.
    """
    callback = os.environ.get("UDJAT_OOB_CALLBACK", "").strip()
    counter = os.environ.get("UDJAT_OOB_COUNT_FILE", "").strip()
    if not callback or not counter:
        return None, None

    def count() -> int:
        try:
            return int(Path(counter).read_text(encoding="utf-8").strip() or 0)
        except (OSError, ValueError):
            return 0

    return callback, count


def policy(project) -> str:
    try:
        value = db.get_meta(project.db_path, POLICY_KEY) or DEFAULT_POLICY
    except (OSError, ValueError):
        return DEFAULT_POLICY
    return value if value in POLICIES else DEFAULT_POLICY


def set_policy(project, value: str) -> str:
    if value not in POLICIES:
        raise ValueError(f"policy must be one of {POLICIES}")
    db.set_meta(project.db_path, POLICY_KEY, value)
    return value


def evidence_dir(project) -> Path:
    path = Path(project.project_dir) / "technique-runs"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _write_evidence(project, result: dict) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}-{result['pack_id']}-{uuid.uuid4().hex[:6]}.json"
    (evidence_dir(project) / name).write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return name


def recent(project, limit: int = 20) -> list[dict]:
    out: list[dict] = []
    for path in sorted(evidence_dir(project).glob("*.json"), reverse=True)[:limit]:
        try:
            row = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        row["file"] = path.name
        out.append(row)
    return out


def execute(project, pack, endpoint: target_model.EndpointFacts, *,
            current_policy: str | None = None,
            approved: bool = False,
            scan_id: int | None = None,
            profile: target_context.HostProfile | None = None) -> dict:
    """Run one pack on one endpoint and persist the observation.

    ``profile`` is the host context the collectors already established.  It
    travels with the evidence and turns a WAF 403/406/429 into ``blocked``
    semantics rather than a clean negative; it never permits a card the
    runner would otherwise refuse.
    """
    active = current_policy or policy(project)
    if active == "off":
        return {"pack_id": pack.id, "endpoint": endpoint.url,
                "verdict": "skipped", "reason": "policy is off",
                "policy": active}
    if (active == "gated" and pack.requires_second_confirmation
            and not approved):
        return {"pack_id": pack.id, "endpoint": endpoint.url,
                "verdict": "requires_approval", "policy": active,
                "reason": "gated policy: this card needs a separate "
                          "confirmation; nothing was sent"}
    try:
        lines = scope.load_scope_lines(Path(project.project_dir))
    except (OSError, ValueError) as exc:
        return {"pack_id": pack.id, "endpoint": endpoint.url,
                "verdict": "skipped", "policy": active,
                "reason": f"scope unreadable: {exc}"}
    facts = target_model.facts(endpoint, pack.preconditions)
    ids: dict[str, str] = {}
    mapped: dict[str, dict[str, str]] = {}
    template = None
    owner: str | None = None
    oob_callback, oob_count = _oob_config()
    controls = (ControlSpec(identity="default", object_id=endpoint.url,
                            expected="allow", label="plain GET baseline"),)
    if (pack.oracle.get("type") == "header_delta"
            and endpoint.archetype == "redirect_endpoint"):
        # A redirect's baseline is an observation, not an allow: a 302 would
        # fail an allow control and hide the Location the card compares.
        controls = (ControlSpec(identity="default", object_id=endpoint.url,
                                expected="observe",
                                label="plain baseline for the header policy"),)
    if pack.probe.get("type") == "matrix":
        ids = object_ids(endpoint)
        template = object_template(endpoint)
        if pack.probe.get("resolve"):
            # A GraphQL node id is resolved by the runner from the declared
            # query; only the absent-node control is known up front.
            ids.setdefault("missing_node", "udjat-missing-node")
        mapped = identity_headers(project, pack, endpoint.url)
        facts.update(matrix_facts(pack, mapped, ids))
        owner = next((identity for identity in mapped
                      if str(identity).lower() not in _ANONYMOUS), "default")
        if pack.probe.get("resolve"):
            controls = (
                ControlSpec(identity=owner, object_id="{node_id}",
                            expected="allow",
                            label="owner reads its own node"),
                ControlSpec(identity=owner, object_id="missing_node",
                            expected="deny", label="missing node is denied"),
            )
        else:
            controls = tuple(
                spec for spec in (
                    ControlSpec(identity=owner, object_id="id",
                                expected="allow",
                                label="owner reads the known object"),
                    ControlSpec(identity=owner, object_id="missing",
                                expected="deny", label="random id is denied"),
                ) if spec.object_id in ids
            )
    elif pack.oracle.get("type") == "object_existence":
        ids = object_ids(endpoint)
        template = object_template(endpoint)
        controls = tuple(
            spec for spec in (
                ControlSpec(identity="default", object_id="id",
                            expected="observe", label="known id answers"),
                ControlSpec(identity="default", object_id="missing",
                            expected="observe", label="absent id is refused"),
                ControlSpec(identity="default", object_id="missing2",
                            expected="observe", label="second absent id agrees"),
            ) if spec.object_id in ids
        )
    elif pack.oracle.get("type") == "path_bypass":
        controls = (ControlSpec(
            identity="default", object_id=endpoint.url,
            expected="deny", label="untouched path is denied"),)
    elif pack.oracle.get("type") == "content_diff":
        controls = (ControlSpec(
            identity="default", object_id=endpoint.url,
            expected="observe", label="untouched baseline",
            method="GET"),)
    context = TargetContext(
        target=project.root_target or project.name,
        endpoint=template or endpoint.url,
        facts=facts,
        object_ids=ids,
        controls=controls,
        owner_identity=owner,
        identity_headers=mapped,
        parameter=parameter_name(endpoint),
        callback_url=oob_callback,
        oob_count=oob_count,
        run_id=f"tech-{datetime.now(timezone.utc):%Y%m%d%H%M%S}",
    )
    from app.technique_live import LiveFetcher

    with run_context(project, scan_id, lines):
        result = TechniqueRunner(pack, context, LiveFetcher()).run()
    payload = result.to_dict()
    payload["policy"] = active
    payload["endpoint_archetype"] = endpoint.archetype
    payload = target_context.annotate(payload, profile)
    payload["file"] = _write_evidence(project, payload)
    return payload


__all__ = ["DEFAULT_POLICY", "POLICIES", "POLICY_KEY", "evidence_dir",
           "execute", "identity_headers", "matrix_facts", "object_ids",
           "object_template", "policy", "recent", "set_policy"]
