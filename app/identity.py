"""Identity and object ownership model for authorization testing.

TRACK B OF THE 2026-11-22 SPLIT
-------------------------------
This module is a **planner**.  It describes who exists, what they own, and
which authorization cells must be compared.  It sends nothing: no socket, no
urllib, no HTTP client, no target request.  The execution belongs to the
matrix runner that consumes a ``MatrixPlan`` later.

WHY A SEPARATE MODEL
--------------------
The scanner already has one operator session and a two-session matrix
collector.  That is enough to prove the idea and not enough to express the
question: *for this object, which identity should be allowed, which should be
denied, and what is the control?*  Without an explicit expected value, a 200
response is treated as a finding, and a public object becomes a false
positive.

The model here is deliberately small:

  * ``Identity``      — a label, a role, a tenant, and a *reference* to a
                        session (never the session value);
  * ``ObjectRef``     — an object id with an owner, a tenant, provenance and
                        a confidence;
  * ``Ownership``     — a merge of observations; a conflict becomes
                        ``unknown`` instead of a guess;
  * ``MatrixCell``    — one expected/observed comparison;
  * ``MatrixPlan``    — the enumeration, with a mandatory negative control per
                        row and a mandatory liveness note per identity;
  * ``IdentityStore`` — lazy, project-local sqlite persistence.

WHAT THIS MODULE DOES NOT PROVE
-------------------------------
It does not prove that an identity is live (the operator supplies the
liveness note), that an object id is real (the source does), or that a
response is a denial (the differential/oracle layer does).  It only makes the
plan explicit enough that those questions can be answered without ambiguity.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Literal

Expected = Literal["allow", "deny", "unknown"]
Action = Literal["read", "write", "admin"]

_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_TYPE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_ATTR_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")

# A key containing one of these words is a secret-shaped key.  The value is
# never stored, even if the caller passes one: the constructor rejects it.
_SECRET_WORDS = (
    "cookie", "authorization", "auth", "token", "password", "passwd",
    "secret", "api_key", "apikey", "session", "bearer", "credential",
)
_SOURCES = ("operator", "response", "url", "inferred", "conflict")

_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")
_B64_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=]{40,}$")

# A plan is a preview, not a fuzz target.  Ten thousand cells is already a
# large engagement matrix; beyond that the operator should split by service.
MAX_CELLS = 10_000


class PlanError(ValueError):
    """A matrix plan is incomplete or unsafe; it must not be executed."""


def _looks_secret(value: str) -> bool:
    if len(value) > 200:
        return True
    if _JWT_RE.match(value):
        return True
    if _B64_BLOB_RE.match(value):
        return True
    return "BEGIN " in value and "PRIVATE KEY" in value


def _check_text(value: str | None, field_name: str, limit: int = 200) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if len(value) > limit:
        raise ValueError(f"{field_name} is longer than {limit} characters")
    if _looks_secret(value):
        raise ValueError(f"{field_name} looks like secret material; "
                         "store a reference, not a value")


# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Identity:
    """A test identity.  ``session_name`` is a reference, not a cookie."""

    label: str
    role: str | None = None
    tenant: str | None = None
    session_name: str | None = None
    attributes: dict[str, str] = field(default_factory=dict)
    liveness: str | None = None

    def __post_init__(self) -> None:
        if not _LABEL_RE.match(self.label or ""):
            raise ValueError(
                "identity label must be lowercase kebab/dot, 2-64 chars")
        if self.role is not None and not _ROLE_RE.match(self.role):
            raise ValueError("role must be lowercase kebab, 2-32 chars")
        if self.tenant is not None and not _LABEL_RE.match(self.tenant):
            raise ValueError("tenant must be a lowercase label")
        if self.session_name is not None:
            if not _LABEL_RE.match(self.session_name):
                raise ValueError("session_name must be a stored session label")
        _check_text(self.liveness, "liveness")
        clean: dict[str, str] = {}
        for key, value in (self.attributes or {}).items():
            if not _ATTR_KEY_RE.match(str(key)):
                raise ValueError(f"attribute key {key!r} is not a safe label")
            lowered = str(key).lower()
            if any(word in lowered for word in _SECRET_WORDS):
                raise ValueError(
                    f"attribute {key!r} is secret-shaped; attributes must "
                    "carry non-secret claims only")
            if not isinstance(value, str):
                raise ValueError(f"attribute {key!r} must be a string")
            _check_text(value, f"attribute {key!r}", limit=120)
            clean[str(key)] = value
        object.__setattr__(self, "attributes", clean)

    @property
    def is_anonymous(self) -> bool:
        return self.label == "anonymous" or self.role == "anonymous"

    def to_dict(self) -> dict:
        """JSON-safe view; no secret material can be present by construction."""

        return {
            "label": self.label,
            "role": self.role,
            "tenant": self.tenant,
            "session_name": self.session_name,
            "attributes": dict(self.attributes),
            "liveness": self.liveness,
        }

    def __repr__(self) -> str:
        return (f"Identity(label={self.label!r}, role={self.role!r}, "
                f"tenant={self.tenant!r}, session={self.session_name!r})")


# ---------------------------------------------------------------------------
# objects
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ObjectRef:
    """One observed object, with provenance and a confidence in [0, 1].

    ``external_id`` is **target data**, not a credential: an opaque id, a
    UUID, or even a JWT-shaped value is a legitimate object identifier in
    some APIs.  It is deliberately not passed through the secret-shape guard;
    the guard exists for session material and attributes, not for the id the
    application itself uses.
    """

    type: str
    external_id: str
    owner_label: str | None = None
    tenant: str | None = None
    source: str = "response"
    confidence: float = 0.5

    def __post_init__(self) -> None:
        if not _TYPE_RE.match(self.type or ""):
            raise ValueError("object type must be lowercase kebab, 2-32 chars")
        if not self.external_id or len(self.external_id) > 200:
            raise ValueError("external_id must be 1-200 characters")
        if self.owner_label is not None and not _LABEL_RE.match(self.owner_label):
            raise ValueError("owner_label must be a lowercase label")
        if self.tenant is not None and not _LABEL_RE.match(self.tenant):
            raise ValueError("tenant must be a lowercase label")
        if self.source not in _SOURCES:
            raise ValueError(f"source must be one of {_SOURCES}")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0 and 1")

    @property
    def key(self) -> tuple[str, str]:
        return self.type, self.external_id

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "external_id": self.external_id,
            "owner_label": self.owner_label,
            "tenant": self.tenant,
            "source": self.source,
            "confidence": round(float(self.confidence), 3),
        }

    def __repr__(self) -> str:
        return (f"ObjectRef(type={self.type!r}, id={self.external_id!r}, "
                f"owner={self.owner_label!r}, tenant={self.tenant!r}, "
                f"confidence={self.confidence})")


class Ownership:
    """A merge of object observations; a conflict becomes ``unknown``."""

    def __init__(self) -> None:
        self._objects: dict[tuple[str, str], ObjectRef] = {}
        self._conflicts: set[tuple[str, str]] = set()

    def add(self, obj: ObjectRef) -> None:
        current = self._objects.get(obj.key)
        if current is None:
            self._objects[obj.key] = obj
            return
        same_owner = (current.owner_label == obj.owner_label
                      and current.tenant == obj.tenant)
        if same_owner:
            if obj.confidence > current.confidence:
                self._objects[obj.key] = obj
            return
        # Two sources disagree about who owns it.  Do not pick a winner:
        # an unknown owner is safer than a wrong expectation.
        self._conflicts.add(obj.key)
        self._objects[obj.key] = ObjectRef(
            type=obj.type, external_id=obj.external_id,
            owner_label=None, tenant=None, source="conflict",
            confidence=min(current.confidence, obj.confidence))

    def get(self, object_type: str, external_id: str) -> ObjectRef | None:
        return self._objects.get((object_type, external_id))

    def of_type(self, object_type: str) -> list[ObjectRef]:
        return [obj for obj in self._objects.values()
                if obj.type == object_type]

    def owned_by(self, label: str) -> list[ObjectRef]:
        return [obj for obj in self._objects.values()
                if obj.owner_label == label]

    def tenant_of(self, object_type: str, external_id: str) -> str | None:
        obj = self.get(object_type, external_id)
        return obj.tenant if obj else None

    def unknown(self) -> list[ObjectRef]:
        return [obj for obj in self._objects.values()
                if obj.owner_label is None or obj.tenant is None]

    @property
    def conflicts(self) -> list[tuple[str, str]]:
        return sorted(self._conflicts)

    def __len__(self) -> int:
        return len(self._objects)

    def to_dict(self) -> dict:
        return {
            "objects": [obj.to_dict() for obj in self._objects.values()],
            "conflicts": [list(key) for key in sorted(self._conflicts)],
        }


# ---------------------------------------------------------------------------
# matrix
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Endpoint:
    """A route to test.  ``object_type=None`` means function-level authz."""

    path: str
    method: str = "GET"
    object_type: str | None = None
    action: Action = "read"
    allowed_roles: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.path.startswith("/"):
            raise ValueError("endpoint path must start with '/'")
        if self.method.upper() not in ("GET", "HEAD", "POST", "PUT",
                                       "PATCH", "DELETE"):
            raise ValueError("unsupported method")
        if self.object_type is not None and not _TYPE_RE.match(self.object_type):
            raise ValueError("object_type must be a lowercase type label")
        if self.action not in ("read", "write", "admin"):
            raise ValueError("action must be read, write or admin")
        for role in self.allowed_roles:
            if not _ROLE_RE.match(role):
                raise ValueError(f"allowed role {role!r} is not a label")

    @property
    def method_upper(self) -> str:
        return self.method.upper()


@dataclass(frozen=True)
class MatrixCell:
    """One expected/observed comparison.  ``control`` marks the row control."""

    endpoint: str
    method: str
    identity: str
    object_type: str | None
    object_id: str | None
    expected: Expected
    reason: str
    control: bool = False

    @property
    def cell_id(self) -> str:
        obj = f"{self.object_type or '-'}:{self.object_id or '-'}"
        return f"{self.method} {self.endpoint} {obj} {self.identity}"

    def to_dict(self) -> dict:
        return {
            "cell_id": self.cell_id,
            "endpoint": self.endpoint,
            "method": self.method,
            "identity": self.identity,
            "object_type": self.object_type,
            "object_id": self.object_id,
            "expected": self.expected,
            "reason": self.reason,
            "control": self.control,
        }


class MatrixPlan:
    """Enumerate authorization cells; reject a plan that cannot be judged.

    A plan is rejected when:

    * an identity has no liveness note (we cannot tell an expired session from
      a denied request);
    * a row has no negative control (a 200 would have nothing to compare
      against);
    * a row has no positive expectation (an all-unknown row cannot distinguish
      "correctly denied" from "we do not know");
    * two identities share a label;
    * an object endpoint has no objects of its type;
    * a function-level endpoint declares no allowed roles.

    Rejection happens at construction, before any request exists.
    """

    def __init__(self, ownership: Ownership,
                 identities: Iterable[Identity],
                 endpoints: Iterable[Endpoint], *,
                 admin_roles: tuple[str, ...] = ("admin",)) -> None:
        self.ownership = ownership
        self.identities = tuple(identities)
        self.endpoints = tuple(endpoints)
        for role in admin_roles:
            if not _ROLE_RE.match(role):
                raise PlanError(f"admin role {role!r} is not a label")
        self.admin_roles = tuple(admin_roles)
        self._validate_identities()
        self._validate_endpoints()
        self._cells = self._build()

    def _validate_endpoints(self) -> None:
        if not self.endpoints:
            raise PlanError("a matrix needs at least one endpoint")
        seen: set[tuple[str, str, str | None, str]] = set()
        for endpoint in self.endpoints:
            key = (endpoint.method_upper, endpoint.path,
                   endpoint.object_type, endpoint.action)
            if key in seen:
                raise PlanError(
                    f"duplicate endpoint: {endpoint.method_upper} "
                    f"{endpoint.path}")
            seen.add(key)

    def _validate_identities(self) -> None:
        if not self.identities:
            raise PlanError("a matrix needs at least one identity")
        labels = [identity.label for identity in self.identities]
        if len(labels) != len(set(labels)):
            raise PlanError("duplicate identity label")
        missing = [identity.label for identity in self.identities
                   if not (identity.liveness or "").strip()]
        if missing:
            raise PlanError(
                "identity without a liveness note: " + ", ".join(missing))

    def _expected(self, identity: Identity, obj: ObjectRef | None,
                  endpoint: Endpoint) -> tuple[Expected, str]:
        if identity.is_anonymous:
            return "deny", "anonymous identity"
        if obj is None:
            if endpoint.allowed_roles:
                if identity.role in endpoint.allowed_roles:
                    return "allow", f"role {identity.role} is declared"
                return "deny", f"role {identity.role} is not declared"
            return "unknown", "function-level policy not declared"
        if obj.owner_label is None or obj.tenant is None:
            return "unknown", "object ownership is unknown"
        if obj.tenant != identity.tenant:
            return "deny", f"tenant {identity.tenant} != object tenant {obj.tenant}"
        if obj.owner_label == identity.label:
            return "allow", "identity owns the object"
        if identity.role in self.admin_roles:
            return "allow", f"role {identity.role} is an admin role"
        if endpoint.action in ("read", "write"):
            return "deny", "same tenant but not the owner"
        return "unknown", "no rule for this role and action"

    def _build(self) -> tuple[MatrixCell, ...]:
        projected = 0
        for endpoint in self.endpoints:
            count = (len(self.ownership.of_type(endpoint.object_type))
                     if endpoint.object_type else 1)
            projected += count * len(self.identities)
        if projected > MAX_CELLS:
            raise PlanError(
                f"matrix would create {projected} cells; the cap is "
                f"{MAX_CELLS}. Split the plan by service.")
        cells: list[MatrixCell] = []
        for endpoint in self.endpoints:
            objects: list[ObjectRef | None]
            if endpoint.object_type is None:
                objects = [None]
            else:
                objects = list(self.ownership.of_type(endpoint.object_type))
                if not objects:
                    raise PlanError(
                        f"no objects of type {endpoint.object_type!r} for "
                        f"{endpoint.method_upper} {endpoint.path}")
            for obj in objects:
                row: list[MatrixCell] = []
                for identity in self.identities:
                    expected, reason = self._expected(identity, obj, endpoint)
                    row.append(MatrixCell(
                        endpoint=endpoint.path,
                        method=endpoint.method_upper,
                        identity=identity.label,
                        object_type=endpoint.object_type,
                        object_id=obj.external_id if obj else None,
                        expected=expected,
                        reason=reason))
                denies = [cell for cell in row if cell.expected == "deny"]
                if not denies:
                    raise PlanError(
                        "row has no negative control: "
                        f"{endpoint.method_upper} {endpoint.path} "
                        f"{obj.external_id if obj else '-'}")
                allows = [cell for cell in row if cell.expected == "allow"]
                if not allows:
                    raise PlanError(
                        "row has no positive expectation: "
                        f"{endpoint.method_upper} {endpoint.path} "
                        f"{obj.external_id if obj else '-'}")
                # The first deny is the control for the row.  A row can have
                # several denies; marking one keeps the evidence explicit.
                control_id = denies[0].cell_id
                row = [replace(cell, control=True)
                       if cell.cell_id == control_id else cell
                       for cell in row]
                cells.extend(row)
        return tuple(cells)

    @property
    def cells(self) -> tuple[MatrixCell, ...]:
        return self._cells

    def rows(self) -> dict[tuple[str, str, str | None, str | None],
                           list[MatrixCell]]:
        grouped: dict[tuple[str, str, str | None, str | None],
                      list[MatrixCell]] = {}
        for cell in self._cells:
            key = (cell.method, cell.endpoint, cell.object_type,
                   cell.object_id)
            grouped.setdefault(key, []).append(cell)
        return grouped

    def controls(self) -> list[MatrixCell]:
        return [cell for cell in self._cells if cell.control]

    def to_dict(self) -> dict:
        return {
            "identities": [identity.to_dict() for identity in self.identities],
            "endpoints": [
                {"path": endpoint.path, "method": endpoint.method_upper,
                 "object_type": endpoint.object_type,
                 "action": endpoint.action,
                 "allowed_roles": list(endpoint.allowed_roles)}
                for endpoint in self.endpoints
            ],
            "cells": [cell.to_dict() for cell in self._cells],
        }

    def preview(self) -> list[dict]:
        return [cell.to_dict() for cell in self._cells]


# ---------------------------------------------------------------------------
# persistence
# ---------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
  label TEXT PRIMARY KEY,
  role TEXT,
  tenant TEXT,
  session_name TEXT,
  attributes_json TEXT NOT NULL DEFAULT '{}',
  liveness TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS objects (
  type TEXT NOT NULL,
  external_id TEXT NOT NULL,
  owner_label TEXT,
  tenant TEXT,
  source TEXT NOT NULL,
  confidence REAL NOT NULL,
  first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (type, external_id)
);
"""


class IdentityStore:
    """Lazy, project-local sqlite persistence.

    The caller passes a database path.  A dedicated ``identity.db`` next to
    ``project.db`` is the intended use: it keeps the identity tables out of
    the scan schema, so this phase needs no ``db.py`` migration.  Passing
    ``project.db`` is rejected unless ``allow_shared_db=True`` is explicit.
    The module creates its own tables on first use.
    """

    def __init__(self, db_path: str | Path, *,
                 allow_shared_db: bool = False) -> None:
        self.path = Path(db_path)
        if not allow_shared_db and self.path.name == "project.db":
            raise ValueError(
                "IdentityStore expects a dedicated identity.db; pass "
                "allow_shared_db=True to create identity tables inside "
                "project.db")
        self._conn: sqlite3.Connection | None = None

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000")
            conn.executescript(_SCHEMA)
            conn.commit()
            self._conn = conn
        return self._conn

    def save_identity(self, identity: Identity) -> None:
        conn = self._connect()
        conn.execute(
            "INSERT INTO identities(label, role, tenant, session_name, "
            "attributes_json, liveness) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(label) DO UPDATE SET role=excluded.role, "
            "tenant=excluded.tenant, session_name=excluded.session_name, "
            "attributes_json=excluded.attributes_json, "
            "liveness=excluded.liveness",
            (identity.label, identity.role, identity.tenant,
             identity.session_name, json.dumps(identity.attributes,
                                               sort_keys=True),
             identity.liveness))
        conn.commit()

    def load_identities(self) -> list[Identity]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT label, role, tenant, session_name, attributes_json, "
            "liveness FROM identities ORDER BY label").fetchall()
        out: list[Identity] = []
        for row in rows:
            try:
                attributes = json.loads(row["attributes_json"] or "{}")
            except (TypeError, ValueError) as exc:
                raise PlanError(
                    f"identity {row['label']!r} has invalid attributes_json: "
                    f"{exc}") from exc
            out.append(Identity(
                label=row["label"], role=row["role"], tenant=row["tenant"],
                session_name=row["session_name"], attributes=attributes,
                liveness=row["liveness"]))
        return out

    def save_object(self, obj: ObjectRef) -> None:
        conn = self._connect()
        conn.execute(
            "INSERT INTO objects(type, external_id, owner_label, tenant, "
            "source, confidence) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(type, external_id) DO UPDATE SET "
            "owner_label=excluded.owner_label, tenant=excluded.tenant, "
            "source=excluded.source, confidence=excluded.confidence",
            (obj.type, obj.external_id, obj.owner_label, obj.tenant,
             obj.source, float(obj.confidence)))
        conn.commit()

    def load_ownership(self) -> Ownership:
        conn = self._connect()
        rows = conn.execute(
            "SELECT type, external_id, owner_label, tenant, source, "
            "confidence FROM objects").fetchall()
        ownership = Ownership()
        for row in rows:
            ownership.add(ObjectRef(
                type=row["type"], external_id=row["external_id"],
                owner_label=row["owner_label"], tenant=row["tenant"],
                source=row["source"], confidence=float(row["confidence"])))
        return ownership

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> "IdentityStore":
        self._connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()


__all__ = [
    "Endpoint",
    "Expected",
    "Identity",
    "IdentityStore",
    "MatrixCell",
    "MatrixPlan",
    "ObjectRef",
    "Ownership",
    "PlanError",
]
