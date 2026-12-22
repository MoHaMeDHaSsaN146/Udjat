"""Per-host target context for technique cards.

A card is matched against a *route*, but the decision to send it also depends
on what the collectors already know about the **host**:

* two hosts (or two A records) are different assets — a result on one never
  stands for the other, and the graph shows them separately;
* a WAF answer (403/406/429) is a block, not a negative; the card's verdict
  must say so instead of pretending the technique was absent;
* a card that names a database engine is pointless on a host already
  fingerprinted as a different engine.  Unknown stays unknown: an incomplete
  fingerprint never suppresses a test.

Everything here is read-only.  It reads ``findings``, ``tech_stack`` and
``hosts`` — the rows collectors already wrote — and never sends a request.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from app import db

#: Older waf_detect rows kept wafw00f's ANSI colours; strip them on read.
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

#: Provider/engine spellings the collectors produce, mapped to one canonical
#: name.  A card declares the canonical lower-case name.
DBMS_ALIASES: dict[str, str] = {
    "mariadb": "mysql",
    "mysql": "mysql",
    "postgresql": "postgresql",
    "postgres": "postgresql",
    "pgsql": "postgresql",
    "microsoft sql server": "mssql",
    "sql server": "mssql",
    "mssql": "mssql",
    "oracle database": "oracle",
    "oracle": "oracle",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "mongodb": "mongodb",
    "mongo": "mongodb",
    "redis": "redis",
    "cassandra": "cassandra",
    "cql": "cassandra",
    "neo4j": "neo4j",
    "cypher": "neo4j",
    "elasticsearch": "elasticsearch",
    "opensearch": "elasticsearch",
}

#: A ``waf`` finding with one of these values means "no WAF observed", not a
#: provider name.  ``unknown`` is deliberately in the absent list: it is not
#: evidence of protection.
_WAF_ABSENT_PREFIXES = ("no-waf", "no waf", "not protected", "unknown")

_WAF_BLOCK_STATUSES = frozenset({403, 406, 429})


@dataclass(frozen=True)
class HostProfile:
    """What the collectors know about one host, with unknown kept unknown."""

    host: str
    ips: tuple[str, ...] = ()
    waf: tuple[str, ...] = ()
    dbms: tuple[str, ...] = ()
    products: tuple[str, ...] = ()

    @property
    def waf_present(self) -> bool:
        return bool(self.waf)

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, "ips": list(self.ips),
                "waf": list(self.waf), "dbms": list(self.dbms),
                "products": list(self.products)}


@dataclass(frozen=True)
class Decision:
    """Whether one card may run on one host, and the reason it may not."""

    allowed: bool
    reason: str = ""
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason,
                "notes": list(self.notes)}


def canonical_dbms(value: str) -> str:
    """Canonical engine name for one fingerprint token, or ``""``."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text in DBMS_ALIASES:
        return DBMS_ALIASES[text]
    # Longest alias first so "microsoft sql server" wins over "sql server"
    # and "oracle database" over "oracle".  The lookarounds keep "mysqlnd"
    # from silently becoming MySQL.
    for alias, engine in sorted(DBMS_ALIASES.items(),
                                key=lambda item: -len(item[0])):
        if re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", text):
            return engine
    return ""


def engines_in(*values: str) -> tuple[str, ...]:
    """Every canonical engine named by a set of fingerprint strings."""
    out: list[str] = []
    for value in values:
        engine = canonical_dbms(value)
        if engine and engine not in out:
            out.append(engine)
    return tuple(out)


def _waf_value(value: str) -> str:
    text = " ".join(_ANSI_ESCAPE_RE.sub("", str(value or "")).split())
    low = text.lower()
    if not text or low.startswith(_WAF_ABSENT_PREFIXES):
        return ""
    return text[:120]


def _valid_ips(values: Any) -> list[str]:
    out: list[str] = []
    if isinstance(values, str):
        values = [part.strip() for part in values.split(",")]
    if not isinstance(values, (list, tuple)):
        return out
    for value in values:
        text = str(value or "").strip().strip("[]")
        try:
            ipaddress.ip_address(text)
        except ValueError:
            continue
        if text not in out:
            out.append(text)
    return out


def _dns_ips(value: str, raw_json: str | None) -> list[str]:
    """IPs from a ``dns_record`` row (``host -> a, b`` or a dnsx JSON line)."""
    text = str(value or "")
    _head, sep, tail = text.partition("->")
    if sep:
        return _valid_ips(tail)
    try:
        raw = json.loads(raw_json or "{}")
    except (TypeError, ValueError):
        raw = {}
    if isinstance(raw, Mapping):
        return _valid_ips(raw.get("a") or raw.get("ips") or [])
    return []


def profiles_for_db(db_path: Path) -> dict[str, HostProfile]:
    """Every known host as a profile; a DB read failure returns no profiles."""
    hostnames: list[str] = []
    try:
        hostnames = [str(name).lower() for name in db.list_hostnames(db_path)]
    except (OSError, ValueError, sqlite3.Error):
        return {}
    if not hostnames:
        return {}
    ips: dict[str, list[str]] = {name: [] for name in hostnames}
    waf: dict[str, list[str]] = {name: [] for name in hostnames}
    products: dict[str, list[str]] = {name: [] for name in hostnames}
    engines: dict[str, list[str]] = {name: [] for name in hostnames}
    conn = db.get_conn(db_path)
    try:
        rows = conn.execute(
            # Only the latest scan that produced each kind counts.  A WAF
            # removed since the last scan, or an IP that no longer answers,
            # must not keep gating or labelling the host forever.
            "SELECT h.hostname AS host, f.kind, f.value, f.raw_json "
            "FROM findings f JOIN hosts h ON h.id=f.host_id "
            "WHERE f.kind IN ('dns_record', 'waf') AND f.scan_id = ("
            "  SELECT MAX(f2.scan_id) FROM findings f2 "
            "  WHERE f2.host_id=f.host_id AND f2.kind=f.kind) "
            "ORDER BY f.id DESC LIMIT 5000").fetchall()
        for row in rows:
            host = str(row["host"] or "").lower()
            if host not in ips:
                continue
            kind = str(row["kind"] or "")
            if kind == "dns_record":
                for address in _dns_ips(str(row["value"]),
                                        row["raw_json"]):
                    if address not in ips[host]:
                        ips[host].append(address)
            elif kind == "waf":
                name = _waf_value(str(row["value"]))
                if name and name not in waf[host]:
                    waf[host].append(name)
        try:
            tech = conn.execute(
                "SELECT h.hostname AS host, t.software_name AS name, "
                "t.version AS version FROM tech_stack t "
                "JOIN hosts h ON h.id=t.host_id").fetchall()
        except sqlite3.OperationalError:
            tech = []
        for row in tech:
            host = str(row["host"] or "").lower()
            if host not in products:
                continue
            name = str(row["name"] or "").strip()
            if not name:
                continue
            version = str(row["version"] or "").strip()
            label = f"{name} {version}".strip()
            if label.lower() not in {item.lower() for item in products[host]}:
                products[host].append(label)
            for engine in engines_in(name, label):
                if engine not in engines[host]:
                    engines[host].append(engine)
        # A capability probe that already reached a database records the
        # engine it saw.  That is stronger evidence than a banner and must
        # feed the same gate on the next scan.
        try:
            seen = conn.execute(
                "SELECT h.hostname AS host, f.raw_json FROM findings f "
                "JOIN hosts h ON h.id=f.host_id "
                "WHERE f.kind LIKE 'capability_%' "
                "AND f.raw_json LIKE '%dbms%' ORDER BY f.id DESC LIMIT 2000"
            ).fetchall()
        except sqlite3.OperationalError:
            seen = []
        for row in seen:
            host = str(row["host"] or "").lower()
            if host not in engines:
                continue
            try:
                raw = json.loads(row["raw_json"] or "{}")
            except (TypeError, ValueError):
                continue
            if not isinstance(raw, Mapping):
                continue
            engine = canonical_dbms(str(raw.get("dbms") or ""))
            if engine and engine not in engines[host]:
                engines[host].append(engine)
        # The DB-error card identifies an engine from the target's own error
        # text.  Once it has a positive observation, read the engine it named
        # so the next scan does not send another engine's payloads.
        try:
            error_rows = conn.execute(
                "SELECT h.hostname AS host, f.raw_json FROM findings f "
                "JOIN hosts h ON h.id=f.host_id "
                "WHERE f.kind='technique:dbms-error-identification' "
                "ORDER BY f.id DESC LIMIT 500").fetchall()
        except sqlite3.OperationalError:
            error_rows = []
        for row in error_rows:
            host = str(row["host"] or "").lower()
            if host not in engines:
                continue
            try:
                raw = json.loads(row["raw_json"] or "{}")
            except (TypeError, ValueError):
                continue
            if not isinstance(raw, Mapping):
                continue
            if raw.get("verdict") not in ("confirmed", "candidate"):
                continue
            engine = canonical_dbms(json.dumps(raw, ensure_ascii=False))
            if engine and engine not in engines[host]:
                engines[host].append(engine)
    except (OSError, ValueError, sqlite3.Error):
        return {}
    finally:
        conn.close()
    return {
        host: HostProfile(host=host, ips=tuple(values),
                          waf=tuple(waf[host]),
                          dbms=tuple(engines[host]),
                          products=tuple(products[host]))
        for host, values in ips.items()
    }


def profiles(project) -> dict[str, HostProfile]:
    return profiles_for_db(Path(project.db_path))


def profile_for(project, host: str) -> HostProfile:
    key = str(host or "").strip().lower()
    return profiles(project).get(key, HostProfile(host=key))


def _wanted_dbms(raw: Any) -> set[str]:
    if not isinstance(raw, (list, tuple)):
        return set()
    return {canonical_dbms(str(item)) for item in raw} - {""}


def decide(pack, profile: HostProfile | None) -> Decision:
    """May this card run on this host?

    Only a **known** different engine or an explicitly WAF-sensitive card is
    refused.  Missing context is not evidence against a route.
    """
    gates = getattr(pack, "context", None) or {}
    if profile is None:
        profile = HostProfile(host="")
    wanted = _wanted_dbms(gates.get("dbms"))
    if wanted and profile.dbms:
        known = set(profile.dbms)
        if not known & wanted:
            return Decision(
                False,
                f"known DBMS {sorted(known)} does not match this card's "
                f"{sorted(wanted)} — the payload would test the wrong engine")
    if gates.get("skip_if_waf") and profile.waf_present:
        return Decision(
            False,
            f"WAF observed ({profile.waf[0]}); this card declares "
            "skip_if_waf so its payload is not sent")
    notes: list[str] = []
    if profile.waf_present:
        notes.append(f"WAF observed: {profile.waf[0]}")
    if profile.dbms:
        notes.append("DBMS: " + ", ".join(profile.dbms))
    return Decision(True, notes=tuple(notes))


def _request_statuses(payload: Mapping[str, Any]) -> set[int]:
    out: set[int] = set()
    for request in payload.get("requests") or ():
        if not isinstance(request, Mapping):
            continue
        status = request.get("status")
        try:
            value = int(status)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        if 100 <= value <= 599:
            out.add(value)
    return out


def annotate(payload: Mapping[str, Any],
             profile: HostProfile | None) -> dict[str, Any]:
    """Attach host context and turn a WAF block into an honest verdict.

    A 403/406/429 while a WAF is known is not a clean negative: the request
    was refused, so the technique was not observed.  ``confirmed`` and
    ``candidate`` are never downgraded here — only a negative/inconclusive
    answer is replaced by a WAF-specific inconclusive.
    """
    out = dict(payload)
    if profile is None:
        return out
    out["host_context"] = profile.to_dict()
    if not profile.waf_present:
        return out
    statuses = _request_statuses(out)
    blocked = sorted(statuses & _WAF_BLOCK_STATUSES)
    if not blocked:
        return out
    out["waf_blocked"] = True
    out["waf_block_status"] = blocked[0]
    if out.get("verdict") in ("negative", "inconclusive"):
        previous = str(out.get("reason") or "")
        out["verdict"] = "inconclusive"
        out["reason"] = (
            f"WAF ({profile.waf[0]}) answered {blocked[0]}; a block is not a "
            f"negative. {previous}".strip())
    return out


__all__ = ["DBMS_ALIASES", "Decision", "HostProfile", "annotate",
           "canonical_dbms", "decide", "engines_in", "profile_for",
           "profiles", "profiles_for_db"]
