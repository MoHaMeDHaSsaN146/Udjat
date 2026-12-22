"""The one gate every state-changing request has to pass.

A scanner that can POST is a scanner that can delete a row, create an order or
change a password.  The default here is **deny**, enforced at the transport
(``scope.urlopen``) as well as in ``checks._http``: any method outside
GET/HEAD/OPTIONS is refused unless the operator has explicitly opened the door
for this run *and* named the host it applies to.  A module that already
obtained approval marks its request ``_udjat_mutation = "approved"``; a fixed
read-only query declares ``"readonly"`` and is recorded by :func:`readonly`.

Opening the door
----------------
``UDJAT_MUTATION_POLICY``
    ``deny`` (default) — refuse every non-safe method.  If the variable is set
               explicitly, deny wins even over the loopback exemption below.
    ``ask``  — print the exact request and wait for ``yes`` on a terminal.
               Without a TTY this behaves like ``deny``: an unattended scan can
               never approve its own mutation.
    ``allow`` — approve, but only when ``UDJAT_MUTATION_SCOPE`` names the
               request's host.  A policy without a scope is a configuration
               error, not an open door.

``UDJAT_MUTATION_CONFIG`` may point at a JSON file carrying the same two
values (``{"policy": "allow", "scope": "192.0.2.10"}``).  Without it, a run
started from a shared source (``UDJAT_SRC``) reads
``<source>/data/mutation-policy.json``.  The environment always wins.  The
file lets the operator open and close the door without restarting the server;
a missing or malformed file is simply no configuration, i.e. deny.

Every decision — allowed, refused or unanswered — is appended to
``UDJAT_MUTATION_LOG`` (default ``data/mutations.jsonl``) with the method, the
URL, the reason the caller gave and a body length/hash.  The body itself is
never written: a subscription test carries an address and a login test carries
a password.

One exemption, and only one: a **loopback** host (``127.0.0.1``, ``::1``,
``localhost``).  A fixture or a PracticeA container on this machine is not a live
target, and refusing it would break the tool's own verified checks and its
integration tests — a network ban that wide is not a safety feature, it is an
outage.  Every live target still needs an explicit policy, and an explicit
``deny`` overrides the exemption.

This module deliberately does no network I/O and imports nothing from the scan
engine, so ``checks`` can depend on it without a cycle.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
POLICY_ENV = "UDJAT_MUTATION_POLICY"
SCOPE_ENV = "UDJAT_MUTATION_SCOPE"
AUDIT_ENV = "UDJAT_MUTATION_LOG"
CONFIG_ENV = "UDJAT_MUTATION_CONFIG"
DEFAULT_AUDIT = Path("data") / "mutations.jsonl"
POLICIES = ("deny", "ask", "allow")

_lock = threading.Lock()


def _managed_path() -> Path:
    from app.config import DATA_DIR

    return DATA_DIR / "mutation-policy.json"


def _config_path() -> Path:
    raw = os.environ.get(CONFIG_ENV, "").strip()
    if raw:
        return Path(raw).expanduser()
    managed = _managed_path()
    if managed.exists():
        return managed
    source = os.environ.get("UDJAT_SRC", "").strip()
    if source:
        shared = Path(source).expanduser() / "data" / "mutation-policy.json"
        if shared.exists():
            return shared
    return managed


def _file_settings() -> dict:
    path = _config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def set_policy(policy_value: str, scope_value: str) -> dict:
    """Persist an operator decision; the next request reads it immediately."""
    chosen = str(policy_value or "").strip().lower()
    if chosen not in POLICIES:
        raise ValueError(f"policy must be one of: {', '.join(POLICIES)}")
    host = str(scope_value or "").strip().lower()
    if chosen == "allow" and not host:
        raise ValueError("allow needs a host scope")
    path = _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"policy": chosen, "scope": host,
               "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    os.replace(temporary, path)
    _audit({"at": payload["updated_at"], "method": "CONFIG", "url": str(path),
            "host": host, "reason": "operator changed the mutation policy",
            "body_len": 0, "body_sha256": "", "policy": chosen,
            "scope": host, "decision": "policy-set", "why": "via dashboard"})
    log.warning("mutation policy set to %r for %r", chosen, host)
    return payload


def _configured_policy() -> str | None:
    """The explicit policy, environment first, or None when unconfigured."""
    raw = os.environ.get(POLICY_ENV)
    if raw is not None and raw.strip():
        return raw.strip().lower()
    value = str(_file_settings().get("policy") or "").strip().lower()
    return value or None


def policy() -> str:
    value = _configured_policy() or "deny"
    if value not in POLICIES:
        log.warning("unknown mutation policy %r; treating as deny", value)
        return "deny"
    return value


def scope() -> str:
    raw = os.environ.get(SCOPE_ENV)
    if raw is not None and raw.strip():
        return raw.strip().lower()
    return str(_file_settings().get("scope") or "").strip().lower()


def audit_path() -> Path:
    raw = os.environ.get(AUDIT_ENV, "").strip()
    return Path(raw) if raw else DEFAULT_AUDIT


def _host_of(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def describe(method: str, url: str, body: bytes | None, reason: str) -> str:
    body = body or b""
    lines = [
        "==== MUTATION CONFIRMATION ====",
        f"{method.upper()} {url}",
        f"reason: {reason or '(none given)'}",
        f"body: {len(body)} bytes",
    ]
    return "\n".join(lines)


def _audit(record: dict) -> None:
    path = audit_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _lock, path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError as exc:  # an unwritable log must not become an approval
        log.warning("mutation audit log unavailable: %s", exc)


def confirm(method: str, url: str, body: bytes | None = None,
            reason: str = "", *, prompt=None, approval: str = "") -> bool:
    """Decide one non-safe request, and record the decision either way.

    ``approval`` is an explicit operator approval from a trusted local
    surface (for example the MITM proxy's allow-non-safe-methods setting).
    The caller is responsible for checking the target against its own scope
    first; the decision is still audited, and an explicit environment
    ``deny`` policy still wins over it.
    """
    body = body or b""
    method = method.upper()
    host = _host_of(url)
    operator_approval = str(approval or "").strip()
    record = {
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": method,
        "url": url,
        "host": host,
        "reason": reason,
        "body_len": len(body),
        "body_sha256": hashlib.sha256(body).hexdigest()[:16] if body else "",
        "policy": policy(),
        "scope": scope(),
        "approval": operator_approval,
    }
    if method in SAFE_METHODS:
        record["decision"] = "safe-method"
        _audit(record)
        return True

    choice = policy()
    approved = False
    why = ""
    env_deny = os.environ.get(POLICY_ENV, "").strip().lower() == "deny"
    if operator_approval and not env_deny:
        approved = True
        why = f"operator approved via {operator_approval}"
    elif (choice == "deny" and _configured_policy() is None
            and _host_of(url) in LOOPBACK_HOSTS):
        approved = True
        why = ("loopback lab target: not a live target (an explicit "
               f"{POLICY_ENV}=deny refuses it too)")
    elif choice == "allow":
        if not scope():
            why = f"{SCOPE_ENV} is empty: allow policy without a scope is refused"
        elif host != scope() and not host.endswith("." + scope()):
            why = f"host {host!r} is outside {SCOPE_ENV}={scope()!r}"
        else:
            approved = True
            why = "operator opened allow policy for this host"
    elif choice == "ask":
        print(describe(method, url, body, reason), file=sys.stderr)
        ask = prompt or _read_tty
        answer = ask("type 'yes' to send this request: ")
        approved = (answer or "").strip().lower() == "yes"
        why = "operator answered on the terminal" if approved else "no approval"
    else:
        why = f"policy {choice!r} refuses non-safe methods"

    record["decision"] = "allowed" if approved else "refused"
    record["why"] = why
    _audit(record)
    if approved:
        print(describe(method, url, body, reason), file=sys.stderr)
        log.warning("mutation allowed: %s %s (%s)", method, url, reason)
    else:
        log.warning("mutation refused: %s %s — %s", method, url, why)
    return approved


def _read_tty(prompt_text: str) -> str:
    if not sys.stdin or not sys.stdin.isatty():
        return ""
    try:
        return input(prompt_text)
    except (EOFError, KeyboardInterrupt):
        return ""


def permit(method: str, url: str, body: bytes | None = None,
           reason: str = "", *, approval: str = "") -> bool:
    """True for a safe method, otherwise the gate's decision.

    ``approval`` carries an explicit operator approval from a trusted local
    surface; see :func:`confirm`.
    """
    if method.upper() in SAFE_METHODS:
        return True
    return confirm(method, url, body, reason, approval=approval)


def readonly(method: str, url: str, body: bytes | None,
             reason: str = "fixed read-only query") -> bool:
    """Record a fixed, read-only query that does not need the allow policy.

    Reserved for queries the module itself owns and that cannot change state
    (GraphQL ``__typename`` / ``__schema``).  It is still audited, so the
    exception is visible in the same log as every other decision.
    """
    body = body or b""
    record = {
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": method.upper(),
        "url": url,
        "host": _host_of(url),
        "reason": reason,
        "body_len": len(body),
        "body_sha256": hashlib.sha256(body).hexdigest()[:16] if body else "",
        "policy": policy(),
        "scope": scope(),
        "decision": "allowed",
        "why": "fixed read-only query declared by the caller",
    }
    _audit(record)
    return True
