"""Per-project test accounts, bound to one target each.

Why this is not part of ``sessions``: a session is a credential jar (cookies or
a bearer token) keyed by host, while an *account* is the role that credential
plays in a comparison — owner, peer, admin.  A capability that reads an object
as its owner and then as a peer needs both halves declared, and the pair must
belong to the same program so two projects can never share an accidental
account.

Design rules (operator request, 2026-12-02):

* every account belongs to exactly one project database — there is no global
  account table, so deleting a project deletes its accounts;
* ``target`` must be the project's root target or a subdomain of it, which is
  what stops a ``peer`` from one engagement being replayed against another;
* the credential itself stays in ``sessions``: an account stores the *session
  name* only, so a rotated cookie is not copied into a second store;
* ``role`` is a small fixed vocabulary (owner, peer, admin, other) because
  capabilities compare roles, not free text.

``pair()`` is the one call a capability needs: it returns the owner and peer
for a host, preferring explicit roles and falling back to declaration order.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from app import db, scope, sessions

ROLES = ("owner", "peer", "admin", "other")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS test_accounts (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL,
  target TEXT NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  session TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_test_accounts_target ON test_accounts(target);
"""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def ensure_schema(db_path: Path) -> None:
    conn = db.get_conn(db_path)
    try:
        conn.executescript(_SCHEMA)
        conn.commit()
    finally:
        conn.close()


def _root_host(project) -> str:
    try:
        return scope.target_host(str(project.root_target or ""))
    except (ValueError, AttributeError):
        return ""


def _validate(project, name: str, role: str, target: str,
              session: str) -> str:
    name = str(name or "").strip()
    if not name or len(name) > 120:
        raise ValueError("account name must be 1-120 characters")
    if role not in ROLES:
        raise ValueError(f"role must be one of {list(ROLES)}, not {role!r}")
    host = scope.target_host(str(target or ""))
    root = _root_host(project)
    if root and not (host == root or host.endswith("." + root)):
        raise ValueError(
            f"account target {host!r} is not the project's target {root!r}; "
            "an account belongs to one program")
    if session:
        sessions.get_session(project, session)   # raises SessionError if absent
    return host


def add_account(project, *, name: str, role: str, target: str,
                username: str = "", session: str = "",
                notes: str = "") -> dict:
    host = _validate(project, name, role, target, session)
    ensure_schema(project.db_path)
    now = _now()
    conn = db.get_conn(project.db_path)
    try:
        try:
            conn.execute(
                "INSERT INTO test_accounts "
                "(name, role, target, username, session, notes, created_at, "
                "updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (str(name).strip(), role, host, str(username or ""),
                 str(session or ""), str(notes or ""), now, now))
        except Exception as exc:  # sqlite3.IntegrityError without the import
            if "UNIQUE" in str(exc):
                raise ValueError(f"account {name!r} already exists") from exc
            raise
        conn.commit()
    finally:
        conn.close()
    return get_account(project, name)


def _row(row) -> dict:
    return {
        "name": row["name"], "role": row["role"], "target": row["target"],
        "username": row["username"], "session": row["session"],
        "notes": row["notes"], "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def get_account(project, name: str) -> dict:
    ensure_schema(project.db_path)
    conn = db.get_conn(project.db_path)
    try:
        row = conn.execute("SELECT * FROM test_accounts WHERE name=?",
                           (str(name).strip(),)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise KeyError(f"no test account named {name!r}")
    return _row(row)


def list_accounts(project, target: str = "") -> list[dict]:
    ensure_schema(project.db_path)
    conn = db.get_conn(project.db_path)
    try:
        if target:
            rows = conn.execute(
                "SELECT * FROM test_accounts WHERE target=? ORDER BY id",
                (scope.target_host(str(target)),)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM test_accounts ORDER BY id").fetchall()
    finally:
        conn.close()
    return [_row(row) for row in rows]


def remove_account(project, name: str) -> bool:
    ensure_schema(project.db_path)
    conn = db.get_conn(project.db_path)
    try:
        cur = conn.execute("DELETE FROM test_accounts WHERE name=?",
                           (str(name).strip(),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def accounts_for(project, host: str) -> list[dict]:
    """Accounts whose target owns ``host`` (exact or parent domain)."""
    try:
        wanted = scope.target_host(str(host))
    except ValueError:
        return []
    out = []
    for account in list_accounts(project):
        target = str(account["target"])
        if wanted == target or wanted.endswith("." + target):
            out.append(account)
    return out


def pair(project, host: str) -> tuple[dict | None, dict | None]:
    """The owner/peer pair for one host, or (None, None).

    A peer is only returned when it is a *different* account; a program with a
    single account gets (owner, None) and a comparing capability stays off.
    """
    rows = accounts_for(project, host)
    if not rows:
        return None, None
    owner = next((row for row in rows if row["role"] == "owner"), rows[0])
    peer = next((row for row in rows
                 if row["name"] != owner["name"] and row["role"] == "peer"), None)
    if peer is None:
        peer = next((row for row in rows
                     if row["name"] != owner["name"] and row["role"] != "owner"),
                    None)
    return owner, peer


def summary(project) -> dict:
    rows = list_accounts(project)
    return {"accounts": len(rows),
            "roles": {role: sum(1 for row in rows if row["role"] == role)
                      for role in ROLES},
            "targets": sorted({row["target"] for row in rows})}


def _project_from_dir(path: Path):
    from app.models import Project
    path = Path(path)
    meta = {}
    conn = db.get_conn(path / "project.db")
    try:
        meta = {row["key"]: row["value"] for row in
                conn.execute("SELECT key, value FROM project_meta")}
    finally:
        conn.close()
    root = meta.get("root_target") or meta.get("name") or path.name
    return Project(name=meta.get("name") or path.name, root_target=root,
                   project_dir=path, db_path=path / "project.db",
                   scope_path=path / ".scope")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-dir", required=True)
    sub = parser.add_subparsers(dest="command", required=True)

    add = sub.add_parser("add")
    add.add_argument("--name", required=True)
    add.add_argument("--role", required=True, choices=ROLES)
    add.add_argument("--target", required=True)
    add.add_argument("--username", default="")
    add.add_argument("--session", default="")
    add.add_argument("--notes", default="")

    listing = sub.add_parser("list")
    listing.add_argument("--target", default="")

    remove = sub.add_parser("remove")
    remove.add_argument("--name", required=True)

    args = parser.parse_args(argv)
    project = _project_from_dir(Path(args.project_dir))
    if args.command == "add":
        print(json.dumps(add_account(
            project, name=args.name, role=args.role, target=args.target,
            username=args.username, session=args.session, notes=args.notes),
            indent=2, ensure_ascii=False))
    elif args.command == "list":
        print(json.dumps(list_accounts(project, args.target), indent=2,
                         ensure_ascii=False))
    else:
        print(json.dumps({"removed": remove_account(project, args.name)}))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
