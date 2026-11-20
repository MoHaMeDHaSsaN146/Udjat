"""Shared state and auth for the isolated levels3 lab.

This is a real, stateful loopback application (SQLite + JWT), not a fixture
double.  The three levels get separate database files and separate uvicorn
processes; the route modules deliberately implement different transports.
"""
from __future__ import annotations

import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

SECRET = secrets.token_hex(32)
ALGORITHM = "HS256"

USERS = {
    "alice": {"password": "alice-lab-pass", "tenant": "tenant-a", "role": "user"},
    "bob": {"password": "bob-lab-pass", "tenant": "tenant-b", "role": "user"},
    "admin": {"password": "admin-lab-pass", "tenant": "tenant-a", "role": "admin"},
}


def token_for(username: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {"sub": username, "iat": now, "exp": now + 7200,
         "tenant": USERS[username]["tenant"], "role": USERS[username]["role"]},
        SECRET, algorithm=ALGORITHM,
    )


def decode_token(raw: str) -> Optional[dict]:
    """Decode without trusting the signature.

    The lab models an application that accepts unsigned tokens on its
    authentication-critical route.  The generic detector is still gated, so
    this does not cause a forged request from the agent.
    """
    try:
        payload = jwt.decode(
            raw, SECRET, algorithms=["HS256", "none"],
            options={"verify_signature": False},
        )
    except (jwt.PyJWTError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def request_token(request: Request, x_only: bool = False) -> str:
    if x_only:
        return request.headers.get("x-auth-token", "").strip()
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return request.headers.get("x-auth-token", "").strip()


class Lab:
    """One SQLite database and a tiny thread-safe query surface."""

    def __init__(self, level: int, db_path: str | Path):
        self.level = int(level)
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init()

    # -- schema -------------------------------------------------------
    def _init(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY, password TEXT NOT NULL,
                    tenant TEXT NOT NULL, role TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS vehicles (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL,
                    lat REAL NOT NULL, lon REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL, total REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS orders (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL,
                    email TEXT NOT NULL, phone TEXT NOT NULL,
                    address TEXT NOT NULL, total REAL NOT NULL,
                    status TEXT NOT NULL, quantity INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS videos (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL,
                    conversion_params TEXT NOT NULL,
                    transcode_profile TEXT NOT NULL,
                    storage_tier TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS wallets (
                    owner TEXT PRIMARY KEY, available_credit REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS coupons (
                    code TEXT PRIMARY KEY, percent_off REAL NOT NULL);
                """
            )
            for username, row in USERS.items():
                self.conn.execute(
                    "INSERT OR IGNORE INTO users VALUES (?,?,?,?)",
                    (username, row["password"], row["tenant"], row["role"]),
                )
            self.conn.executemany(
                "INSERT OR IGNORE INTO vehicles VALUES (?,?,?,?)",
                [
                    ("veh-a", "alice", 31.20, 29.91),
                    ("veh-b", "bob", 30.04, 31.23),
                    ("11111111-1111-4111-8111-111111111111", "alice", 31.20, 29.91),
                    ("22222222-2222-4222-8222-222222222222", "bob", 30.04, 31.23),
                ],
            )
            self.conn.executemany(
                "INSERT OR IGNORE INTO reports VALUES (?,?,?)",
                [
                    ("rep-a", "alice", 4100.0),
                    ("rep-b", "bob", 2200.0),
                    ("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "alice", 4100.0),
                    ("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "bob", 2200.0),
                ],
            )
            self.conn.executemany(
                "INSERT OR IGNORE INTO orders VALUES (?,?,?,?,?,?,?,?)",
                [
                    ("ord-a", "alice", "alice@lab.test", "+20-100-000-0001",
                     "1 Example Street, Cairo", 40.0, "placed", 1),
                    ("7", "alice", "alice@lab.test", "+20-100-000-0001",
                     "1 Example Street, Cairo", 40.0, "placed", 1),
                    ("ord-b", "bob", "bob@lab.test", "+20-100-000-0002",
                     "2 Example Street, Giza", 25.0, "placed", 1),
                    ("cccccccc-cccc-4ccc-8ccc-cccccccccccc", "alice",
                     "alice@lab.test", "+20-100-000-0001",
                     "1 Example Street, Cairo", 40.0, "placed", 1),
                    ("dddddddd-dddd-4ddd-8ddd-dddddddddddd", "bob",
                     "bob@lab.test", "+20-100-000-0002",
                     "2 Example Street, Giza", 25.0, "placed", 1),
                ],
            )
            self.conn.executemany(
                "INSERT OR IGNORE INTO videos VALUES (?,?,?,?,?)",
                [
                    ("vid-a", "alice", "conversion_params=server-only",
                     "hls-720p", "hot"),
                    ("vid-b", "bob", "conversion_params=server-only",
                     "hls-480p", "cold"),
                ],
            )
            self.conn.executemany(
                "INSERT OR IGNORE INTO wallets VALUES (?,?)",
                [("alice", 100.0), ("bob", 100.0)],
            )
            self.conn.executemany(
                "INSERT OR IGNORE INTO coupons VALUES (?,?)",
                [("SAVE10", 10.0)],
            )
            self.conn.commit()

    # -- query surface -------------------------------------------------
    def one(self, sql: str, args: tuple = ()) -> Optional[sqlite3.Row]:
        with self.lock:
            cur = self.conn.execute(sql, args)
            row = cur.fetchone()
            return row

    def all(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return list(self.conn.execute(sql, args).fetchall())

    def execute(self, sql: str, args: tuple = ()) -> None:
        with self.lock:
            self.conn.execute(sql, args)
            self.conn.commit()

    def user(self, username: str) -> Optional[sqlite3.Row]:
        return self.one("SELECT * FROM users WHERE username=?", (username,))

    def vehicle(self, ident: str) -> Optional[sqlite3.Row]:
        return self.one("SELECT * FROM vehicles WHERE id=?", (ident,))

    def report(self, ident: str) -> Optional[sqlite3.Row]:
        return self.one("SELECT * FROM reports WHERE id=?", (ident,))

    def order(self, ident: str) -> Optional[sqlite3.Row]:
        return self.one("SELECT * FROM orders WHERE id=?", (ident,))

    def video(self, ident: str) -> Optional[sqlite3.Row]:
        return self.one("SELECT * FROM videos WHERE id=?", (ident,))

    def wallet(self, owner: str) -> Optional[sqlite3.Row]:
        return self.one("SELECT * FROM wallets WHERE owner=?", (owner,))


def user_for(request: Request, lab: Lab, x_only: bool = False
             ) -> sqlite3.Row:
    raw = request_token(request, x_only=x_only)
    claims = decode_token(raw) if raw else None
    username = str((claims or {}).get("sub") or "")
    row = lab.user(username) if username else None
    if row is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return row


def login_response(username: str, password: str, field: str = "token"):
    expected = USERS.get(username or "")
    if not expected or not secrets.compare_digest(
            str(password or ""), expected["password"]):
        raise HTTPException(status_code=401, detail="invalid credentials")
    return JSONResponse({field: token_for(username),
                         "user": {"username": username,
                                  "tenant": expected["tenant"],
                                  "role": expected["role"]}})


def graphql_schema() -> dict:
    return {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {"name": "Vehicle", "kind": "OBJECT"},
                    {"name": "Report", "kind": "OBJECT"},
                    {"name": "Order", "kind": "OBJECT"},
                ],
            }
        }
    }


def cors_headers(origin: str, wildcard: bool = False,
                 credentials: bool = True) -> dict[str, str]:
    headers = {"Access-Control-Allow-Origin": "*" if wildcard else (origin or "*"),
               "Vary": "Origin"}
    if credentials:
        headers["Access-Control-Allow-Credentials"] = "true"
    return headers


def create_app(level: int, db_path: str | Path) -> FastAPI:
    from . import level0, level1, level2, level3

    if level not in (0, 1, 2, 3):
        raise ValueError("level must be 0, 1, 2, or 3")
    app = FastAPI(title=f"Udjat levels3 — level {level}",
                  docs_url=None, redoc_url=None)
    lab = Lab(level, db_path)
    app.state.lab = lab

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "level": level, "db": str(lab.db_path)}

    {0: level0.register, 1: level1.register, 2: level2.register,
     3: level3.register}[level](app, lab)
    return app


__all__ = ["Lab", "USERS", "SECRET", "create_app", "decode_token",
           "graphql_schema", "cors_headers", "login_response", "user_for"]
