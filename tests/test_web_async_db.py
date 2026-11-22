"""Async handlers must not run SQLite on the event loop.

Two checks:

* a real ASGI concurrency case: a deliberately slow ``db.set_meta`` runs in a
  worker thread, so a GET to ``/projects`` still answers while the POST is
  pending.  Without the fix the GET waits for the sleep and the test fails;
* a static guard: no async handler in ``app/web.py`` may call ``db.*``
  directly.  Nested sync helpers are allowed because they are the ones handed
  to ``asyncio.to_thread``.
"""
from __future__ import annotations

import ast
import asyncio
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx

from app import scan as scan_module
from app import web as web_module
from app.scan import ensure_project

WEB_PY = Path(web_module.__file__)


class _DirectDbCallVisitor(ast.NodeVisitor):
    def __init__(self):
        self.async_name = ""
        self.hits: list[tuple[str, str, int]] = []

    def visit_AsyncFunctionDef(self, node):
        previous = self.async_name
        self.async_name = node.name
        for child in node.body:
            self.visit(child)
        self.async_name = previous

    def visit_FunctionDef(self, node):
        # A nested sync function is usually the body handed to to_thread;
        # its DB calls are not on the event loop.
        return

    def visit_Call(self, node):
        func = node.func
        if (isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "db"):
            self.hits.append((self.async_name, func.attr, node.lineno))
        self.generic_visit(node)


class AsyncDbIsolationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="udjat-async-db-"))
        self.patches = [
            mock.patch.object(scan_module, "PROJECTS_DIR", self.root),
            mock.patch.object(web_module, "PROJECTS_DIR", self.root),
            mock.patch.dict(os.environ, {
                "UDJAT_DISABLE_RECONCILE": "1",
                "UDJAT_DISABLE_SCHEDULER": "1",
                "UDJAT_ACCESS_TOKEN": "",
            }),
        ]
        for patcher in self.patches:
            patcher.start()
        ensure_project("http://target.test", "slowtest")
        self.app = web_module.create_app()

    def tearDown(self):
        for patcher in reversed(self.patches):
            patcher.stop()
        for child in sorted(self.root.rglob("*"), reverse=True):
            try:
                child.unlink()
            except OSError:
                pass
        for child in sorted(self.root.rglob("*"), reverse=True):
            try:
                child.rmdir()
            except OSError:
                pass
        try:
            self.root.rmdir()
        except OSError:
            pass

    async def test_slow_write_does_not_freeze_a_read(self):
        real_set_meta = web_module.db.set_meta

        def slow_set_meta(*args, **kwargs):
            time.sleep(1.2)
            return real_set_meta(*args, **kwargs)

        async def scenario():
            transport = httpx.ASGITransport(
                app=self.app, client=("127.0.0.1", 45678))
            async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1") as client:
                with mock.patch.object(web_module.db, "set_meta", slow_set_meta):
                    pending = asyncio.create_task(client.post(
                        "/api/projects/slowtest/settings",
                        data={"base_url": "http://target.test"}))
                    await asyncio.sleep(0.15)  # let the slow thread start
                    started = time.monotonic()
                    page = await client.get("/projects")
                    elapsed = time.monotonic() - started
                    self.assertEqual(page.status_code, 200, page.text[:300])
                    self.assertLess(
                        elapsed, 0.6,
                        f"GET waited {elapsed:.2f}s behind the 1.2s write")
                    written = await pending
                    self.assertEqual(written.status_code, 200,
                                     written.text[:300])

        await scenario()

    def test_no_async_handler_calls_db_directly(self):
        tree = ast.parse(WEB_PY.read_text(encoding="utf-8"))
        visitor = _DirectDbCallVisitor()
        visitor.visit(tree)
        self.assertEqual(
            visitor.hits, [],
            "async handlers still call db.* on the event loop: "
            + ", ".join(f"{name}.{attr}@{line}" for name, attr, line
                        in visitor.hits))


if __name__ == "__main__":
    unittest.main()
