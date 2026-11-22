"""A probe declares its intent; the HTTP method no longer decides it alone.

The first test drives two real capability modules against a local HTTP server
with ``UDJAT_MUTATION_POLICY=deny``: the GraphQL read (a POST) must pass and be
audited as ``readonly``, while the mass-assignment write (also allowed by the
module's own flag) must still be refused before it reaches the server.
"""
from __future__ import annotations

import json
import os
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import importlib

from app import runtime, scope
from app.capabilities import graphql_batching_probe as graphql
from app.capabilities import mass_assignment_probe as mass
from app.capabilities.base import (Context, IdentityRead, INTENTS, READ_ONLY,
                                   STATE_CHANGING)
from test_regressions import ProjectCase

READ_ONLY_POST_MODULES = (
    "coupon_sqli", "graphql_alias_probe", "graphql_batching_probe",
    "graphql_depth_probe", "graphql_suggestion_probe", "log_injection_probe",
    "negative_quantity_probe", "rounding_probe", "xxe_entity_probe",
)


class _Handler(BaseHTTPRequestHandler):
    def _record(self) -> None:
        self.server.activity.append((self.command, self.path))

    def _send_json(self, payload) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802 - http.server contract
        self._record()
        self._send_json({"id": "1", "role": "user"})

    def do_POST(self):  # noqa: N802 - http.server contract
        self._record()
        size = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = {}
        if isinstance(body, list):
            self._send_json([{"data": {"__typename": "Query"}}
                             for _ in body])
        else:
            self._send_json({"data": {"__typename": "Query"}})

    def do_PUT(self):  # noqa: N802 - http.server contract
        self._record()
        self._send_json({"ok": True})

    def log_message(self, *args):
        pass


class IntentGateTests(ProjectCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.server.activity = []
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(3)
        cls.server.server_close()

    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, [self.base])
        self.server.activity.clear()

    def _audit_records(self, path: Path) -> list[dict]:
        if not path.is_file():
            return []
        return [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_read_only_graphql_passes_while_mass_assignment_stays_gated(self):
        audit = self.root / "mutations.jsonl"
        env = {
            "UDJAT_MUTATION_POLICY": "deny",
            "UDJAT_MUTATION_CONFIG": str(self.root / "no-such-policy.json"),
            "UDJAT_MUTATION_LOG": str(audit),
        }
        with patch.dict(os.environ, env):
            with runtime.run_context(self.project):
                read_ctx = Context(
                    self.base,
                    profile={"routes": {"graphql": "/graphql"}})
                read_result = graphql.run(read_ctx)[0]

                write_ctx = Context(
                    self.base,
                    profile={"routes": {"object": "/mass"},
                             "objects": {"object": "1"}},
                    allow_state_change=True)
                write_result = mass.run(write_ctx)[0]

        self.assertEqual(read_result.verdict, "candidate", read_result.evidence)
        self.assertEqual(read_ctx.requests, 2)
        self.assertEqual(write_result.verdict, "blocked",
                         write_result.evidence)

        methods = [method for method, _path in self.server.activity]
        self.assertEqual(methods.count("POST"), 2,
                         f"GraphQL did not reach the target: {methods}")
        self.assertNotIn("PUT", methods,
                         "the refused mass-assignment PUT reached the server")

        records = self._audit_records(audit)
        readonly = [row for row in records
                    if row.get("decision") == "allowed"
                    and row.get("why") ==
                    "fixed read-only query declared by the caller"]
        self.assertEqual(len(readonly), 2, records)
        refused_put = [row for row in records
                       if row.get("method") == "PUT"
                       and row.get("decision") == "refused"]
        self.assertEqual(len(refused_put), 1, records)

    def test_unknown_intent_is_refused_before_network(self):
        called = []

        def opener(*args, **kwargs):
            called.append((args, kwargs))
            raise AssertionError("invalid intent reached the transport")

        ctx = Context(self.base, opener=opener)
        with self.assertRaises(ValueError):
            ctx.send("POST", self.base, intent="readonly")
        with self.assertRaises(ValueError):
            ctx.request("GET", self.base, intent="")
        self.assertEqual(called, [])
        self.assertEqual(INTENTS, {READ_ONLY, STATE_CHANGING})

    def test_every_read_only_post_module_declares_it(self):
        for name in READ_ONLY_POST_MODULES:
            module = importlib.import_module(f"app.capabilities.{name}")
            self.assertEqual(getattr(module, "INTENT", None), READ_ONLY,
                             f"{name} sends a read-only POST without INTENT")
        self.assertEqual(IdentityRead.INTENT, READ_ONLY)

    def test_state_changing_is_the_unmarked_default(self):
        markers = []

        def opener(request, timeout=None):
            markers.append(getattr(request, "_udjat_mutation", None))
            raise OSError("stop after inspecting the request")

        ctx = Context(self.base, opener=opener)
        ctx.send("POST", self.base, intent=READ_ONLY)
        ctx.send("POST", self.base)
        self.assertEqual(markers, ["readonly", None])


if __name__ == "__main__":
    unittest.main()
