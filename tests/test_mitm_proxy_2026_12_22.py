"""MITM proxy (mitmdump child + CA + intercept queue + Repeater hand-off).

Covers the server-side policy and UI surface without starting mitmproxy:
the engine subprocess is faked; the addon helper functions are tested with
in-memory request/response objects.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import time
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

from fastapi.testclient import TestClient

from test_regressions import ProjectCase

from app import mutation, proxy, proxy_addon, web


class FakeProc:
    def __init__(self, pid: int = 4242):
        self.pid = pid
        self.returncode = None
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode or 0


def _fake_start(project, port=None, callback=None):
    fake = FakeProc()
    with patch.object(proxy.shutil, "which", return_value="/usr/bin/mitmdump"), \
         patch.object(proxy.subprocess, "Popen", return_value=fake) as popen, \
         patch.object(proxy, "_wait_ready", return_value=None), \
         patch.dict(os.environ, {"UDJAT_PROXY_CALLBACK": "http://127.0.0.1:8123"}):
        proxy.start(project, port=port, callback=callback)
    return fake, popen


class ProxySessionTests(ProjectCase):
    def setUp(self):
        super().setUp()
        proxy.stop_all()

    def tearDown(self):
        try:
            proxy.stop_all()
        finally:
            super().tearDown()

    def test_defaults_without_a_session(self):
        state = proxy.ui_state(self.project)
        self.assertFalse(state["running"])
        self.assertIsNone(state["pid"])
        self.assertEqual(state["port"], proxy.DEFAULT_PORT)
        self.assertEqual(state["queue"], [])
        self.assertEqual(state["config"]["intercept_requests"], True)
        self.assertEqual(state["config"]["intercept_responses"], False)
        self.assertEqual(state["config"]["skip_static"], True)
        self.assertEqual(state["config"]["allow_unsafe_methods"], True)
        self.assertNotIn("token", state)

    def test_start_builds_local_command_and_stop_terminates(self):
        fake, popen = _fake_start(self.project)
        cmd = popen.call_args.args[0]
        self.assertEqual(cmd[0], "/usr/bin/mitmdump")
        self.assertIn("--listen-host", cmd)
        self.assertEqual(cmd[cmd.index("--listen-host") + 1], "127.0.0.1")
        self.assertEqual(cmd[cmd.index("--listen-port") + 1], "8081")
        self.assertTrue(any(str(arg).startswith("confdir=") for arg in cmd))
        self.assertTrue(any(str(arg).endswith("proxy_addon.py") for arg in cmd))
        self.assertIn("connection_strategy=lazy", cmd)
        kwargs = popen.call_args.kwargs
        self.assertEqual(kwargs["env"]["UDJAT_PROXY_PROJECT"], "fixture")
        self.assertEqual(kwargs["env"]["UDJAT_PROXY_CALLBACK"],
                         "http://127.0.0.1:8123")
        token = proxy._SESSIONS["fixture"]["token"]
        self.assertEqual(kwargs["env"]["UDJAT_PROXY_TOKEN"], token)
        self.assertTrue(token)

        state = proxy.ui_state(self.project)
        self.assertTrue(state["running"])
        self.assertEqual(state["pid"], 4242)
        self.assertEqual(state["port"], 8081)
        self.assertNotIn(token, json.dumps(state))

        stopped = proxy.stop(self.project)
        self.assertTrue(fake.terminated)
        self.assertFalse(stopped["running"])
        self.assertFalse(proxy.ui_state(self.project)["running"])
        self.assertFalse((self.root / "proxy.pid").exists())

    def test_start_uses_optional_upstream_ca_bundle(self):
        fake = FakeProc()
        with patch.object(proxy.shutil, "which", return_value="/usr/bin/mitmdump"), \
             patch.object(proxy.subprocess, "Popen", return_value=fake) as popen, \
             patch.object(proxy, "_wait_ready", return_value=None), \
             patch.dict(os.environ, {"UDJAT_PROXY_UPSTREAM_CA": "/tmp/private-ca.pem"}):
            proxy.start(self.project)
        cmd = popen.call_args.args[0]
        self.assertIn("ssl_verify_upstream_trusted_ca=/tmp/private-ca.pem", cmd)
        self.assertNotIn("ssl_insecure=true", cmd)

    def test_start_refuses_second_instance_bad_port_and_missing_engine(self):
        _fake_start(self.project)
        with self.assertRaisesRegex(proxy.ProxyError, "already running"):
            proxy.start(self.project)
        proxy.stop(self.project)
        with patch.object(proxy.shutil, "which", return_value="/usr/bin/mitmdump"):
            with self.assertRaisesRegex(proxy.ProxyError, "between 1024 and 65535"):
                proxy.start(self.project, port="80")
            with self.assertRaisesRegex(proxy.ProxyError, "must be a number"):
                proxy.start(self.project, port="not-a-port")
        with patch.object(proxy.shutil, "which", return_value=None):
            with self.assertRaisesRegex(proxy.ProxyError, "mitmdump is not installed"):
                proxy.start(self.project)

    def test_start_failure_terminates_child_and_keeps_token_unset(self):
        fake = FakeProc()

        def boom(proc, port, log_path, timeout=6.0):
            raise proxy.ProxyError("did not listen")

        with patch.object(proxy.shutil, "which", return_value="/usr/bin/mitmdump"), \
             patch.object(proxy.subprocess, "Popen", return_value=fake), \
             patch.object(proxy, "_wait_ready", side_effect=boom):
            with self.assertRaisesRegex(proxy.ProxyError, "did not listen"):
                proxy.start(self.project)
        self.assertTrue(fake.terminated)
        self.assertEqual(proxy._SESSIONS["fixture"]["token"], "")
        self.assertFalse(proxy.ui_state(self.project)["running"])

    def test_configure_updates_rules_and_validates_timeout(self):
        cfg = proxy.configure(self.project, intercept_requests=False,
                              intercept_responses=True, skip_static=False,
                              allow_unsafe_methods=False, timeout="45")
        self.assertFalse(cfg["intercept_requests"])
        self.assertTrue(cfg["intercept_responses"])
        self.assertFalse(cfg["skip_static"])
        self.assertFalse(cfg["allow_unsafe_methods"])
        self.assertEqual(cfg["timeout"], 45.0)
        with self.assertRaisesRegex(proxy.ProxyError, "timeout must be between"):
            proxy.configure(self.project, timeout="1")
        with self.assertRaisesRegex(proxy.ProxyError, "timeout must be a number"):
            proxy.configure(self.project, timeout="abc")
        self.assertEqual(proxy.ui_state(self.project)["config"]["timeout"], 45.0)

    def test_stale_pid_file_is_removed_without_killing_unrelated_process(self):
        pidfile = self.root / "proxy.pid"
        pidfile.write_text(json.dumps({"pid": os.getpid(), "port": 8081}),
                           encoding="utf-8")
        proxy._kill_stale(self.project)
        self.assertFalse(pidfile.exists())
        pidfile.write_text("{broken", encoding="utf-8")
        proxy._kill_stale(self.project)
        self.assertFalse(pidfile.exists())

    def test_ca_files_only_certificate_is_whitelisted(self):
        ca_dir = self.root / "proxy-ca"
        ca_dir.mkdir()
        (ca_dir / "mitmproxy-ca-cert.cer").write_bytes(b"CERT-CER")
        (ca_dir / "mitmproxy-ca-cert.pem").write_bytes(b"CERT-PEM")
        (ca_dir / "mitmproxy-ca.pem").write_bytes(b"PRIVATE-KEY")
        (ca_dir / "mitmproxy-ca.p12").write_bytes(b"P12-WITH-KEY")
        info = proxy.ca_file(self.project, "mitmproxy-ca-cert.cer")
        self.assertIsNotNone(info)
        self.assertEqual(info[0].read_bytes(), b"CERT-CER")
        self.assertEqual(proxy.ca_file(self.project, "mitmproxy-ca-cert.pem")[1],
                         "application/x-pem-file")
        for name in ("mitmproxy-ca.pem", "mitmproxy-ca.p12", "../project.db",
                     "missing.cer"):
            self.assertIsNone(proxy.ca_file(self.project, name))
        self.assertTrue(proxy.ca_ready(self.project))
        self.assertEqual(proxy.ca_urls(self.project)["cer"],
                         "/projects/fixture/proxy/ca/mitmproxy-ca-cert.cer")


class ProxyFlowTests(ProjectCase):
    URL = "https://example.test/api/items"

    def setUp(self):
        super().setUp()
        proxy.stop_all()
        self.fake, _ = _fake_start(self.project)
        self.token = proxy._SESSIONS["fixture"]["token"]

    def tearDown(self):
        try:
            proxy.stop_all()
        finally:
            super().tearDown()

    def _payload(self, method="GET", url=None, headers=None, body=b"", **extra):
        payload = {
            "kind": "request",
            "method": method,
            "url": url or self.URL,
            "headers": headers if headers is not None else [
                ["Host", "example.test"], ["Accept", "application/json"]],
            "body_b64": base64.b64encode(body).decode("ascii"),
        }
        payload.update(extra)
        return payload

    def _response_payload(self, *, url=None, status=200, headers=None,
                          body=b'{"ok":1}', request_headers=None,
                          request_body=b"", **extra):
        payload = {
            "kind": "response",
            "method": "GET",
            "url": url or self.URL,
            "request_headers": request_headers if request_headers is not None
            else [["Host", "example.test"], ["Cookie", "session=abc"]],
            "request_body_b64": base64.b64encode(request_body).decode("ascii"),
            "status": status,
            "headers": headers if headers is not None else [
                ["Content-Type", "application/json"]],
            "body_b64": base64.b64encode(body).decode("ascii"),
        }
        payload.update(extra)
        return payload

    def _incoming(self, payload, token=None):
        return proxy.handle_incoming(
            self.project, self.token if token is None else token, payload)

    def test_out_of_scope_is_blocked_before_queue_and_gate(self):
        with patch("app.mutation.permit") as permit:
            result = self._incoming(self._payload(
                method="POST", url="https://evil.test/steal", body=b"x=1"))
        self.assertEqual(result["action"], "block")
        self.assertEqual(result["status"], 403)
        self.assertIn("out of scope", result["message"])
        permit.assert_not_called()
        state = proxy.ui_state(self.project)
        self.assertEqual(state["queue"], [])
        self.assertEqual(state["history"][0]["action"], "blocked")
        self.assertIn("out of scope", state["history"][0]["note"])

    def test_mutation_gate_refuses_state_change_even_when_intercept_off(self):
        proxy.configure(self.project, intercept_requests=False)
        with patch("app.mutation.permit", return_value=False) as permit:
            result = self._incoming(self._payload(
                method="POST", body=b"a=1"))
        self.assertEqual(result["action"], "block")
        self.assertEqual(result["status"], 403)
        self.assertIn("mutation gate refused", result["message"])
        permit.assert_called_once_with(
            "POST", self.URL, b"a=1", "MITM proxy (fixture)",
            approval=proxy.PROXY_APPROVAL)
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])
        with patch("app.mutation.permit", return_value=True) as permit:
            result = self._incoming(self._payload(method="POST", body=b"a=1"))
        self.assertEqual(result["action"], "continue")
        permit.assert_called_once()
        self.assertEqual(proxy.ui_state(self.project)["history"][0]["action"],
                         "passed")
        # With the per-proxy approval turned off the gate receives no approval
        # token and falls back to the System policy.
        proxy.configure(self.project, allow_unsafe_methods=False)
        with patch("app.mutation.permit", return_value=False) as permit:
            result = self._incoming(self._payload(method="POST", body=b"a=1"))
        self.assertEqual(result["action"], "block")
        permit.assert_called_once_with("POST", self.URL, b"a=1",
                                       "MITM proxy (fixture)")

    def test_default_proxy_allows_non_safe_methods_for_in_scope_and_audits(self):
        policy = self.root / "mutation-policy.json"
        audit = self.root / "mutations.jsonl"
        env = {mutation.CONFIG_ENV: str(policy),
               mutation.AUDIT_ENV: str(audit),
               mutation.POLICY_ENV: "", mutation.SCOPE_ENV: ""}
        with patch.dict(os.environ, env):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                with self.subTest(method=method):
                    result = self._incoming(
                        self._payload(method=method, body=b"a=1"))
                    self.assertEqual(result["action"], "intercept")
                    proxy.decide(self.project, result["tx_id"], "drop")
        rows = [json.loads(line) for line in
                audit.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual([row["method"] for row in rows],
                         ["POST", "PUT", "PATCH", "DELETE"])
        for row in rows:
            self.assertEqual(row["decision"], "allowed")
            self.assertEqual(row["approval"], proxy.PROXY_APPROVAL)
            self.assertIn("operator approved via", row["why"])

    def test_disabling_allow_unsafe_methods_falls_back_to_system_policy(self):
        proxy.configure(self.project, allow_unsafe_methods=False)
        audit = self.root / "mutations.jsonl"
        env = {mutation.CONFIG_ENV: str(self.root / "mutation-policy.json"),
               mutation.AUDIT_ENV: str(audit),
               mutation.POLICY_ENV: "", mutation.SCOPE_ENV: ""}
        with patch.dict(os.environ, env):
            blocked = self._incoming(self._payload(method="POST", body=b"a=1"))
        self.assertEqual(blocked["action"], "block")
        self.assertEqual(blocked["status"], 403)
        self.assertIn("mutation gate refused", blocked["message"])
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])
        row = json.loads(audit.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(row["decision"], "refused")
        self.assertEqual(row["approval"], "")

    def test_safe_method_skips_gate_and_requests_are_intercepted(self):
        with patch("app.mutation.permit",
                   side_effect=AssertionError("gate called for safe method")):
            result = self._incoming(self._payload(body=b"orig=1"))
        self.assertEqual(result["action"], "intercept")
        self.assertTrue(result["tx_id"])
        self.assertEqual(result["wait_seconds"], proxy.DEFAULT_TIMEOUT)
        state = proxy.ui_state(self.project)
        self.assertEqual(len(state["queue"]), 1)
        item = state["queue"][0]
        self.assertEqual(item["kind"], "request")
        self.assertEqual(item["method"], "GET")
        self.assertEqual(item["url"], self.URL)
        self.assertIn("Host: example.test", item["request_headers_text"])
        self.assertEqual(item["request_body"], "orig=1")
        self.assertTrue(item["request_body_is_text"])
        self.assertEqual(item["repeater_url"],
                         f"/projects/fixture/interceptor?from_proxy={result['tx_id']}")
        self.assertEqual(proxy.get_decision(self.project, self.token,
                                            result["tx_id"]),
                         {"state": "pending"})
        # OPTIONS preflight is skipped while skip_static is on.
        with patch("app.mutation.permit"):
            opts = self._incoming(self._payload(method="OPTIONS"))
        self.assertEqual(opts["action"], "continue")
        self.assertEqual(len(proxy.ui_state(self.project)["queue"]), 1)
        # Turning skip_static off makes OPTIONS interceptable again.
        proxy.configure(self.project, skip_static=False)
        with patch("app.mutation.permit", return_value=True):
            opts = self._incoming(self._payload(method="OPTIONS"))
        self.assertEqual(opts["action"], "intercept")

    def test_forward_edit_updates_request_checks_gate_and_capture(self):
        tx_id = self._incoming(self._payload(body=b"orig=1"))["tx_id"]
        new_url = "https://example.test/api/items/42?id=7"
        edits = {
            "method": "POST",
            "url": new_url,
            "headers_text": "Host: example.test\nX-Test: 1\n"
                            "Content-Length: 999\n\n",
            "body": "edited=1",
        }
        with patch("app.mutation.permit", return_value=True) as permit:
            decision = proxy.decide(self.project, tx_id, "forward", edits)
        self.assertEqual(decision["state"], "forward")
        applied = decision["edits"]
        self.assertEqual(applied["method"], "POST")
        self.assertEqual(applied["url"], new_url)
        self.assertEqual(applied["headers"],
                         [["Host", "example.test"], ["X-Test", "1"],
                          ["Content-Length", "999"]])
        self.assertEqual(base64.b64decode(applied["body_b64"]), b"edited=1")
        permit.assert_called_once_with(
            "POST", new_url, b"edited=1", "MITM proxy (fixture)",
            approval=proxy.PROXY_APPROVAL)
        polled = proxy.get_decision(self.project, self.token, tx_id)
        self.assertEqual(polled["state"], "forward")
        self.assertEqual(polled["edits"]["url"], new_url)
        state = proxy.ui_state(self.project)
        self.assertEqual(state["queue"], [])
        row = state["history"][0]
        self.assertEqual(row["action"], "forwarded")
        self.assertEqual(row["method"], "POST")
        self.assertEqual(row["url"], new_url)
        self.assertTrue(row["edited"])
        capture = proxy.get_capture("fixture", tx_id)
        self.assertEqual(capture["method"], "POST")
        self.assertEqual(capture["url"], new_url)
        self.assertEqual(capture["body_text"], "edited=1")
        prefill = proxy.repeater_prefill(capture)
        headers = json.loads(prefill["headers_json"])
        self.assertEqual(headers.get("X-Test"), "1")
        self.assertNotIn("Host", headers)
        self.assertNotIn("Content-Length", headers)
        self.assertEqual(prefill["reason"],
                         f"from MITM proxy capture {tx_id}")
        self.assertEqual(prefill["body"], "edited=1")
        # A forwarded transaction can no longer be answered again.
        with self.assertRaisesRegex(proxy.ProxyError, "no longer pending"):
            proxy.decide(self.project, tx_id, "drop")

    def test_forward_refuses_out_of_scope_bad_headers_and_gate_keeps_pending(self):
        tx_id = self._incoming(self._payload())["tx_id"]
        with patch("app.mutation.permit") as permit:
            with self.assertRaisesRegex(proxy.ProxyError, "out of scope"):
                proxy.decide(self.project, tx_id, "forward",
                             {"url": "https://evil.test/x"})
            permit.assert_not_called()
        with patch("app.mutation.permit", return_value=False) as permit:
            with self.assertRaisesRegex(proxy.ProxyError, "mutation gate refused"):
                proxy.decide(self.project, tx_id, "forward", {"method": "POST"})
            permit.assert_called_once()
        with self.assertRaisesRegex(proxy.ProxyError, "invalid header name"):
            proxy.decide(self.project, tx_id, "forward",
                         {"headers_text": "Bad Header: 1"})
        with self.assertRaisesRegex(proxy.ProxyError, "Method must be one of"):
            proxy.decide(self.project, tx_id, "forward", {"method": "TRACE"})
        self.assertEqual(proxy.get_decision(self.project, self.token, tx_id),
                         {"state": "pending"})
        self.assertEqual(len(proxy.ui_state(self.project)["queue"]), 1)

    def test_binary_body_is_preserved_when_forwarded_without_edit(self):
        raw = b"\x00\xff\xfe"
        tx_id = self._incoming(self._payload(body=raw))["tx_id"]
        item = proxy.ui_state(self.project)["queue"][0]
        self.assertFalse(item["request_body_is_text"])
        self.assertEqual(item["request_body"], "")
        self.assertEqual(item["request_body_len"], 3)
        with patch("app.mutation.permit"):
            decision = proxy.decide(
                self.project, tx_id, "forward",
                {"headers_text": "Host: example.test\nX-A: 1\n"})
        self.assertEqual(base64.b64decode(decision["edits"]["body_b64"]), raw)
        capture = proxy.get_capture("fixture", tx_id)
        self.assertFalse(capture["body_is_text"])
        prefill = proxy.repeater_prefill(capture)
        self.assertEqual(prefill["body"], "")
        self.assertIn("Binary body (3 bytes) was not copied", prefill["note"])

    def test_drop_timeout_expiry_and_race_do_not_override_decisions(self):
        tx_id = self._incoming(self._payload())["tx_id"]
        dropped = proxy.decide(self.project, tx_id, "drop")
        self.assertEqual(dropped["state"], "drop")
        self.assertEqual(proxy.get_decision(self.project, self.token, tx_id)
                         ["state"], "drop")
        self.assertEqual(proxy.ui_state(self.project)["history"][0]["action"],
                         "dropped")

        second = self._incoming(self._payload(url=self.URL + "?two=1"))["tx_id"]
        timed = proxy.timeout_transaction(self.project, self.token, second)
        self.assertEqual(timed["state"], "timeout")
        self.assertEqual(proxy.get_decision(self.project, self.token, second)
                         ["state"], "timeout")
        self.assertEqual(proxy.ui_state(self.project)["history"][0]["action"],
                         "timed out")

        third = self._incoming(self._payload(url=self.URL + "?three=1"))["tx_id"]
        with patch("app.mutation.permit"):
            proxy.decide(self.project, third, "forward", {})
        # A late timeout report from the addon must not overwrite forward.
        late = proxy.timeout_transaction(self.project, self.token, third)
        self.assertEqual(late["state"], "forward")
        self.assertEqual(proxy.get_decision(self.project, self.token, third)
                         ["state"], "forward")

        fourth = self._incoming(self._payload(url=self.URL + "?four=1"))["tx_id"]
        sess = proxy._SESSIONS["fixture"]
        sess["pending"][fourth]["expires_at"] = time.time() - 1
        with self.assertRaisesRegex(proxy.ProxyError, "timed out"):
            proxy.decide(self.project, fourth, "forward", {})
        self.assertEqual(proxy.get_decision(self.project, self.token, fourth)
                         ["state"], "timeout")

        fifth = self._incoming(self._payload(url=self.URL + "?five=1"))["tx_id"]
        proxy._SESSIONS["fixture"]["pending"][fifth]["expires_at"] = time.time() - 1
        expired = proxy.get_decision(self.project, self.token, fifth)
        self.assertEqual(expired["state"], "timeout")
        with self.assertRaisesRegex(proxy.ProxyError, "timed out"):
            proxy.decide(self.project, fifth, "forward", {})

    def test_queue_limit_blocks_new_requests(self):
        with patch.object(proxy, "MAX_QUEUE", 1):
            first = self._incoming(self._payload())["tx_id"]
            second = self._incoming(self._payload(url=self.URL + "?b=1"))
        self.assertEqual(second["action"], "block")
        self.assertEqual(second["status"], 429)
        self.assertIn("queue is full", second["message"])
        self.assertEqual(len(proxy.ui_state(self.project)["queue"]), 1)
        self.assertEqual(proxy.get_decision(self.project, self.token, first),
                         {"state": "pending"})

    def test_static_rules_and_request_intercept_toggle(self):
        self.assertEqual(self._incoming(self._payload(
            url="https://example.test/static/app.js"))["action"], "continue")
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])
        art = self._incoming(self._payload(url=self.URL + "/1"))
        self.assertEqual(art["action"], "intercept")
        proxy.decide(self.project, art["tx_id"], "drop")

        proxy.configure(self.project, skip_static=False)
        script = self._incoming(self._payload(
            url="https://example.test/static/app.js"))
        self.assertEqual(script["action"], "intercept")
        proxy.decide(self.project, script["tx_id"], "drop")

        proxy.configure(self.project, skip_static=True, intercept_requests=False)
        off = self._incoming(self._payload(url=self.URL + "/2"))
        self.assertEqual(off["action"], "continue")
        self.assertEqual(proxy.ui_state(self.project)["history"][0]["action"],
                         "passed")

    def test_response_interception_edit_drop_and_static_rules(self):
        proxy.configure(self.project, intercept_responses=True)
        self.assertEqual(self._incoming(self._response_payload(
            url="https://example.test/logo.png", headers=[
                ["Content-Type", "image/png"]], body=b"\x89PNG"))["action"],
            "continue")
        self.assertEqual(self._incoming(self._response_payload(
            status=304))["action"], "continue")
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])

        payload = self._response_payload(
            headers=[["Content-Type", "application/json"],
                     ["Set-Cookie", "sid=secret"],
                     ["Content-Length", "8"]],
            request_body=b"q=1", body=b'{"ok":1}')
        queued = self._incoming(payload)
        self.assertEqual(queued["action"], "intercept")
        item = proxy.ui_state(self.project)["queue"][0]
        self.assertEqual(item["kind"], "response")
        self.assertEqual(item["status"], 200)
        self.assertIn("Set-Cookie: sid=secret", item["response_headers_text"])
        self.assertEqual(item["response_body"], '{"ok":1}')
        self.assertEqual(item["request_body"], "q=1")

        edits = {
            "status": "201",
            "headers_text": "Content-Type: application/json\n"
                            "Set-Cookie: sid=new\nContent-Length: 999\n",
            "body": '{"ok":false}',
        }
        decision = proxy.decide(self.project, queued["tx_id"], "forward", edits)
        self.assertEqual(decision["state"], "forward")
        applied = decision["edits"]
        self.assertEqual(applied["status"], 201)
        self.assertEqual(applied["headers"],
                         [["Content-Type", "application/json"],
                          ["Set-Cookie", "sid=new"],
                          ["Content-Length", "999"]])
        self.assertEqual(base64.b64decode(applied["body_b64"]), b'{"ok":false}')
        row = proxy.ui_state(self.project)["history"][0]
        self.assertEqual(row["kind"], "response")
        self.assertEqual(row["status"], 201)
        self.assertEqual(row["action"], "forwarded")
        self.assertTrue(row["edited"])
        capture = proxy.get_capture("fixture", queued["tx_id"])
        self.assertEqual(capture["method"], "GET")
        self.assertEqual(capture["body_text"], "q=1")
        prefill = proxy.repeater_prefill(capture)
        headers = json.loads(prefill["headers_json"])
        self.assertNotIn("Cookie", headers)
        self.assertNotIn("Set-Cookie", headers)
        self.assertNotIn("Host", headers)

        second = self._incoming(self._response_payload())
        dropped = proxy.decide(self.project, second["tx_id"], "drop")
        self.assertEqual(dropped["state"], "drop")
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])
        self.assertEqual(proxy.ui_state(self.project)["history"][0]["action"],
                         "dropped")

    def test_response_omitted_body_passes_through_and_toggle_off(self):
        proxy.configure(self.project, intercept_responses=True)
        big = self._response_payload(body_omitted=True, body_b64="")
        self.assertEqual(self._incoming(big)["action"], "continue")
        proxy.configure(self.project, intercept_responses=False)
        normal = self._response_payload()
        self.assertEqual(self._incoming(normal)["action"], "continue")
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])

    def test_bad_token_and_malformed_payloads(self):
        with self.assertRaises(proxy.ProxyAuthError):
            self._incoming(self._payload(), token="wrong-token")
        with self.assertRaises(proxy.ProxyAuthError):
            proxy.get_decision(self.project, "wrong-token", "tx")
        with self.assertRaisesRegex(proxy.ProxyError, "kind must be"):
            self._incoming({"kind": "other", "method": "GET",
                            "url": self.URL})
        with self.assertRaisesRegex(proxy.ProxyError, "absolute http"):
            self._incoming(self._payload(url="/relative"))
        with self.assertRaisesRegex(proxy.ProxyError, "invalid header name"):
            self._incoming(self._payload(headers=[["Bad Header", "x"]]))
        with self.assertRaisesRegex(proxy.ProxyError, "base64"):
            self._incoming(self._payload(body_b64="!!!"))
        with self.assertRaisesRegex(proxy.ProxyError, "status must be"):
            self._incoming(self._response_payload(status="abc"))
        with self.assertRaisesRegex(proxy.ProxyError, "between 100 and 599"):
            self._incoming(self._response_payload(status=99))
        trace = self._incoming(self._payload(method="TRACE"))
        self.assertEqual(trace["action"], "block")
        self.assertEqual(trace["status"], 405)

    def test_body_size_limits(self):
        omitted = self._incoming(self._payload(body_omitted=True, body_b64=""))
        self.assertEqual(omitted["action"], "block")
        self.assertEqual(omitted["status"], 413)
        self.assertIn("intercept limit", omitted["message"])
        tx_id = self._incoming(self._payload())["tx_id"]
        with patch.object(proxy, "MAX_BODY", 8):
            with self.assertRaisesRegex(proxy.ProxyError, "too large"):
                self._incoming(self._payload(body=b"0123456789"))
            with self.assertRaisesRegex(proxy.ProxyError, "too large"):
                proxy.decide(self.project, tx_id, "forward", {"body": "x" * 9})
        self.assertEqual(proxy.get_decision(self.project, self.token, tx_id),
                         {"state": "pending"})


class ProxyWebTests(ProjectCase):
    def setUp(self):
        super().setUp()
        proxy.stop_all()
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50013))

    def tearDown(self):
        try:
            proxy.stop_all()
        finally:
            super().tearDown()

    def test_proxy_page_renders_controls_rules_queue_and_nav(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/proxy")
        self.assertEqual(response.status_code, 200, response.text[:400])
        text = response.text
        for needle in ("MITM proxy", "Proxy status", "Intercept rules",
                       "Pause requests before they go upstream",
                       "Pause responses before they return to the browser",
                       "Skip static assets", "Allow non-safe methods",
                       'name="allow_unsafe_methods"',
                       "Intercept queue", "History", '"/proxy/state"',
                       'href="/projects/fixture/proxy"'):
            self.assertIn(needle, text)
        self.assertIn("Start the proxy once to generate", text)
        self.assertNotIn("UDJAT_PROXY_TOKEN", text)

    def test_config_start_stop_and_error_redirects(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.post(
                "/projects/fixture/proxy/config",
                data={"intercept_requests": "on", "intercept_responses": "on",
                      "timeout": "45"},
                follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        state = proxy.ui_state(self.project)
        self.assertTrue(state["config"]["intercept_requests"])
        self.assertTrue(state["config"]["intercept_responses"])
        self.assertFalse(state["config"]["skip_static"])
        self.assertEqual(state["config"]["timeout"], 45.0)

        with patch.object(web, "get_project_or_404", return_value=self.project):
            bad = self.client.post(
                "/projects/fixture/proxy/config", data={"timeout": "1"},
                follow_redirects=False)
        self.assertEqual(bad.status_code, 303)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(bad.headers["location"]).query)
        self.assertIn("timeout must be between", query["error"][0])

        fake = FakeProc()
        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch.object(proxy.shutil, "which", return_value="/usr/bin/mitmdump"), \
             patch.object(proxy.subprocess, "Popen", return_value=fake), \
             patch.object(proxy, "_wait_ready", return_value=None):
            started = self.client.post(
                "/projects/fixture/proxy/start", data={"port": "8099"},
                follow_redirects=False)
        self.assertEqual(started.status_code, 303)
        self.assertEqual(started.headers["location"], "/projects/fixture/proxy")
        state = proxy.ui_state(self.project)
        self.assertTrue(state["running"])
        self.assertEqual(state["port"], 8099)
        self.assertEqual(state["pid"], fake.pid)

        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch.object(proxy.shutil, "which", return_value="/usr/bin/mitmdump"), \
             patch.object(proxy.subprocess, "Popen", return_value=FakeProc()), \
             patch.object(proxy, "_wait_ready", return_value=None):
            again = self.client.post(
                "/projects/fixture/proxy/start", data={"port": "8099"},
                follow_redirects=False)
        self.assertEqual(again.status_code, 303)
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(again.headers["location"]).query)
        self.assertIn("already running", query["error"][0])

        with patch.object(web, "get_project_or_404", return_value=self.project):
            stopped = self.client.post("/projects/fixture/proxy/stop",
                                       follow_redirects=False)
        self.assertEqual(stopped.status_code, 303)
        self.assertTrue(fake.terminated)
        self.assertFalse(proxy.ui_state(self.project)["running"])

    def test_config_allow_unsafe_methods_checkbox(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            off = self.client.post(
                "/projects/fixture/proxy/config",
                data={"intercept_requests": "on", "timeout": "60"},
                follow_redirects=False)
        self.assertEqual(off.status_code, 303)
        self.assertFalse(proxy.ui_state(self.project)["config"]["allow_unsafe_methods"])
        with patch.object(web, "get_project_or_404", return_value=self.project):
            on = self.client.post(
                "/projects/fixture/proxy/config",
                data={"intercept_requests": "on", "timeout": "60",
                      "allow_unsafe_methods": "on"},
                follow_redirects=False)
        self.assertEqual(on.status_code, 303)
        self.assertTrue(proxy.ui_state(self.project)["config"]["allow_unsafe_methods"])

    def test_same_origin_form_with_null_origin_is_accepted(self):
        # Chromium sends Origin: null for same-origin POSTs because responses
        # carry Referrer-Policy: no-referrer.  Sec-Fetch-Site: same-origin
        # proves the browser treated the request as same-origin.
        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch.object(proxy.shutil, "which", return_value=None):
            ok = self.client.post(
                "/projects/fixture/proxy/config", data={"timeout": "60"},
                headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
                follow_redirects=False)
            bare_null = self.client.post(
                "/projects/fixture/proxy/config", data={"timeout": "60"},
                headers={"Origin": "null"}, follow_redirects=False)
            forged = self.client.post(
                "/projects/fixture/proxy/config", data={"timeout": "60"},
                headers={"Origin": "http://evil.test",
                         "Sec-Fetch-Site": "same-origin"},
                follow_redirects=False)
        self.assertEqual(ok.status_code, 303)
        self.assertEqual(bare_null.status_code, 403)
        self.assertEqual(forged.status_code, 403)

    def test_start_missing_engine_reports_error_on_page(self):
        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch.object(proxy.shutil, "which", return_value=None):
            response = self.client.post("/projects/fixture/proxy/start",
                                        data={"port": "8099"},
                                        follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(response.headers["location"]).query)
        self.assertIn("mitmdump is not installed", query["error"][0])
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self.client.get("/projects/fixture/proxy",
                                   params={"error": query["error"][0]})
        self.assertEqual(page.status_code, 200)
        self.assertIn("mitmdump is not installed", page.text)

    def test_ca_download_route_serves_only_certificate_files(self):
        ca_dir = self.root / "proxy-ca"
        ca_dir.mkdir()
        (ca_dir / "mitmproxy-ca-cert.cer").write_bytes(b"-----CERT CER-----")
        (ca_dir / "mitmproxy-ca-cert.pem").write_bytes(b"-----CERT PEM-----")
        (ca_dir / "mitmproxy-ca.pem").write_bytes(b"-----PRIVATE KEY-----")
        with patch.object(web, "get_project_or_404", return_value=self.project):
            cer = self.client.get(
                "/projects/fixture/proxy/ca/mitmproxy-ca-cert.cer")
            pem = self.client.get(
                "/projects/fixture/proxy/ca/mitmproxy-ca-cert.pem")
            private = self.client.get(
                "/projects/fixture/proxy/ca/mitmproxy-ca.pem")
            missing = self.client.get(
                "/projects/fixture/proxy/ca/missing.cer")
        self.assertEqual(cer.status_code, 200)
        self.assertEqual(cer.content, b"-----CERT CER-----")
        self.assertIn("application/x-x509-ca-cert", cer.headers["content-type"])
        self.assertIn("attachment", cer.headers["content-disposition"])
        self.assertIn("mitmproxy-ca-cert.cer", cer.headers["content-disposition"])
        self.assertEqual(pem.status_code, 200)
        self.assertEqual(pem.content, b"-----CERT PEM-----")
        self.assertEqual(private.status_code, 404)
        self.assertEqual(missing.status_code, 404)

    def test_callback_and_operator_json_flow(self):
        _fake_start(self.project)
        token = proxy._SESSIONS["fixture"]["token"]
        auth = {"X-Udjat-Proxy-Token": token}
        payload = {
            "kind": "request", "method": "GET",
            "url": "https://example.test/api/items?x=1",
            "headers": [["Host", "example.test"], ["X-Demo", "1"]],
            "body_b64": base64.b64encode(b"orig=1").decode("ascii"),
        }
        with patch.object(web, "get_project_or_404", return_value=self.project):
            incoming = self.client.post("/api/proxy/fixture/incoming",
                                        json=payload, headers=auth)
            wrong = self.client.post("/api/proxy/fixture/incoming",
                                     json=payload, headers={
                                         "X-Udjat-Proxy-Token": "wrong"})
            bad_json = self.client.post(
                "/api/proxy/fixture/incoming",
                content=b"not json",
                headers={**auth, "Content-Type": "application/json"})
            state_resp = self.client.get("/api/projects/fixture/proxy/state")
        self.assertEqual(incoming.status_code, 200, incoming.text[:300])
        body = incoming.json()
        self.assertEqual(body["action"], "intercept")
        tx_id = body["tx_id"]
        self.assertEqual(wrong.status_code, 403)
        self.assertFalse(wrong.json()["ok"])
        self.assertEqual(bad_json.status_code, 400)
        self.assertEqual(state_resp.status_code, 200)
        state = state_resp.json()
        self.assertEqual(len(state["queue"]), 1)
        self.assertNotIn(token, state_resp.text)
        self.assertIn("X-Demo: 1", state["queue"][0]["request_headers_text"])

        with patch.object(web, "get_project_or_404", return_value=self.project):
            forwarded = self.client.post(
                f"/api/projects/fixture/proxy/tx/{tx_id}/forward",
                json={"url": "https://example.test/api/items?edited=1",
                      "headers_text": "Host: example.test\nX-Test: 2\n",
                      "body": "done=1"})
            polled = self.client.get(f"/api/proxy/fixture/tx/{tx_id}",
                                     headers=auth)
            no_token = self.client.get(f"/api/proxy/fixture/tx/{tx_id}")
            unknown = self.client.get("/api/proxy/fixture/tx/deadbeef",
                                      headers=auth)
        self.assertEqual(forwarded.status_code, 200, forwarded.text[:300])
        self.assertTrue(forwarded.json()["ok"])
        self.assertEqual(forwarded.json()["state"], "forward")
        self.assertEqual(polled.status_code, 200)
        self.assertEqual(polled.json()["state"], "forward")
        self.assertEqual(
            base64.b64decode(polled.json()["edits"]["body_b64"]), b"done=1")
        self.assertEqual(no_token.status_code, 403)
        self.assertEqual(unknown.status_code, 404)

        with patch.object(web, "get_project_or_404", return_value=self.project):
            second = self.client.post("/api/proxy/fixture/incoming",
                                      json=payload, headers=auth)
            tx2 = second.json()["tx_id"]
            refused = self.client.post(
                f"/api/projects/fixture/proxy/tx/{tx2}/forward",
                json={"url": "https://evil.test/steal"})
            still = self.client.get("/api/projects/fixture/proxy/state")
            dropped = self.client.post(
                f"/api/projects/fixture/proxy/tx/{tx2}/drop", json={})
            after = self.client.get("/api/projects/fixture/proxy/state")
            dropped_again = self.client.post(
                f"/api/projects/fixture/proxy/tx/{tx2}/drop", json={})
        self.assertEqual(second.status_code, 200)
        self.assertEqual(refused.status_code, 400)
        self.assertIn("out of scope", refused.json()["error"])
        self.assertEqual(len(still.json()["queue"]), 1)
        self.assertEqual(dropped.status_code, 200)
        self.assertTrue(dropped.json()["ok"])
        self.assertEqual(after.json()["queue"], [])
        self.assertEqual(dropped_again.status_code, 400)

    def test_web_callback_and_forward_enforce_mutation_gate(self):
        _fake_start(self.project)
        token = proxy._SESSIONS["fixture"]["token"]
        auth = {"X-Udjat-Proxy-Token": token}
        payload = {
            "kind": "request", "method": "POST",
            "url": "https://example.test/api/items",
            "headers": [["Host", "example.test"]],
            "body_b64": base64.b64encode(b"a=1").decode("ascii"),
        }
        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch("app.mutation.permit", return_value=False):
            blocked = self.client.post("/api/proxy/fixture/incoming",
                                       json=payload, headers=auth)
        self.assertEqual(blocked.status_code, 200)
        self.assertEqual(blocked.json()["action"], "block")
        self.assertEqual(blocked.json()["status"], 403)
        self.assertIn("mutation gate refused", blocked.json()["message"])
        self.assertEqual(proxy.ui_state(self.project)["queue"], [])

        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch("app.mutation.permit", return_value=True):
            queued = self.client.post("/api/proxy/fixture/incoming",
                                      json=payload, headers=auth)
        self.assertEqual(queued.json()["action"], "intercept")
        tx_id = queued.json()["tx_id"]
        with patch.object(web, "get_project_or_404", return_value=self.project), \
             patch("app.mutation.permit", return_value=False):
            refused = self.client.post(
                f"/api/projects/fixture/proxy/tx/{tx_id}/forward",
                json={"headers_text": "Host: example.test\nX-A: 1\n"})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("mutation gate refused", refused.json()["error"])
        self.assertEqual(len(proxy.ui_state(self.project)["queue"]), 1)

    def test_interceptor_from_proxy_prefills_without_credentials(self):
        _fake_start(self.project)
        token = proxy._SESSIONS["fixture"]["token"]
        payload = {
            "kind": "request", "method": "GET",
            "url": "https://example.test/api/items",
            "headers": [["Host", "example.test"],
                        ["Cookie", "sid=cookie-secret-xyz"],
                        ["Authorization", "Bearer auth-secret-xyz"],
                        ["X-Demo", "visible-header"],
                        ["Content-Type", "text/plain"]],
            "body_b64": base64.b64encode(b"hello=world").decode("ascii"),
        }
        result = proxy.handle_incoming(self.project, token, payload)
        self.assertEqual(result["action"], "intercept")
        tx_id = result["tx_id"]
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self.client.get(
                f"/projects/fixture/interceptor?from_proxy={tx_id}")
            missing = self.client.get(
                "/projects/fixture/interceptor?from_proxy=deadbeef")
        self.assertEqual(page.status_code, 200, page.text[:400])
        text = page.text
        self.assertIn("MITM proxy capture", text)
        self.assertIn(f"from MITM proxy capture {tx_id}", text)
        self.assertIn("https://example.test/api/items", text)
        self.assertIn("visible-header", text)
        self.assertIn("hello=world", text)
        self.assertNotIn("cookie-secret-xyz", text)
        self.assertNotIn("auth-secret-xyz", text)
        self.assertEqual(missing.status_code, 200)
        self.assertIn("not available", missing.text)


class FakeHeaders:
    def __init__(self, pairs=None):
        self._items = [(str(k), str(v)) for k, v in (pairs or [])]

    def items(self, multi=False):
        return list(self._items)

    def get(self, name, default=None):
        for key, value in self._items:
            if key.lower() == str(name).lower():
                return value
        return default

    def clear(self):
        self._items = []

    def add(self, name, value):
        self._items.append((str(name), str(value)))

    def __setitem__(self, name, value):
        self._items = [(k, v) for k, v in self._items
                       if k.lower() != str(name).lower()]
        self._items.append((str(name), str(value)))

    def __getitem__(self, name):
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value


class FakeRequest:
    def __init__(self, method="GET", url="http://example.test/a", headers=None,
                 body=b""):
        self.method = method
        self._url = url
        self.headers = FakeHeaders(headers or [("Host", "example.test")])
        self._raw = body

    @property
    def url(self):
        return self._url

    @url.setter
    def url(self, value):
        self._url = str(value)

    @property
    def pretty_url(self):
        return self._url

    @property
    def content(self):
        return self._raw

    @content.setter
    def content(self, value):
        self._raw = bytes(value)
        self.headers["content-length"] = str(len(self._raw))

    @property
    def raw_content(self):
        return self._raw

    @raw_content.setter
    def raw_content(self, value):
        self._raw = bytes(value)


class FakeResponse:
    def __init__(self, status=200, headers=None, body=b""):
        self.status_code = status
        self.headers = FakeHeaders(headers or [])
        self._raw = body

    def get_content(self, strict=True):
        return self._raw

    @property
    def raw_content(self):
        return self._raw

    @property
    def content(self):
        return self._raw

    @content.setter
    def content(self, value):
        self._raw = bytes(value)
        self.headers["content-length"] = str(len(self._raw))


class FakeFlow:
    def __init__(self, request=None, response=None):
        self.request = request or FakeRequest()
        self.response = response
        self.metadata = {}


class AddonHelperTests(unittest.TestCase):
    def setUp(self):
        self._old_env = {key: os.environ.get(key) for key in (
            "UDJAT_PROXY_PROJECT", "UDJAT_PROXY_CALLBACK",
            "UDJAT_PROXY_TOKEN", "UDJAT_ACCESS_TOKEN")}
        os.environ.update({
            "UDJAT_PROXY_PROJECT": "fixture",
            "UDJAT_PROXY_CALLBACK": "http://127.0.0.1:8123/",
            "UDJAT_PROXY_TOKEN": "run-token",
            "UDJAT_ACCESS_TOKEN": "basic-token",
        })

    def tearDown(self):
        for key, value in self._old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_callback_headers_include_token_origin_and_basic_auth(self):
        headers = proxy_addon._callback_headers()
        self.assertEqual(headers["X-Udjat-Proxy-Token"], "run-token")
        self.assertEqual(headers["Origin"], "http://127.0.0.1:8123")
        self.assertEqual(headers["Sec-Fetch-Site"], "same-origin")
        expected = base64.b64encode(b"operator:basic-token").decode("ascii")
        self.assertEqual(headers["Authorization"], "Basic " + expected)

    def test_call_posts_json_and_raises_callback_error_on_http_error(self):
        seen = {}

        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return b'{"action":"continue"}'

        def fake_urlopen(request, timeout=0):
            seen["url"] = request.full_url
            seen["method"] = request.get_method()
            seen["body"] = request.data
            seen["headers"] = {k.lower(): v for k, v in request.header_items()}
            return _Resp()

        with patch.object(proxy_addon.urllib.request, "urlopen",
                          side_effect=fake_urlopen):
            result = proxy_addon._call("/api/proxy/fixture/incoming",
                                       {"kind": "request"})
        self.assertEqual(result, {"action": "continue"})
        self.assertEqual(seen["url"],
                         "http://127.0.0.1:8123/api/proxy/fixture/incoming")
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(json.loads(seen["body"].decode()), {"kind": "request"})
        self.assertEqual(seen["headers"]["x-udjat-proxy-token"], "run-token")

        error = urllib.error.HTTPError(
            "http://127.0.0.1:8123/api/x", 403, "Forbidden", {},
            io.BytesIO(b'{"error":"bad proxy token"}'))
        with patch.object(proxy_addon.urllib.request, "urlopen",
                          side_effect=error):
            with self.assertRaisesRegex(proxy_addon.CallbackError,
                                        "bad proxy token"):
                proxy_addon._call("/api/x", {})

    def test_pairs_keeps_duplicate_headers(self):
        headers = FakeHeaders([("Set-Cookie", "a=1"), ("X-A", "b"),
                               ("Set-Cookie", "c=2")])
        self.assertEqual(proxy_addon._pairs(headers),
                         [["Set-Cookie", "a=1"], ["X-A", "b"],
                          ["Set-Cookie", "c=2"]])

    def test_apply_request_edits_updates_host_strips_transport_and_sets_body(self):
        flow = FakeFlow(FakeRequest(
            method="GET", url="http://example.test/a",
            headers=[("Host", "example.test"), ("X-Old", "1")]))
        edits = {
            "method": "POST",
            "url": "https://other.test:8443/b",
            "headers": [["Host", "example.test"], ["X-New", "2"],
                        ["Content-Length", "999"],
                        ["Transfer-Encoding", "chunked"],
                        ["Cookie", "a=b"]],
            "body_b64": base64.b64encode(b"new=1").decode("ascii"),
        }
        proxy_addon._apply_request_edits(flow, edits)
        self.assertEqual(flow.request.method, "POST")
        self.assertEqual(flow.request.pretty_url, "https://other.test:8443/b")
        headers = dict(flow.request.headers.items(multi=True))
        self.assertEqual(headers.get("Host"), "other.test:8443")
        self.assertEqual(headers.get("X-New"), "2")
        self.assertEqual(headers.get("Cookie"), "a=b")
        self.assertEqual(headers.get("content-length"), "5")
        self.assertNotIn("Transfer-Encoding", headers)
        self.assertNotIn("X-Old", headers)
        self.assertEqual(flow.request.content, b"new=1")
        self.assertTrue(flow.metadata.get("udjat_intercepted"))

    def test_apply_request_edits_keeps_custom_host_and_empty_get_body(self):
        flow = FakeFlow(FakeRequest(headers=[("Host", "example.test")]))
        proxy_addon._apply_request_edits(flow, {
            "method": "GET", "url": "https://other.test/x",
            "headers": [["Host", "vhost.test"], ["Content-Length", "99"]],
            "body_b64": "",
        })
        headers = dict(flow.request.headers.items(multi=True))
        self.assertEqual(headers.get("Host"), "vhost.test")
        self.assertEqual(headers.get("content-length"), None)
        self.assertEqual(flow.request.content, b"")

    def test_apply_response_edits_sets_status_headers_and_body(self):
        flow = FakeFlow(FakeRequest(), FakeResponse(
            status=200, body=b"old",
            headers=[("Content-Type", "text/plain"), ("Content-Length", "3"),
                     ("Transfer-Encoding", "chunked")]))
        proxy_addon._apply_response_edits(flow, {
            "status": 201,
            "headers": [["Content-Type", "application/json"],
                        ["X-Edited", "1"], ["Content-Length", "999"],
                        ["Transfer-Encoding", "chunked"]],
            "body_b64": base64.b64encode(b'{"a":1}').decode("ascii"),
        })
        self.assertEqual(flow.response.status_code, 201)
        headers = dict(flow.response.headers.items(multi=True))
        self.assertEqual(headers.get("Content-Type"), "application/json")
        self.assertEqual(headers.get("X-Edited"), "1")
        self.assertEqual(headers.get("content-length"), "7")
        self.assertIsNone(headers.get("Transfer-Encoding"))
        self.assertEqual(flow.response.content, b'{"a":1}')

    def test_request_hook_continue_and_intercept_forward(self):
        addon = proxy_addon.UdjatProxyAddon()
        flow = FakeFlow(FakeRequest())
        calls = []

        def fake_call(path, payload=None, method=None, timeout=15):
            calls.append(path)
            if path.endswith("/incoming"):
                return {"action": "continue"}
            raise AssertionError("unexpected callback")

        with patch.object(proxy_addon, "_call", side_effect=fake_call):
            asyncio.run(addon.request(flow))
        self.assertEqual(calls, ["/api/proxy/fixture/incoming"])
        self.assertNotIn("udjat_intercepted", flow.metadata)

        flow2 = FakeFlow(FakeRequest(method="GET",
                                     url="http://example.test/a",
                                     headers=[("Host", "example.test")]))
        new_url = "https://example.test/edited"

        def fake_call2(path, payload=None, method=None, timeout=15):
            if path.endswith("/incoming"):
                return {"action": "intercept", "tx_id": "tx1",
                        "wait_seconds": 5}
            if path.endswith("/tx/tx1"):
                return {"state": "forward", "edits": {
                    "method": "POST", "url": new_url,
                    "headers": [["Host", "example.test"], ["X-E", "1"]],
                    "body_b64": base64.b64encode(b"z=9").decode("ascii"),
                }}
            raise AssertionError(path)

        with patch.object(proxy_addon, "_call", side_effect=fake_call2):
            asyncio.run(addon.request(flow2))
        self.assertEqual(flow2.request.method, "POST")
        self.assertEqual(flow2.request.pretty_url, new_url)
        self.assertEqual(flow2.request.content, b"z=9")
        self.assertTrue(flow2.metadata.get("udjat_intercepted"))

    def test_response_hook_intercept_forward_edits_response(self):
        addon = proxy_addon.UdjatProxyAddon()
        flow = FakeFlow(
            FakeRequest(method="GET", url="http://example.test/api"),
            FakeResponse(status=200, body=b'{"ok":true}',
                         headers=[("Content-Type", "application/json")]))

        def fake_call(path, payload=None, method=None, timeout=15):
            if path.endswith("/incoming"):
                self.assertEqual(payload["kind"], "response")
                self.assertEqual(payload["body_b64"],
                                 base64.b64encode(b'{"ok":true}').decode())
                return {"action": "intercept", "tx_id": "tx2",
                        "wait_seconds": 5}
            if path.endswith("/tx/tx2"):
                return {"state": "forward", "edits": {
                    "status": 403,
                    "headers": [["Content-Type", "text/plain"],
                                ["X-Edited", "yes"]],
                    "body_b64": base64.b64encode(b"denied").decode("ascii"),
                }}
            raise AssertionError(path)

        with patch.object(proxy_addon, "_call", side_effect=fake_call):
            asyncio.run(addon.response(flow))
        self.assertEqual(flow.response.status_code, 403)
        headers = dict(flow.response.headers.items(multi=True))
        self.assertEqual(headers.get("Content-Type"), "text/plain")
        self.assertEqual(headers.get("X-Edited"), "yes")
        self.assertEqual(flow.response.content, b"denied")

    def test_response_hook_continue_and_skips_blocked_flows(self):
        addon = proxy_addon.UdjatProxyAddon()
        skipped = FakeFlow(FakeRequest(), FakeResponse())
        skipped.metadata["udjat_skip_response"] = True
        with patch.object(proxy_addon, "_call",
                          side_effect=AssertionError("called")):
            asyncio.run(addon.response(skipped))
        flow = FakeFlow(FakeRequest(), FakeResponse())
        with patch.object(proxy_addon, "_call",
                          return_value={"action": "continue"}):
            asyncio.run(addon.response(flow))
        self.assertEqual(flow.response.content, b"")


if __name__ == "__main__":
    unittest.main()
