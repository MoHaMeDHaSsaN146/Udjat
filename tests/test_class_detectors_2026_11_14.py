"""Fixtures for the 2026-11-14 class detectors.

All hosts are example.test, all canaries are synthetic, and the transport plus
scope gate are patched so no socket is opened.  Every detector must fail closed:
a gate, a reflection, a generic token endpoint or a mismatched control must not
become `confirmed`.
"""
import base64
import hashlib
import hmac
import json
import unittest
import urllib.parse
from types import SimpleNamespace
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}
PROJECT = SimpleNamespace(project_dir=".")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(payload: dict, secret: bytes, alg: str = "HS256") -> str:
    header = {"alg": alg, "typ": "JWT"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}[alg]
    sig = _b64(hmac.new(secret, f"{h}.{p}".encode(), digest).digest())
    return f"{h}.{p}.{sig}"


class _Stub:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append((method, url, kw))
            answer = self.responder(method, url, kw)
            if isinstance(answer, Exception):
                raise answer
            code, headers, body = answer
            return code, dict(headers), body

        self._patches = [
            patch.object(checks, "_http", side_effect=fake_http),
            patch.object(checks.scope, "check_or_raise", return_value=None),
            patch.object(checks, "_bound_session_cookie", return_value=None),
        ]
        for patcher in self._patches:
            patcher.start()
        return self

    def __exit__(self, *exc):
        for patcher in reversed(self._patches):
            patcher.stop()
        return False


class JwtWeakSecretTest(unittest.TestCase):
    URL = "https://example.test/api/account"

    def _run(self, responder, token, inputs=None):
        with _Stub(responder):
            return checks.check_jwt_weak_secret(
                {"hostname": "example.test"},
                inputs or {"url": self.URL, "token": token,
                           "claim": "admin", "value": "true"},
                PROJECT,
            )

    def test_a_weak_key_with_an_accepted_forged_claim_confirms(self):
        token = _jwt({"admin": "false", "sub": "udjat"}, b"secret")

        def responder(method, url, kw):
            auth = (kw.get("headers") or {}).get("Authorization", "")
            if auth in ("", "Bearer udjat-invalid"):
                return 401, HTML, "denied"
            return 200, HTML, "private account page"

        # Any bearer (including the crafted forged token) reaches the page; the
        # invalid control is explicitly denied by its exact value below.
        def responder2(method, url, kw):
            auth = (kw.get("headers") or {}).get("Authorization", "")
            if not auth or "invalid" in auth:
                return 401, HTML, "denied"
            return 200, HTML, "private account page"

        result = self._run(responder2, token)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("key_found=yes", result.evidence)
        self.assertIn("forged=200", result.evidence)

    def test_a_strong_key_never_confirms(self):
        token = _jwt({"admin": "false"}, b"a-long-random-key-not-in-the-list")

        def responder(method, url, kw):
            auth = (kw.get("headers") or {}).get("Authorization", "")
            return (200, HTML, "page") if auth and "invalid" not in auth else (401, HTML, "no")

        result = self._run(responder, token)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("key_found=no", result.evidence)

    def test_a_weak_key_that_is_not_accepted_is_inconclusive(self):
        token = _jwt({"admin": "false"}, b"secret")

        def responder(method, url, kw):
            auth = (kw.get("headers") or {}).get("Authorization", "")
            if not auth or "invalid" in auth:
                return 401, HTML, "no"
            try:
                payload_b64 = auth.split("Bearer ", 1)[1].split(".")[1]
                payload = json.loads(base64.urlsafe_b64decode(
                    payload_b64 + "=" * ((4 - len(payload_b64) % 4) % 4)))
            except Exception:
                payload = {}
            # The forged claim is rejected even though the original is accepted.
            if payload.get("admin") == "true":
                return 403, HTML, "claim denied"
            return 200, HTML, "page"

        result = self._run(responder, token)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("forged claim", result.summary)

    def test_missing_claim_is_an_error(self):
        token = _jwt({"sub": "udjat"}, b"secret")
        with _Stub(lambda m, u, kw: (200, HTML, "")):
            result = checks.check_jwt_weak_secret(
                {"hostname": "example.test"},
                {"url": self.URL, "token": token, "claim": "admin"}, PROJECT)
        self.assertEqual(result.verdict, "error")

    def test_transport_failure_is_inconclusive(self):
        token = _jwt({"admin": "false"}, b"secret")
        result = self._run(lambda m, u, kw: OSError("down"), token)
        self.assertEqual(result.verdict, "inconclusive")


class JavaDeserializationAcceptanceTest(unittest.TestCase):
    URL = "https://example.test/deserialize"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_java_deserialization_acceptance(
                {"hostname": "example.test"},
                {"url": self.URL, "param": "token"}, PROJECT)

    def test_benign_stream_accepted_while_control_is_rejected(self):
        def responder(method, url, kw):
            raw = (kw.get("body") or b"").decode()
            value = urllib.parse.parse_qs(raw).get("token", [""])[0]
            if value == checks.JAVA_BENIGN_SERIALIZED_STRING:
                return 200, {"content-type": "application/json"}, '{"ok":true}'
            return 400, {"content-type": "text/plain"}, "invalid stream"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("object=benign_serialized_string", result.evidence)
        self.assertIn("command_executed=no", result.evidence)

    def test_same_response_for_both_is_not_found(self):
        result = self._run(lambda m, u, kw: (200, HTML, "accepted"))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("same successful response", result.summary)

    def test_a_gate_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (302, {"location": "/login"}, ""))
        self.assertEqual(result.verdict, "inconclusive")

    def test_control_without_error_marker_is_not_enough(self):
        def responder(method, url, kw):
            raw = (kw.get("body") or b"").decode()
            value = urllib.parse.parse_qs(raw).get("token", [""])[0]
            if value == checks.JAVA_BENIGN_SERIALIZED_STRING:
                return 200, HTML, "accepted"
            return 400, HTML, "bad request"

        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")

    def test_missing_url_is_an_error(self):
        with _Stub(lambda m, u, kw: (200, HTML, "")):
            result = checks.check_java_deserialization_acceptance(
                {"hostname": "example.test"}, {"param": "token"}, PROJECT)
        self.assertEqual(result.verdict, "error")


class LogInjectionTest(unittest.TestCase):
    URL = "https://example.test/log/view"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_log_injection(
                {"hostname": "example.test"},
                {"url": self.URL, "param": "message", "fields": "{}"},
                PROJECT)

    def test_a_forged_line_inside_a_log_container_confirms(self):
        def responder(method, url, kw):
            raw = (kw.get("body") or b"").decode()
            value = urllib.parse.parse_qs(raw).get("message", [""])[0]
            return 200, HTML, f"<pre>2026-11-14 INFO login\n{value}</pre>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("forged_line=True", result.evidence)
        self.assertIn("sent=2", result.evidence)

    def test_plain_reflection_without_a_log_container_is_inconclusive(self):
        def responder(method, url, kw):
            raw = (kw.get("body") or b"").decode()
            value = urllib.parse.parse_qs(raw).get("message", [""])[0]
            return 200, HTML, f"<div>{value}</div>"

        result = self._run(responder)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("does not look like", result.summary)

    def test_a_gate_is_inconclusive(self):
        result = self._run(lambda m, u, kw: (302, {"location": "/login"}, ""))
        self.assertEqual(result.verdict, "inconclusive")

    def test_the_marker_in_the_baseline_is_not_found(self):
        result = self._run(lambda m, u, kw: (200, HTML, "<pre>UDJAT-LOG-1</pre>"))
        self.assertEqual(result.verdict, "not_found")

    def test_bad_fields_json_is_an_error(self):
        with _Stub(lambda m, u, kw: (200, HTML, "")):
            result = checks.check_log_injection(
                {"hostname": "example.test"},
                {"url": self.URL, "param": "message", "fields": "[]"}, PROJECT)
        self.assertEqual(result.verdict, "error")


class RegistrationTest(unittest.TestCase):
    def test_new_detectors_are_registered_with_input_specs(self):
        for playbook in ("jwt-weak-secret-probe",
                         "java-deserialization-acceptance",
                         "log-injection-probe"):
            self.assertIn(playbook, checks.CHECK_FUNCS)
            self.assertIn(playbook, checks.INPUT_SPECS)


if __name__ == "__main__":
    unittest.main()
