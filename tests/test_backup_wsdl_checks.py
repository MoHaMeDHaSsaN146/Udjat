"""Fixtures for the backup-file and WSDL checks (2026-11-12)."""
import unittest
from unittest.mock import patch

from app import checks

HTML = {"content-type": "text/html; charset=utf-8"}


class _Stub:
    def __init__(self, responder, host="example.test"):
        self.responder = responder
        self.host = host
        self.calls = []

    def __enter__(self):
        def fake_http(method, url, **kw):
            self.calls.append(url)
            answer = self.responder(method, url, kw)
            if isinstance(answer, Exception):
                raise answer
            return answer
        self._p1 = patch.object(checks, "_http", side_effect=fake_http)
        self._p2 = patch.object(checks, "_checked_host", return_value=self.host)
        self._p1.start()
        self._p2.start()
        return self

    def __exit__(self, *exc):
        self._p2.stop()
        self._p1.stop()
        return False


class BackupFileTest(unittest.TestCase):
    URL = "https://example.test/admin/config.php"

    def _run(self, responder):
        with _Stub(responder):
            return checks.check_backup_file({}, {"url": self.URL}, None)

    def test_source_backup_confirms(self):
        def responder(method, url, kw):
            if url.endswith("config.php"):
                return 200, HTML, "<html>config</html>"
            if url.endswith("config.php.bak"):
                return 200, {"content-type": "application/x-httpd-php"}, "<?php $x=1;"
            return 404, HTML, "not found"
        result = self._run(responder)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("config.php.bak:200", result.evidence)

    def test_soft_404_equal_body_is_ignored(self):
        def responder(method, url, kw):
            return 200, HTML, "<html>same page</html>"
        result = self._run(responder)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("hits=0", result.evidence)

    def test_all_missing_is_not_found(self):
        def responder(method, url, kw):
            if url.endswith("config.php"):
                return 200, HTML, "<html>config</html>"
            return 404, HTML, "no"
        self.assertEqual(self._run(responder).verdict, "not_found")

    def test_control_failure_is_inconclusive(self):
        def responder(method, url, kw):
            raise OSError("reset")
        self.assertEqual(self._run(responder).verdict, "inconclusive")

    def test_never_more_than_ten_candidates(self):
        seen = {"n": 0}

        def responder(method, url, kw):
            seen["n"] += 1
            return 404, HTML, ""
        with _Stub(responder):
            checks.check_backup_file({}, {"url": self.URL}, None)
        self.assertLessEqual(seen["n"], 11, "control + at most ten candidates")


class WsdlTest(unittest.TestCase):
    def _run(self, responder, url="https://example.test/ws_soap.php"):
        with _Stub(responder):
            return checks.check_wsdl_endpoint({}, {"url": url}, None)

    def test_definitions_document_confirms(self):
        body = ('<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" '
                'targetNamespace="urn:x"></wsdl:definitions>')
        result = self._run(lambda m, u, k: (200, {"content-type": "text/xml"}, body))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("wsdl=True", result.evidence)

    def test_html_answer_is_not_found(self):
        result = self._run(lambda m, u, k: (200, HTML, "<html>login</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_wsdl_suffix_added_once(self):
        seen = {}
        def responder(method, url, kw):
            seen["url"] = url
            return 404, HTML, ""
        self._run(responder)
        self.assertTrue(seen["url"].endswith("?wsdl"))


if __name__ == "__main__":
    unittest.main()
