"""IIS shortname: a custom 404 that echoes the path is not a differential.

Before the fix, `differ` compared raw bodies, so any server whose 404 page
repeats the requested URL answered "differently" for every tilde probe by
construction and the check was permanently `inconclusive` (IIS-1). Each
request's own path is stripped from both bodies before comparing; a real
status/body differential still fires.
"""
import unittest
from unittest import mock
from urllib.parse import urlsplit

from app import checks


class _Exchange:
    request_line = "GET /x HTTP/1.1"
    response_excerpt = "HTTP/1.1 404 Not Found"


def _echoing_404(method, url, **kwargs):
    capture = kwargs.get("capture")
    if capture is not None:
        capture.append(_Exchange())
    path = urlsplit(url).path
    return 404, {}, f"<html>The resource {path} was not found</html>"


class IisShortnamePathEchoTest(unittest.TestCase):
    FINDING = {"hostname": "h.test"}

    def _run(self, fake_http):
        with mock.patch.object(checks, "_base_url", return_value="http://h.test"), \
                mock.patch.object(checks, "_http", side_effect=fake_http):
            # project is unused on this branch (no operator url -> no scope
            # gate), so None keeps the test honest about what it exercises.
            return checks.check_iis_shortname(self.FINDING, {}, None)

    def test_path_echoing_404_is_not_a_differential(self):
        result = self._run(_echoing_404)
        self.assertEqual(result.verdict, "not_found")

    def test_real_differential_still_fires(self):
        def fake(method, url, **kwargs):
            capture = kwargs.get("capture")
            if capture is not None:
                capture.append(_Exchange())
            path = urlsplit(url).path
            if path.startswith("/a*~1*"):
                return 200, {}, "<html>shortname resolved</html>"
            return 404, {}, f"<html>The resource {path} was not found</html>"

        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
