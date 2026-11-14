"""The authz bridge must skip malformed capture URLs, not crash the scan."""

import unittest

from app.scan import _urlsplit_safe


class TestAuthzCaptureUrl(unittest.TestCase):
    def test_valid_url(self):
        parts = _urlsplit_safe("http://192.168.8.51:3000/api/Users")
        self.assertIsNotNone(parts)
        self.assertEqual(parts.netloc, "192.168.8.51:3000")
        self.assertEqual(parts.path, "/api/Users")

    def test_malformed_url_is_none(self):
        self.assertIsNone(_urlsplit_safe("http://[192.168.8.51:3000"))


if __name__ == "__main__":
    unittest.main()
