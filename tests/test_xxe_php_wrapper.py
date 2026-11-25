"""The XXE wrapper step: only a blob that decodes to a PHP header counts."""
from __future__ import annotations

import base64
import unittest

from app.capabilities import xxe_entity_probe as module

SOURCE = base64.b64encode(b"<?php echo 'udjat'; ?>").decode()


class XxeWrapperTests(unittest.TestCase):
    def test_a_php_blob_is_recognised(self):
        self.assertTrue(module._php_blob(f"<r><v>{SOURCE}</v></r>"))

    def test_plain_text_is_not_a_blob(self):
        self.assertEqual(module._php_blob("<r><v>udjat-canary</v></r>"), "")

    def test_the_wrapper_body_targets_the_script_not_a_system_path(self):
        body = module._wrapper_body("index.php").decode()
        self.assertIn("php://filter/convert.base64-encode/resource=index.php", body)
        self.assertNotIn("/etc/passwd", body)
        self.assertNotIn("file://", body)


if __name__ == "__main__":
    unittest.main()
