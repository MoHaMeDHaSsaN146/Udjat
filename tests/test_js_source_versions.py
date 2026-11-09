"""A version is only useful if the URL shape that carries it is recognised.

``source_versions`` knew one shape: ``/jquery-1.12.4.min.js``. Every other way
a CDN or a bundler names the same file produced "no version", and a library with
no version is a library with no CVE check — silently, because the detector then
reports nothing at all.

The shapes below are the ones that actually ship. The two negative cases are as
important as the positive ones: a query string must not turn an unversioned app
bundle into a library, and ``/api/v1/`` is a route, not a version.
"""

import unittest

from app.browser.detectors.js_versions import source_versions


class SourceVersionShapeTests(unittest.TestCase):
    def test_flat_filename(self):
        self.assertEqual(
            source_versions(["https://x.test/js/jquery-1.12.4.min.js"]),
            {"jquery": "1.12.4"})

    def test_npm_style_path(self):
        self.assertEqual(
            source_versions(["https://cdn.test/jquery@3.6.0/dist/jquery.min.js"]),
            {"jquery": "3.6.0"})

    def test_version_as_a_path_segment(self):
        self.assertEqual(
            source_versions(["https://cdn.test/vue/2.6.14/vue.min.js"]),
            {"vue": "2.6.14"})

    def test_flavour_between_version_and_extension(self):
        self.assertEqual(
            source_versions(["https://cdn.test/js/jquery-3.6.0.slim.min.js"]),
            {"jquery": "3.6.0"})

    def test_cache_busting_query_on_a_versioned_name(self):
        self.assertEqual(
            source_versions(["https://cdn.test/js/jquery.min.js?ver=3.6.0"]),
            {"jquery": "3.6.0"})

    def test_query_version_on_an_otherwise_plain_name(self):
        self.assertEqual(
            source_versions(["https://cdn.test/js/app.js?v=1.2.3"]),
            {"app": "1.2.3"})

    def test_an_unversioned_script_is_still_ignored(self):
        self.assertEqual(source_versions(["https://x.test/js/app.js"]), {})

    def test_a_route_segment_is_not_a_version(self):
        # /api/v1/users.js — "v1" has no minor part and is a route, not a build.
        self.assertEqual(source_versions(["https://x.test/api/v1/users.js"]), {})

    def test_the_first_reading_of_a_library_wins(self):
        found = source_versions([
            "https://cdn.test/jquery-3.6.0.min.js",
            "https://cdn.test/jquery-1.12.4.min.js",
        ])
        self.assertEqual(found["jquery"], "3.6.0")


if __name__ == "__main__":
    unittest.main()
