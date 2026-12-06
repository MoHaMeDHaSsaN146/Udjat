"""budget_http.provider_urlopen: the provider pin is what keeps third-party
recon traffic (cdn_detect, cloud_storage_recon, wayback_urls) inside its own
quota and unable to follow a redirect onto the target or another provider.

P6: the transport had no direct test — every existing budget test drives the
target-side path. These pin the two properties the collectors rely on.
"""
import unittest
from unittest import mock

from app import budget_http


class ProviderTransportTest(unittest.TestCase):
    def test_both_handlers_are_pinned_to_the_named_provider(self):
        with mock.patch.object(budget_http.urllib.request,
                               "build_opener") as build:
            budget_http.provider_urlopen("https://storage.googleapis.com/bucket")
        http_handler, https_handler = build.call_args[0]
        self.assertEqual(http_handler.provider_host, "storage.googleapis.com")
        self.assertEqual(https_handler.provider_host, "storage.googleapis.com")

    def test_the_pin_follows_the_request_url_not_a_fixed_provider(self):
        with mock.patch.object(budget_http.urllib.request,
                               "build_opener") as build:
            req = budget_http.urllib.request.Request(
                "https://nvd.nist.gov/rest/json/cves/2.0")
            budget_http.provider_urlopen(req, timeout=5)
        http_handler, https_handler = build.call_args[0]
        self.assertEqual(http_handler.provider_host, "nvd.nist.gov")
        self.assertEqual(https_handler.provider_host, "nvd.nist.gov")
        self.assertEqual(build.call_args[1].get("timeout", 5), 5)


if __name__ == "__main__":
    unittest.main()
