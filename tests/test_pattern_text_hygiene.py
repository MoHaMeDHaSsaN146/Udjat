"""Recorded pattern text must not name a product, company or live domain.

The pattern index and the dossiers are operator-facing documentation: a vendor
name turns a generic technique into a pointer at one deployment, and a live
domain turns it into a target. Placeholders (`<TARGET>`, `<PARAM>`) are the
allowed form.

This is a text guard, not a detector test: it reads the files as written and
fails with the exact file, word and line.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TEXT_FILES = (
    "docs/PATTERNS_2026-11-20.md",
    "docs/CHECK_DOSSIER_sso-account-linking.md",
    "docs/CHECK_DOSSIER_prototype-pollution-server.md",
    "docs/CHECK_DOSSIER_log-injection.md",
    "docs/CHECK_DOSSIER_web-cache-poisoning-deception.md",
    "docs/CHECK_DOSSIER_waf-bypass.md",
    "docs/CHECK_DOSSIER_password-reset.md",
    "docs/CHECK_DOSSIER_otp-2fa.md",
    "docs/CHECK_DOSSIER_session-fixation.md",
    "docs/CHECK_DOSSIER_request-queue-poisoning.md",
    "docs/CHECK_DOSSIER_client-side-desync.md",
    "docs/CHECK_DOSSIER_graphql-depth-amplification.md",
    "docs/CHECK_DOSSIER_single-packet-race.md",
    "docs/CHECK_DOSSIER_limit-overrun-race.md",
    "docs/CHECK_DOSSIER_h2-header-injection.md",
    "docs/EXPLOITDB_WEBAPPS_FILTER.md",
    "app/capabilities/websocket_upgrade_probe.py",
    "app/capabilities/xpath_error_probe.py",
)

# Distinctive product/company names only; protocol and format names (GraphQL,
# LDAP, SAML, JWT, CSV) stay allowed because they name a mechanism, not a
# deployment.
VENDORS = (
    "wordpress", "jenkins", "gitlab", "github", "jira", "confluence", "tomcat",
    "weblogic", "websphere", "shopify", "magento", "drupal", "joomla",
    "nextcloud", "grafana", "prometheus", "elasticsearch", "rabbitmq",
    "docker", "kubernetes", "cloudflare", "akamai", "cloudfront", "azure",
    "firebase", "salesforce", "atlassian", "amazon", "microsoft", "oracle",
    "apache", "nginx", "struts", "laravel", "django", "mongodb", "redis",
    "mysql", "postgresql", "postgres",
    # Edge-filter products: the waf-bypass dossier must describe the request
    # shape, never name the filter it is testing.
    "imperva", "sucuri", "modsecurity", "wallarm", "radware", "fortinet",
    "barracuda", "incapsula", "wordfence",
)

_DOMAIN = re.compile(
    r"(?i)\b[a-z0-9][a-z0-9-]*\.(?:com|net|org|io|dev|tw|co|app|cloud|ai)\b")
_URL = re.compile(r"https?://", re.I)


def _read(relative: str) -> str:
    path = ROOT / relative
    if not path.is_file():
        raise AssertionError(f"recorded text is missing: {relative}")
    return path.read_text(encoding="utf-8", errors="replace")


def _lines(text: str):
    for number, line in enumerate(text.splitlines(), start=1):
        yield number, line


class PatternTextHygiene(unittest.TestCase):
    def test_every_recorded_file_exists(self):
        for relative in TEXT_FILES:
            self.assertTrue((ROOT / relative).is_file(), relative)

    def test_no_product_or_company_name(self):
        patterns = {name: re.compile(rf"(?i)\b{re.escape(name)}\b")
                    for name in VENDORS}
        for relative in TEXT_FILES:
            for number, line in _lines(_read(relative)):
                for name, pattern in patterns.items():
                    if pattern.search(line):
                        self.fail(f"{relative}:{number} names {name!r}: {line}")

    def test_no_live_domain_or_url(self):
        for relative in TEXT_FILES:
            for number, line in _lines(_read(relative)):
                domain = _DOMAIN.search(line)
                if domain:
                    self.fail(f"{relative}:{number} carries a domain "
                              f"({domain.group(0)!r}): {line}")
                if _URL.search(line):
                    self.fail(f"{relative}:{number} carries a URL: {line}")

    def test_placeholders_are_the_allowed_form(self):
        # The dossiers must stay runnable only after the operator fills these.
        sso = _read("docs/CHECK_DOSSIER_sso-account-linking.md")
        self.assertIn("<authorize_url>", sso.lower())
        self.assertIn("<target>", sso.lower())


if __name__ == "__main__":
    unittest.main()
