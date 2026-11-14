"""Heading masking under /docs/ must not swallow a real console.

The heading rule closed the last two decoy classes (Kafdrop, Werkzeug) but its
only signal was the route. A console genuinely mounted under a docs-looking
prefix would then be invisible. The extra condition is structural: prose plus
a heading is a reference page; no prose plus live UI/listing structure is a
console. Every matrix decoy carries explanatory <p> text, so these two cases
must stay distinguishable.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import playbook_engine as pe  # noqa: E402

FORMAT = 'kafdrop-ui'


def console_page() -> str:
    rows = ''.join(f'<tr><td>topic-{i}</td><td>3 partitions</td></tr>'
                   for i in range(4))
    return ('<!doctype html><html><head><title>Kafdrop</title></head>'
            f'<body><div id="app"><table>{rows}</table></div></body></html>')


def docs_page(with_form: bool = False) -> str:
    form = '<form action="/search"><input name="q"></form>' if with_form else ''
    return ('<!doctype html><html><head><title>Kafdrop reference</title></head>'
            '<body><h1>Kafdrop: response reference</h1>'
            '<p>This page documents the Kafdrop UI so you can recognise it.</p>'
            f'{form}'
            '<p>Kafdrop is a web UI for Apache Kafka.</p></body></html>')


class HeadingScopeTest(unittest.TestCase):
    def test_real_console_under_docs_keeps_its_heading(self):
        quoted = pe.detect_quoted_formats(console_page(), '/docs/kafdrop')
        self.assertNotIn(FORMAT, quoted)

    def test_documentation_page_under_docs_is_still_suppressed(self):
        quoted = pe.detect_quoted_formats(docs_page(), '/docs/kafdrop')
        self.assertIn(FORMAT, quoted)

    def test_docs_page_with_a_search_box_is_still_prose(self):
        quoted = pe.detect_quoted_formats(docs_page(with_form=True), '/docs/kafdrop')
        self.assertIn(FORMAT, quoted)

    def test_console_at_a_normal_route_is_unchanged(self):
        quoted = pe.detect_quoted_formats(console_page(), '/kafdrop/topics')
        self.assertNotIn(FORMAT, quoted)

    def test_heading_only_console_without_structure_is_still_ambiguous(self):
        # A page with only a title and one table row is a stub, not a console:
        # it stays suppressed on a docs route (the conservative side).
        body = ('<html><head><title>Kafdrop</title></head>'
                '<body><table><tr><td>one</td></tr></table></body></html>')
        quoted = pe.detect_quoted_formats(body, '/docs/kafdrop')
        self.assertIn(FORMAT, quoted)


if __name__ == '__main__':
    unittest.main()
