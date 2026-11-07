import unittest

from app.collectors import _jsparse


class JsTemplateTest(unittest.TestCase):
    def test_host_template_is_replaced_by_the_page_origin(self):
        body = ('search(t){return this.http.get('
                '`${this.hostServer}/rest/products/search?q=${t}`)}')
        refs = _jsparse.extract_refs(
            body, "http://192.168.1.4:3000/main.js", is_js=True)
        urls = {ref.url for ref in refs}
        self.assertIn("http://192.168.1.4:3000/rest/products/search?q=", urls)
        self.assertTrue(any(ref.method == "GET" for ref in refs
                            if ref.url.endswith("/rest/products/search?q=")))


if __name__ == "__main__":
    unittest.main()
