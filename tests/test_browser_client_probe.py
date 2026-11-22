"""Browser-backed client-side probes: unit proof plus one live page.

The unit tests never launch a browser.  They drive the detectors with the same
``Observation`` shape the manager produces, so a regression in the proof rule
(what counts as execution) fails without a network or a Chromium build.

``LiveBrowserClientTests`` serves one self-contained page and runs the real
capability against it.  It is skipped only when Playwright is genuinely absent;
on the Kali lab it runs, which is the check that the instrumentation, the
manager action and the detector agree end to end.
"""

from __future__ import annotations

import importlib.util
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from app.browser.detectors import dom_clobbering, postmessage, prototype_pollution
from app.browser.detectors.base import Candidate
from app.browser.manager import Observation
from app.capabilities import browser_client_probe
from app.capabilities.base import Context


def _obs(snapshot=None, ok=True, error=""):
    return Observation(probe_url="http://target.test/", ok=ok,
                       snapshot=snapshot or {}, error=error)


class PostMessageDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = postmessage.DETECTOR
        self.probe = self.detector.probes(Candidate("http://target.test/"))[0]

    def test_foreign_origin_hit_is_confirmed(self):
        obs = _obs({
            "hits": [{"kind": "postmessage", "token": self.probe.token}],
            "messages": [{"origin": postmessage.FORGED_ORIGIN, "token": True}],
            "message_listeners": 1,
        })
        finding = self.detector.evaluate(self.probe, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.confidence, "high")
        self.assertIn(postmessage.FORGED_ORIGIN, finding.source)
        self.assertTrue(any(self.probe.token in line for line in finding.evidence))

    def test_no_listener_is_a_negative_not_a_note(self):
        obs = _obs({"messages": [], "message_listeners": 0,
                    "message_handlers": 0})
        self.assertIsNone(self.detector.evaluate(self.probe, obs))
        self.assertEqual(self.detector.inconclusive(self.probe, obs), "")

    def test_listener_that_stays_inert_is_inconclusive(self):
        obs = _obs({"messages": [{"origin": postmessage.FORGED_ORIGIN,
                                  "token": True}],
                    "message_listeners": 1})
        self.assertIsNone(self.detector.evaluate(self.probe, obs))
        note = self.detector.inconclusive(self.probe, obs)
        self.assertIn("executable sink", note)
        self.assertIn("origin", note)


class DomClobberingDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = dom_clobbering.DETECTOR
        self.probe = self.detector.probes(
            Candidate("http://target.test/", params=("q",)))[0]

    def test_named_element_is_a_medium_candidate(self):
        obs = _obs({
            "clobber": {"tag": "A", "id": self.probe.token,
                        "name": self.probe.token, "isElement": True},
            "html": f'<a id="{self.probe.token}">x</a>',
        })
        finding = self.detector.evaluate(self.probe, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.confidence, "medium")
        self.assertIn("window", finding.sink)
        self.assertTrue(any("impact depends" in line for line in finding.evidence))

    def test_escaped_markup_is_inconclusive(self):
        obs = _obs({"clobber": None,
                    "html": f"&lt;a id=&quot;{self.probe.token}&quot;&gt;"})
        self.assertIsNone(self.detector.evaluate(self.probe, obs))
        self.assertIn("reached the DOM", self.detector.inconclusive(self.probe, obs))

    def test_payload_never_reaches_the_dom(self):
        obs = _obs({"clobber": None, "html": "<html>nothing</html>"})
        self.assertIsNone(self.detector.evaluate(self.probe, obs))
        self.assertEqual(self.detector.inconclusive(self.probe, obs), "")


class PrototypePollutionShapeTests(unittest.TestCase):
    def test_key_based_probe_appends_a_new_query_key(self):
        candidate = Candidate("http://target.test/page?q=1", params=("q",))
        probes = prototype_pollution.DETECTOR.probes(candidate)
        keyed = [p for p in probes if p.extra.get("shape") == "key"]
        self.assertTrue(keyed)
        self.assertTrue(any("__proto__%5B" in p.url or "__proto__[" in p.url
                            for p in keyed))
        self.assertTrue(all(p.url.startswith("http://target.test/page?q=1&")
                            for p in keyed))

    def test_fragment_route_keeps_the_key_in_the_fragment(self):
        candidate = Candidate("http://target.test/#/search?q=1", params=("q",))
        probe = prototype_pollution.DETECTOR.probes(candidate)[0]
        self.assertIn("#/search?", probe.url)


class CapabilityGateTests(unittest.TestCase):
    def test_unasked_scan_returns_no_browser_result(self):
        ctx = Context("http://target.test/")
        self.assertEqual(browser_client_probe.run(ctx), [])

    def test_string_false_does_not_enable_the_browser(self):
        ctx = Context("http://target.test/",
                      profile={"settings": {"browser_verify": "false"}})
        self.assertEqual(browser_client_probe.run(ctx), [])

    def test_missing_playwright_is_blocked_with_the_real_error(self):
        ctx = Context("http://target.test/",
                      profile={"settings": {"browser_verify": True}})
        with mock.patch.object(browser_client_probe, "_playwright_error",
                               return_value="ModuleNotFoundError: No module "
                                            "named 'playwright'"):
            results = browser_client_probe.run(ctx)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("ModuleNotFoundError", results[0].evidence)

    def test_findings_map_to_confirmed_and_medium_to_candidate(self):
        report = {
            "findings": [{
                "detector": "dom_xss", "confidence": "high",
                "evidence": ["sink innerHTML received the canary"],
                "runs_ok": 1, "runs_total": 1,
                "url": "http://target.test/", "param": "q",
            }],
            "unconfirmed": [], "notes": [], "stopped": "",
            "stats": {"candidates": 1, "probes": 1, "pages": 1},
            "guard": {"blocked": []},
        }
        mapped = browser_client_probe._map("dom_xss", report)
        self.assertEqual(mapped[0].verdict, "confirmed")
        self.assertIn("DOM XSS", mapped[0].title)
        self.assertIn("parameter='q'", mapped[0].evidence)

        report["findings"][0]["confidence"] = "medium"
        mapped = browser_client_probe._map("dom_clobbering", report)
        self.assertEqual(mapped[0].verdict, "candidate")

    def test_no_finding_no_note_is_a_negative(self):
        mapped = browser_client_probe._map("postmessage", {
            "findings": [], "unconfirmed": [], "notes": [], "stopped": "",
            "stats": {"candidates": 1, "probes": 1, "pages": 1},
            "guard": {"blocked": []},
        })
        self.assertEqual(mapped[0].verdict, "negative")


PAGE = """<!doctype html>
<html><body><div id="out"></div>
<script>
const out = document.getElementById('out');
const params = new URLSearchParams(location.search);
function assign(obj, key, value) {
  const parts = key.replace(/\\]/g, '').split('[');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    const p = parts[i];
    if (!(p in cur)) cur[p] = {};
    cur = cur[p];
  }
  cur[parts[parts.length - 1]] = value;
}
params.forEach((v, k) => assign({}, k, v));
out.innerHTML = params.get('q') || '';
window.addEventListener('message', (e) => {
  const d = e.data;
  out.innerHTML = (typeof d === 'string') ? d : (d.html || d.data || d.message || '');
});
</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipUnless(importlib.util.find_spec("playwright"),
                     "Playwright is not installed in this interpreter")
class LiveBrowserClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_four_client_side_classes_on_one_page(self):
        ctx = Context(
            f"http://127.0.0.1:{self.port}/all",
            profile={"settings": {"browser_verify": True,
                                  "browser_params": ["q"]}},
        )
        results = browser_client_probe.run(ctx)
        by_detector: dict[str, list] = {}
        for result in results:
            by_detector.setdefault(result.raw.get("detector"), []).append(result)

        self.assertTrue(
            any(r.verdict == "confirmed" for r in by_detector.get("dom_xss", [])),
            [r.as_dict() for r in results])
        self.assertTrue(
            any(r.verdict == "confirmed"
                for r in by_detector.get("prototype_pollution", [])),
            [r.as_dict() for r in results])
        self.assertTrue(
            any(r.verdict == "confirmed"
                for r in by_detector.get("postmessage", [])),
            [r.as_dict() for r in results])
        self.assertTrue(
            any(r.verdict in ("candidate", "confirmed")
                for r in by_detector.get("dom_clobbering", [])),
            [r.as_dict() for r in results])


if __name__ == "__main__":
    unittest.main()
