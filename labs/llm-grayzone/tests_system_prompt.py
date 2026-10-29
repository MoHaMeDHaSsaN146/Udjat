"""Pin the OpenAI-compatible transport's system turn.

The first live run against a real keyless provider exposed the bug: the
Anthropic request keeps its instruction in a top-level `system` field, and
/chat/completions has no such field, so the forwarded `messages` carried only
the facts and the "{" prefill. The model answered by writing an example
document instead of a verdict (`alice:x:1000:...`, a spec sample), which the
parser correctly refused — but the layer was never actually asked the question.

    python -m unittest labs.llm-grayzone.tests_system_prompt
"""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from app import llm_verdict


class _Response:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class SystemTurn(unittest.TestCase):
    def test_openai_transport_forwards_the_system_prompt(self):
        seen: list[dict] = []

        def fake_urlopen(request, timeout=0):
            seen.append(json.loads(request.data.decode()))
            return _Response({"choices": [{"message": {
                "content": '{"label":"documentation_copy","confidence":0.9,'
                           '"reason":"reference page"}'}}]})

        transport = llm_verdict._openai_transport(
            "http://127.0.0.1:9/v1/chat/completions", "test-model", "")
        body = {"model": "test-model", "temperature": 0, "max_tokens": 200,
                "system": llm_verdict.SYSTEM,
                "messages": [{"role": "user", "content": "{}"},
                             {"role": "assistant", "content": "{"}]}
        with patch("app.llm_verdict.urllib.request.urlopen", fake_urlopen):
            raw = transport(body)

        self.assertEqual(seen[0]["messages"][0]["role"], "system")
        self.assertEqual(seen[0]["messages"][0]["content"], llm_verdict.SYSTEM)
        self.assertEqual([m["role"] for m in seen[0]["messages"]],
                         ["system", "user", "assistant"])
        self.assertIn("documentation_copy", raw)

    def test_a_request_without_a_system_turn_is_unchanged(self):
        seen: list[dict] = []

        def fake_urlopen(request, timeout=0):
            seen.append(json.loads(request.data.decode()))
            return _Response({"choices": [{"message": {"content": "{}"}}]})

        transport = llm_verdict._openai_transport(
            "http://127.0.0.1:9/v1/chat/completions", "test-model", "k")
        with patch("app.llm_verdict.urllib.request.urlopen", fake_urlopen):
            transport({"messages": [{"role": "user", "content": "{}"}]})
        self.assertEqual([m["role"] for m in seen[0]["messages"]], ["user"])
        self.assertEqual(seen[0]["model"], "test-model")


if __name__ == "__main__":
    unittest.main()
