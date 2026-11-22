"""gRPC reflection probe: parser proof and a real h2c server.

The live half starts a local ``grpc`` server with and without the reflection
service.  It is skipped only when ``grpcio``/``grpcio-reflection`` are absent;
on the Kali lab both are installed, so the HTTP/2 framing, the protobuf parsing
and the verdict are exercised end to end.  No application method is defined or
called.
"""

from __future__ import annotations

import importlib.util
import unittest

from app.capabilities import grpc_reflection_probe as probe
from app.capabilities.base import Context


def _len(field: int, payload: bytes) -> bytes:
    return bytes([(field << 3) | 2, len(payload)]) + payload


class ProtobufParserTests(unittest.TestCase):
    def test_list_services_response_yields_names(self):
        name = b"udjat.test.Echo"
        service = _len(1, name)
        listing = _len(1, service)
        message = _len(6, listing)
        self.assertEqual(probe._service_names(message), ["udjat.test.Echo"])

    def test_error_response_is_reported(self):
        text = b"reflection disabled"
        inner = b"\x08\x05" + _len(2, text)
        message = _len(7, inner)
        self.assertIn("code=5", probe._reflection_error(message))
        self.assertIn("reflection disabled", probe._reflection_error(message))

    def test_unrelated_message_has_no_names(self):
        self.assertEqual(probe._service_names(_len(1, b"host")), [])


class ProbeGatingTests(unittest.TestCase):
    def test_no_endpoint_means_not_applicable(self):
        self.assertEqual(probe.run(Context("http://target.test/")), [])

    def test_bad_endpoint_is_blocked(self):
        ctx = Context("http://target.test/",
                      profile={"settings": {"grpc_url": "ftp://target.test"}})
        results = probe.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("absolute http(s)", results[0].title)


@unittest.skipUnless(
    importlib.util.find_spec("grpc")
    and importlib.util.find_spec("grpc_reflection"),
    "grpcio and grpcio-reflection are not installed",
)
class LiveReflectionTests(unittest.TestCase):
    def _server(self, with_reflection: bool):
        from concurrent import futures

        import grpc

        server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
        if with_reflection:
            from grpc_reflection.v1alpha import reflection

            reflection.enable_server_reflection(("udjat.test.Echo",), server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        return server, port

    def test_reflection_lists_services(self):
        server, port = self._server(True)
        try:
            ctx = Context(
                "http://127.0.0.1/",
                profile={"settings": {"grpc_url": f"http://127.0.0.1:{port}"}},
                timeout=5,
            )
            results = probe.run(ctx)
            self.assertEqual(results[0].verdict, "confirmed", results[0].as_dict())
            self.assertIn("udjat.test.Echo", results[0].evidence)
        finally:
            server.stop(0)

    def test_server_without_reflection_is_a_negative(self):
        server, port = self._server(False)
        try:
            ctx = Context(
                "http://127.0.0.1/",
                profile={"settings": {"grpc_url": f"http://127.0.0.1:{port}"}},
                timeout=5,
            )
            results = probe.run(ctx)
            self.assertEqual(results[0].verdict, "negative", results[0].as_dict())
            self.assertIn("does not serve reflection", results[0].title)
        finally:
            server.stop(0)


if __name__ == "__main__":
    unittest.main()
