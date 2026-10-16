"""Encoder toolbox tests: codec round-trips, scan reuse, web UI and CLI.

Offline and local-only: no network, no engagement databases, no external
binaries. Mirrors the project's verify-don't-trust rule — every codec is
exercised, invalid input must raise ValueError (never silently pass), and
the scan-time reuse (JS secret scan over decode variants, checks.py JWT
helpers) is proven, not assumed.
"""
import base64
import gzip
import io
import os
import unittest
import urllib.parse
from contextlib import redirect_stdout
from unittest.mock import patch

os.environ["UDJAT_DISABLE_SCHEDULER"] = "1"

from app import checks, encoder
from app.collectors import _jsparse


class RoundTripTests(unittest.TestCase):
    def test_all_codecs_roundtrip(self):
        sample = "admin compromised: <tag attr=\"v\"> & caf\u00e9 \u6f22"
        cases = [("url", None), ("form", None), ("double_url", None),
                 ("html", None), ("base64", None), ("base64url", None),
                 ("hex", None), ("rot13", None), ("unicode", None),
                 ("utf16le_b64", None), ("gzip_b64", None)]
        for codec, key in cases:
            with self.subTest(codec=codec):
                encoded = encoder.convert(codec, sample, "encode", key)
                self.assertNotEqual(encoded, sample)
                self.assertEqual(encoder.convert(codec, encoded, "decode", key), sample)

    def test_xor_roundtrip_char_and_numeric_key(self):
        self.assertEqual(encoder.convert("xor", encoder.convert("xor", "FUZZ", "encode", "K"),
                                         "decode", "K"), "FUZZ")
        self.assertEqual(encoder.convert("xor", encoder.convert("xor", "FUZZ", "encode", "0x41"),
                                         "decode", "A"), "FUZZ")

    def test_form_codec_handles_plus_as_space(self):
        self.assertEqual(encoder.convert("form", "a+b", "decode"), "a b")
        self.assertIn("+", encoder.convert("form", "a b", "encode"))

    def test_list_codecs_covers_registry(self):
        ids = {c["id"] for c in encoder.list_codecs()}
        self.assertEqual(ids, set(encoder._CODEC_ORDER))
        jwt = next(c for c in encoder.list_codecs() if c["id"] == "jwt")
        self.assertTrue(jwt["decode_only"])


class InvalidInputTests(unittest.TestCase):
    def test_bad_payloads_raise(self):
        with self.assertRaises(ValueError):
            encoder.base64_decode("!!!not-base64!!!")
        with self.assertRaises(ValueError):
            encoder.hex_decode("zz")
        with self.assertRaises(ValueError):
            encoder.hex_decode("abc")
        with self.assertRaises(ValueError):
            encoder.jwt_decode("only.two")
        with self.assertRaises(ValueError):
            encoder.convert("nope", "x", "encode")
        with self.assertRaises(ValueError):
            encoder.convert("jwt", "a.b.c", "encode")
        with self.assertRaises(ValueError):
            encoder.convert("xor", "deadbeef", "decode", None)
        with self.assertRaises(ValueError):
            encoder.convert("base64", "x" * (encoder.MAX_INPUT_CHARS + 1), "encode")

    def test_gzip_decode_rejects_expansion_beyond_cap(self):
        encoded = base64.b64encode(gzip.compress(
            b"A" * (encoder.MAX_INPUT_CHARS + 1))).decode("ascii")
        with self.assertRaisesRegex(ValueError, "input cap"):
            encoder.gzip_b64_decode(encoded)

    def test_jwt_decode_real_shape(self):
        header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(b'{"sub":"123"}').rstrip(b"=").decode()
        out = encoder.jwt_decode(f"{header}.{payload}.c2ln")
        self.assertEqual(out["header"]["alg"], "HS256")
        self.assertEqual(out["payload"]["sub"], "123")
        self.assertTrue(out["signature_present"])

    def test_checks_helpers_share_implementation(self):
        header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
        self.assertEqual(checks._b64url_json(header), {"alg": "HS256"})
        self.assertIsNone(checks._b64url_json("!!!"))
        obj = {"alg": "none"}
        self.assertEqual(checks._b64url_json(checks._b64url(obj)), obj)


class ScanReuseTests(unittest.TestCase):
    AWS = "AKIAQWERTYUIOPASDFGH"
    TOKEN = "ghp_qwertyuiopasdfghjklz"

    def test_url_encoded_secret_still_detected(self):
        blob = f"var k='{urllib.parse.quote(self.AWS, safe='')}';"
        labels = {s.label for s in _jsparse.extract_secrets(blob)}
        self.assertIn("aws_access_key", labels)

    def test_base64_blob_secret_still_detected(self):
        blob = "data=" + base64.b64encode(self.TOKEN.encode()).decode()
        labels = {s.label for s in _jsparse.extract_secrets(blob)}
        self.assertIn("github_token", labels)

    def test_hex_embedded_secret_still_detected(self):
        blob = 'const k="' + self.AWS.encode().hex() + '";'
        labels = {s.label for s in _jsparse.extract_secrets(blob)}
        self.assertIn("aws_access_key", labels)

    def test_binary_garbage_never_crashes_nor_matches(self):
        blob = "data=" + base64.b64encode(bytes(range(256)) * 4).decode() + " end"
        self.assertEqual(_jsparse.extract_secrets(blob), [])

    def test_plain_and_encoded_same_secret_yield_one(self):
        blob = f"{self.TOKEN} {urllib.parse.quote(self.TOKEN, safe='')}"
        found = [s for s in _jsparse.extract_secrets(blob) if s.label == "github_token"]
        self.assertEqual(len(found), 1)

    def test_decoded_variants_bounded_and_total(self):
        variants = encoder.decoded_variants("hello%20world")
        self.assertIn("hello world", variants)
        self.assertLessEqual(len(variants), encoder.MAX_VARIANTS)
        self.assertEqual(encoder.decoded_variants("!!! [[[ ")[0], "!!! [[[ ")


class WebTests(unittest.TestCase):
    def setUp(self):
        from app import web
        from fastapi.testclient import TestClient
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50001))

    def test_form_roundtrip(self):
        self.assertIn("Encoder", self.client.get("/tools/encoder").text)
        response = self.client.post("/tools/encoder",
                                    data={"codec": "base64", "direction": "encode",
                                          "text": "FUZZ", "key": ""})
        self.assertEqual(response.status_code, 200)
        self.assertIn("RlVaWg==", response.text)
        back = self.client.post("/tools/encoder",
                                data={"codec": "base64", "direction": "decode",
                                      "text": "RlVaWg==", "key": ""})
        self.assertIn("FUZZ", back.text)

    def test_form_error_is_shown_not_500(self):
        response = self.client.post("/tools/encoder",
                                    data={"codec": "base64", "direction": "decode",
                                          "text": "!!!", "key": ""})
        self.assertEqual(response.status_code, 200)
        self.assertIn("not valid base64", response.text)

    def test_api_ok_and_400(self):
        ok = self.client.post("/api/encode", json={"codec": "hex", "direction": "encode",
                                                   "text": "hi"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["result"], "6869")
        bad = self.client.post("/api/encode", json={"codec": "nope", "direction": "encode",
                                                     "text": "hi"})
        self.assertEqual(bad.status_code, 400)


class CliTests(unittest.TestCase):
    def test_list_and_convert(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(encoder.main(["--list"]), 0)
        self.assertIn("base64", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(encoder.main(["--codec", "hex", "hi"]), 0)
        self.assertIn("6869", out.getvalue())

    def test_cli_bad_codec_exit_2(self):
        with patch("sys.stderr", io.StringIO()):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(encoder.main(["--codec", "nope", "hi"]), 2)


if __name__ == "__main__":
    unittest.main()
