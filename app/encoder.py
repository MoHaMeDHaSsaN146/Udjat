"""Encoder/decoder toolbox: manual payload work plus decode layers reused by scans.

Two consumers, one implementation (stdlib only, no network, no binaries):

1. Operator UI/CLI: ``GET /tools/encoder`` and ``python -m app.encoder`` for
   everyday encode/decode work (URL, HTML, base64, hex, JWT inspection ...).
2. Scan-time decoding: :func:`decoded_variants` feeds
   ``app/collectors/_jsparse.py`` so secrets hidden behind one or two
   encoding layers (URL-encoding, HTML entities, base64 blobs) are still
   detected as ``js_secret`` findings; :func:`jwt_decode` backs the JWT
   check helpers in ``app/checks.py`` instead of ad-hoc base64 code.

Safety notes (Hard Rules apply by design, not by convention):

- Pure local transforms only. Nothing here sends a request, touches scope,
  or executes the decoded text — decoding is inspection, not execution.
- ``jwt`` is decode/inspect-only on purpose: this toolbox never mints
  tokens or strips signatures. Building an ``alg=none`` probe stays inside
  the approved ``checks.py`` flow with scope + audit, not here.
- Callers must not log full payload values (they may contain engagement
  secrets); log codec names and lengths only.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import codecs
import gzip
import html
import json
import re
import sys
import urllib.parse
import zlib

MAX_INPUT_CHARS = 200_000
MAX_VARIANTS = 8

_CODEC_ORDER = (
    "url", "form", "double_url", "html", "base64", "base64url",
    "hex", "rot13", "unicode", "utf16le_b64", "gzip_b64", "xor", "jwt",
)


def _check_size(text: str) -> str:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(
            f"input is {len(text)} chars (cap {MAX_INPUT_CHARS}) — "
            "split it and convert the parts separately")
    return text


def _parse_key(key: str | None) -> int:
    if key is None or not str(key).strip():
        raise ValueError("xor needs a key: one character or a byte 0-255")
    raw = str(key).strip()
    if len(raw) == 1:
        return ord(raw) & 0xFF
    try:
        number = int(raw, 0)
    except ValueError:
        raise ValueError("xor key must be one character or a byte 0-255")
    if not 0 <= number <= 255:
        raise ValueError("xor key must be one character or a byte 0-255")
    return number


def url_encode(text: str) -> str:
    return urllib.parse.quote(_check_size(text), safe="")


def url_decode(text: str) -> str:
    return urllib.parse.unquote(_check_size(text))


def form_encode(text: str) -> str:
    return urllib.parse.quote_plus(_check_size(text))


def form_decode(text: str) -> str:
    return urllib.parse.unquote_plus(_check_size(text))


def double_url_encode(text: str) -> str:
    return url_encode(url_encode(text))


def double_url_decode(text: str) -> str:
    return url_decode(url_decode(text))


def html_encode(text: str) -> str:
    return html.escape(_check_size(text), quote=True)


def html_decode(text: str) -> str:
    return html.unescape(_check_size(text))


def base64_encode(text: str) -> str:
    return base64.b64encode(_check_size(text).encode("utf-8")).decode("ascii")


def base64_decode(text: str) -> str:
    raw = "".join(_check_size(text).split())
    try:
        return base64.b64decode(raw, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"not valid base64: {exc}")


def base64url_encode(text: str) -> str:
    return base64.urlsafe_b64encode(_check_size(text).encode("utf-8")).decode().rstrip("=")


def base64url_decode(text: str) -> str:
    raw = "".join(_check_size(text).split())
    try:
        padded = raw + "=" * (-len(raw) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"not valid base64url: {exc}")


def hex_encode(text: str) -> str:
    return _check_size(text).encode("utf-8").hex()


def hex_decode(text: str) -> str:
    raw = "".join(_check_size(text).split()).removeprefix("0x")
    if not raw or len(raw) % 2:
        raise ValueError("not valid hex: odd length")
    try:
        return bytes.fromhex(raw).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"not valid hex: {exc}")


def rot13_encode(text: str) -> str:
    return codecs.encode(_check_size(text), "rot_13")


rot13_decode = rot13_encode


_UNICODE_ESCAPE_RE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})")


def unicode_encode(text: str) -> str:
    out: list[str] = []
    for char in _check_size(text):
        if char == "\\":
            out.append("\\\\")
        elif ord(char) > 127:
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    return "".join(out)


def unicode_decode(text: str) -> str:
    text = _check_size(text)
    if "\\" not in text:
        return text

    def _one(match: re.Match) -> str:
        token = match.group(0)
        try:
            return chr(int(token[2:], 16))
        except ValueError:
            return token

    return _UNICODE_ESCAPE_RE.sub(_one, text)


def utf16le_b64_encode(text: str) -> str:
    """PowerShell ``-EncodedCommand`` style: UTF-16LE bytes, then base64."""
    return base64.b64encode(_check_size(text).encode("utf-16-le")).decode("ascii")


def utf16le_b64_decode(text: str) -> str:
    raw = "".join(_check_size(text).split())
    try:
        return base64.b64decode(raw, validate=True).decode("utf-16-le")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"not valid utf16le-base64: {exc}")


def gzip_b64_encode(text: str) -> str:
    return base64.b64encode(gzip.compress(_check_size(text).encode("utf-8"))).decode("ascii")


def gzip_b64_decode(text: str) -> str:
    raw = "".join(_check_size(text).split())
    try:
        compressed = base64.b64decode(raw, validate=True)
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = decoder.decompress(compressed, MAX_INPUT_CHARS + 1)
    except (binascii.Error, zlib.error, ValueError, EOFError, OSError) as exc:
        raise ValueError(f"not valid gzip-base64: {exc}")
    if len(data) > MAX_INPUT_CHARS or decoder.unconsumed_tail:
        raise ValueError("decompressed output exceeds the input cap — refusing")
    try:
        data += decoder.flush(MAX_INPUT_CHARS + 1 - len(data))
    except zlib.error as exc:
        raise ValueError(f"not valid gzip-base64: {exc}")
    if len(data) > MAX_INPUT_CHARS:
        raise ValueError("decompressed output exceeds the input cap — refusing")
    if not decoder.eof or decoder.unused_data:
        raise ValueError("not a complete, single gzip stream")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"not valid gzip-base64: {exc}")


def xor_encode(text: str, key: str | None = None) -> str:
    number = _parse_key(key)
    return bytes(b ^ number for b in _check_size(text).encode("utf-8")).hex()


def xor_decode(text: str, key: str | None = None) -> str:
    number = _parse_key(key)
    raw = "".join(_check_size(text).split())
    try:
        data = bytes(b ^ number for b in bytes.fromhex(raw))
        return data.decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"not valid xor-hex for this key: {exc}")


def jwt_decode(token: str) -> dict:
    """Inspect a JWT header/payload without verifying anything.

    Decode-only by design: returns the JSON header and payload plus whether
    a signature segment is present. Never mints tokens.
    """
    token = _check_size(token).strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("JWT must look like header.payload.signature")
    try:
        header = json.loads(base64url_decode(parts[0]))
        payload = json.loads(base64url_decode(parts[1]))
    except ValueError as exc:
        raise ValueError(f"JWT body is not decodable JSON: {exc}")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects")
    return {"header": header, "payload": payload,
            "algorithm": header.get("alg"), "signature_present": bool(parts[2])}


def b64url_json(segment: str) -> dict | None:
    """Lenient base64url-JSON reader for check helpers; None when undecodable."""
    try:
        data = json.loads(base64url_decode(segment))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def b64url_object(obj: dict) -> str:
    return base64url_encode(json.dumps(obj, separators=(",", ":")))


_EMBEDDED_B64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_EMBEDDED_B64URL_RE = re.compile(r"[A-Za-z0-9_-]{24,}={0,2}")
_EMBEDDED_HEX_RE = re.compile(r"(?:0x)?[0-9a-fA-F]{32,}")


def _is_textual(decoded: str) -> bool:
    """Keep decodes that look like text; binary garbage cannot hold a secret match."""
    if not decoded.strip():
        return False
    sample = decoded[:2000]
    bad = sum(1 for c in sample if ord(c) < 32 and c not in "\n\r\t")
    return bad <= len(sample) // 10


def embedded_decodes(text: str, limit: int = 20) -> list[str]:
    """Decode base64/hex-looking substrings embedded in a larger body.

    Whole-body :func:`decoded_variants` cannot help when only one quoted
    blob in a JS file is encoded (``var k="Z2hw..."``) — the surrounding
    code makes the full text undecodable. This scans for candidate blobs
    and decodes each one individually, bounded so a huge page cannot
    explode into thousands of attempts. Never raises on bad input.
    """
    text = (text or "")
    if len(text) > MAX_INPUT_CHARS:
        text = text[:MAX_INPUT_CHARS]
    out: list[str] = []
    seen: set[str] = set()
    try:
        for match in _EMBEDDED_B64_RE.finditer(text):
            if len(out) >= limit:
                break
            try:
                decoded = base64_decode(match.group(0))
            except ValueError:
                continue
            if decoded and decoded not in seen and len(decoded) <= 50_000 and _is_textual(decoded):
                seen.add(decoded)
                out.append(decoded)
        for match in _EMBEDDED_B64URL_RE.finditer(text):
            if len(out) >= limit:
                break
            candidate = match.group(0)
            if candidate in seen:
                continue
            try:
                decoded = base64url_decode(candidate)
            except ValueError:
                continue
            if decoded and decoded not in seen and len(decoded) <= 50_000 and _is_textual(decoded):
                seen.add(decoded)
                out.append(decoded)
        for match in _EMBEDDED_HEX_RE.finditer(text):
            if len(out) >= limit:
                break
            try:
                decoded = hex_decode(match.group(0))
            except ValueError:
                continue
            if decoded and decoded not in seen and len(decoded) <= 50_000 and _is_textual(decoded):
                seen.add(decoded)
                out.append(decoded)
    except (ValueError, UnicodeError):
        pass
    return out


def decoded_variants(text: str) -> list[str]:
    """Decode layers an operator (or attacker) may have stacked, bounded.

    Tries URL/form/HTML/unicode/base64/base64url/hex/utf16le decodes, up to
    two layers deep, deduplicated and capped at ``MAX_VARIANTS``. Used by
    the JS secret scan so one encoding layer does not hide a finding.
    Never raises on undecodable input — it simply yields fewer variants.
    """
    text = (text or "")
    if len(text) > MAX_INPUT_CHARS:
        text = text[:MAX_INPUT_CHARS]
    seen = {text}
    variants = [text]
    decoders = (url_decode, form_decode, html_decode, unicode_decode,
                base64_decode, base64url_decode, hex_decode, utf16le_b64_decode)
    for _ in range(2):
        grown = False
        for current in list(variants):
            if len(current) > MAX_INPUT_CHARS or len(current) < 4:
                continue
            for decode in decoders:
                try:
                    nxt = decode(current)
                except ValueError:
                    continue
                if nxt and nxt not in seen and len(nxt) <= MAX_INPUT_CHARS:
                    seen.add(nxt)
                    variants.append(nxt)
                    grown = True
                    if len(variants) >= MAX_VARIANTS:
                        return variants
        if not grown:
            break
    return variants


def list_codecs() -> list[dict]:
    return [
        {"id": "url", "label": "URL percent-encoding", "needs_key": False, "decode_only": False},
        {"id": "form", "label": "Form encoding (+ for space)", "needs_key": False, "decode_only": False},
        {"id": "double_url", "label": "Double URL-encoding", "needs_key": False, "decode_only": False},
        {"id": "html", "label": "HTML entities", "needs_key": False, "decode_only": False},
        {"id": "base64", "label": "Base64", "needs_key": False, "decode_only": False},
        {"id": "base64url", "label": "Base64url (JWT style)", "needs_key": False, "decode_only": False},
        {"id": "hex", "label": "Hex", "needs_key": False, "decode_only": False},
        {"id": "rot13", "label": "ROT13", "needs_key": False, "decode_only": False},
        {"id": "unicode", "label": "Unicode escapes (\\uXXXX)", "needs_key": False, "decode_only": False},
        {"id": "utf16le_b64", "label": "UTF-16LE + base64 (PowerShell -EncodedCommand)", "needs_key": False, "decode_only": False},
        {"id": "gzip_b64", "label": "gzip + base64", "needs_key": False, "decode_only": False},
        {"id": "xor", "label": "Single-byte XOR (hex output)", "needs_key": True, "decode_only": False},
        {"id": "jwt", "label": "JWT header/payload inspector", "needs_key": False, "decode_only": True},
    ]


_ENCODE_FNS = {
    "url": url_encode, "form": form_encode, "double_url": double_url_encode,
    "html": html_encode, "base64": base64_encode, "base64url": base64url_encode,
    "hex": hex_encode, "rot13": rot13_encode, "unicode": unicode_encode,
    "utf16le_b64": utf16le_b64_encode, "gzip_b64": gzip_b64_encode, "xor": xor_encode,
}
_DECODE_FNS = {
    "url": url_decode, "form": form_decode, "double_url": double_url_decode,
    "html": html_decode, "base64": base64_decode, "base64url": base64url_decode,
    "hex": hex_decode, "rot13": rot13_decode, "unicode": unicode_decode,
    "utf16le_b64": utf16le_b64_decode, "gzip_b64": gzip_b64_decode, "xor": xor_decode,
}


def convert(codec: str, text: str, direction: str = "encode", key: str | None = None) -> str:
    """One dispatch for UI/CLI/API; raises ValueError on bad codec or input."""
    codec = (codec or "").strip().lower()
    if codec == "jwt":
        if direction != "decode":
            raise ValueError("jwt is decode/inspect-only — paste a token to decode it")
        return json.dumps(jwt_decode(text), indent=2, ensure_ascii=False)
    table = _DECODE_FNS if direction == "decode" else _ENCODE_FNS
    if direction not in ("encode", "decode"):
        raise ValueError("direction must be 'encode' or 'decode'")
    try:
        func = table[codec]
    except KeyError:
        raise ValueError(f"unknown codec {codec!r} (see --list)")
    if codec == "xor":
        return func(text, key)
    if key:
        raise ValueError("this codec takes no key")
    return func(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m app.encoder",
        description="Local encode/decode toolbox (no network, no scan).")
    parser.add_argument("--list", action="store_true", help="list codecs and exit")
    parser.add_argument("--codec", default="base64", help="one of the --list ids")
    parser.add_argument("--decode", action="store_true", help="decode (default: encode)")
    parser.add_argument("--key", default=None, help="xor key: one char or byte 0-255")
    parser.add_argument("text", nargs="?", help="input text (else read stdin)")
    args = parser.parse_args(argv)
    if args.list:
        for item in list_codecs():
            print(f"{item['id']:12} {item['label']}"
                  + (" [decode-only]" if item["decode_only"] else "")
                  + (" [needs key]" if item["needs_key"] else ""))
        return 0
    text = args.text
    if text is None:
        text = sys.stdin.read()
    try:
        print(convert(args.codec, text, "decode" if args.decode else "encode", args.key))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
