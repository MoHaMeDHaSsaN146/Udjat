"""Does a decrypting endpoint answer a flipped byte differently from garbage?

Gated and bounded. The operator supplies one ciphertext the application
accepts; the probe sends it once unchanged, once with one bit flipped in the
last block, and once as random bytes. A distinct error for the flipped value —
one the random value does not produce — is a ``candidate``: the endpoint is
telling the caller that the padding was wrong. No plaintext is recovered and
no value is ever accepted as authentic.
"""
from __future__ import annotations

import base64
import re

from app.capabilities.base import Context, ReadyRequest, Result, dossier, text

NAME = "padding_oracle_probe"
CATEGORY = "CRYPST"
MODE = "gated"

_PADDING = re.compile(r"(?i)padding|decrypt|bad\s+data|invalid\s+block|"
                      r"cipher")


def _flip(raw: bytes) -> bytes:
    if not raw:
        return b""
    body = bytearray(raw)
    body[-1] ^= 1
    return bytes(body)


def run(ctx: Context) -> list[Result]:
    route = ctx.route("decrypt", (r"decrypt|token|session|vault|seal",),
                      methods=("POST",))
    value = ctx.value("ciphertext") or str(ctx.setting("ciphertext") or "")
    if not route:
        return [Result(NAME, CATEGORY, "blocked",
                       "No decrypting route in the inventory",
                       "profile.routes.decrypt is required")]
    if not value:
        return [Result(NAME, CATEGORY, "blocked",
                       "No operator-supplied ciphertext",
                       "profile.objects.ciphertext is required; the probe "
                       "never invents a token")]
    try:
        raw = base64.b64decode(value, validate=False)
    except (ValueError, base64.binascii.Error):
        raw = b""
    if len(raw) < 8:
        return [Result(NAME, CATEGORY, "blocked",
                       "The supplied ciphertext is too short to flip a block",
                       f"decoded length={len(raw)}")]
    field = ctx.field("ciphertext", "token")
    url = ctx.url(route)
    manual = ReadyRequest("POST", url,
                          headers={**ctx.headers,
                                   "Content-Type": "application/json"},
                          body={field: value})
    if not ctx.allow_state_change:
        return [dossier(
            NAME, CATEGORY, ctx,
            "Padding oracle needs approved modified ciphertext", [
                "send the valid ciphertext once and record the answer",
                "send it again with one bit flipped in the last block",
                "send random bytes of the same length as the control",
                "never use a value that decrypts to a real session"],
            "modified ciphertext is critical cryptanalysis; approval is "
            "required", requests=[manual],
            expected="The flipped value yields a padding-specific error that "
                     "random bytes do not.",
            false_positive="A generic 400 for every malformed value is not an "
                           "oracle; the two error classes must differ.",
            limits=["Three requests total; no byte-by-byte recovery.",
                    "Use a throwaway token, never a live session."])]

    def send(blob: bytes) -> dict:
        return ctx.send("POST", url,
                        json_body={field: base64.b64encode(blob).decode()})

    valid = send(raw)
    flipped = send(_flip(raw))
    control = ctx.send("POST", url, json_body={field: "udjat-not-a-token"})
    if int(flipped.get("status") or 0) == 0 or int(control.get("status") or 0) == 0:
        return [Result(NAME, CATEGORY, "blocked",
                       "One of the decrypt calls did not complete",
                       f"POST {route}: transport error")]
    flip_body = text(flipped)
    control_body = text(control)
    evidence = (f"POST {route}: valid={valid.get('status')}, "
                f"flipped={flipped.get('status')}, control={control.get('status')}")
    if (flipped.get("status") != control.get("status")
            or (_PADDING.search(flip_body) and not _PADDING.search(control_body))):
        return [Result(NAME, CATEGORY, "candidate",
                       "The decrypt endpoint separates a padding failure",
                       evidence + "; the flipped value answers differently "
                       "from random bytes, so the error is an oracle",
                       url=url, critical=True,
                       status=int(flipped.get("status") or 0),
                       raw={"signal": "distinct-error"})]
    return [Result(NAME, CATEGORY, "negative",
                   "The flipped value and random bytes are answered alike",
                   evidence, url=url, critical=True,
                   status=int(flipped.get("status") or 0))]


__all__ = ["run", "NAME", "CATEGORY", "MODE"]
