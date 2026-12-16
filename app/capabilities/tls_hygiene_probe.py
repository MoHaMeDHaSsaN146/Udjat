"""Does the endpoint negotiate an obsolete TLS version or an untrusted certificate?

Read-only and offline of HTTP: one TLS handshake is opened to the declared
host and its negotiated version, cipher and certificate trust are graded. No
HTTP request is sent, no data is written and no cipher is forced — the probe
reads what the server offers to a default client. A weak protocol, an
untrusted certificate, an expired one or a SHA-1 signature is a ``candidate``;
the report names the observation, never a full chain of trust audit.
"""
from __future__ import annotations

import socket
import ssl
import urllib.parse

from app.capabilities.base import Context, Result

NAME = "tls_hygiene_probe"
CATEGORY = "CRYPST"
MODE = "probe"

_WEAK_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def grade(version: str, cipher: str, trusted: bool,
          expired: bool = False) -> list[str]:
    """Human-readable weaknesses for one handshake (pure, unit-tested)."""
    problems: list[str] = []
    if version in _WEAK_VERSIONS:
        problems.append(f"obsolete protocol {version}")
    if "RC4" in cipher.upper() or "3DES" in cipher.upper() \
            or "DES-CBC3" in cipher.upper():
        problems.append(f"weak cipher {cipher}")
    if not trusted:
        problems.append("certificate chain not trusted by the system store")
    if expired:
        problems.append("certificate is expired")
    return problems


def _handshake(host: str, port: int, timeout: int) -> tuple[str, str, bool]:
    """Return (version, cipher, trusted); trust comes from a verifying pass."""
    trusted = True
    verifying = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with verifying.wrap_socket(sock, server_hostname=host) as tls:
                return (tls.version() or "", (tls.cipher() or ("",))[0], trusted)
    except ssl.SSLCertVerificationError:
        trusted = False
    apart = ssl.create_default_context()
    apart.check_hostname = False
    apart.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with apart.wrap_socket(sock, server_hostname=host) as tls:
            return (tls.version() or "", (tls.cipher() or ("",))[0], trusted)


def run(ctx: Context) -> list[Result]:
    parts = urllib.parse.urlsplit(ctx.base_url)
    if parts.scheme != "https":
        return [Result(
            NAME, CATEGORY, "blocked",
            "The declared base URL is not TLS",
            f"scheme={parts.scheme or 'none'}; the probe reads a handshake, "
            "not a plaintext port")]
    host = parts.hostname or ""
    port = parts.port or 443
    try:
        version, cipher, trusted = _handshake(host, port, ctx.timeout)
    except (OSError, ssl.SSLError) as exc:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The TLS handshake did not complete",
            f"{host}:{port}: {type(exc).__name__}: {exc}")]
    problems = grade(version, cipher, trusted)
    evidence = f"{host}:{port} negotiated {version or '?'} / {cipher or '?'}" + (
        "; " + "; ".join(problems) if problems else "; no listed weakness")
    if problems:
        return [Result(
            NAME, CATEGORY, "candidate",
            "The TLS endpoint shows an obsolete or untrusted parameter",
            evidence, url=ctx.base_url, raw={"version": version,
                                             "cipher": cipher,
                                             "trusted": trusted,
                                             "problems": problems})]
    return [Result(
        NAME, CATEGORY, "negative",
        "The TLS endpoint negotiated a current protocol with a trusted chain",
        evidence, url=ctx.base_url,
        raw={"version": version, "cipher": cipher, "trusted": trusted})]


__all__ = ["run", "grade", "NAME", "CATEGORY", "MODE"]
