"""Independent verification of the three 'engine gap' claims.

Run:  PYTHONPATH=D:/Udjat python labs/cybergym-broad/verify_engine_gaps.py

This script does NOT read results*.md. It builds the smallest possible finding
dict for each claim, calls the real engine functions, and prints what comes
back. Every printed token set is raw engine output, not a restatement.
"""
from __future__ import annotations

import json
import sys

from app.playbook_engine import (
    NON_HTML_FORMATS, _format_evidence_allowed, _response_tokens,
    detect_body_formats, structural_tokens,
)


def _finding(entry: dict) -> dict:
    return {"raw_json": json.dumps({"response": {"anon": entry}})}


def claim_1() -> None:
    print("=" * 72)
    print("CLAIM 1: header-name promotion is documented but never implemented")
    print("=" * 72)
    # A response whose ONLY non-weak header is a custom one. If promotion is
    # implemented, hdr:x-backend-cluster must appear.
    entry = {
        "status": 401,
        "content_type": "text/plain",
        "headers": {"WWW-Authenticate": 'Basic realm="lab"',
                    "X-Backend-Cluster": "prod-eu-1",
                    "Content-Type": "text/plain",
                    "Server": "Apache/2.4.49"},
    }
    tokens = _response_tokens(_finding(entry))
    print(f"  entry headers : {sorted(entry['headers'])}")
    print(f"  tokens        : {sorted(tokens)}")
    promoted = [t for t in tokens if t.startswith("hdr:")]
    print(f"  hdr:* tokens  : {promoted}")
    print(f"  VERDICT       : {'IMPLEMENTED' if promoted else 'NOT IMPLEMENTED'}"
          f"  (hdr tokens present: {bool(promoted)})")
    print()

    # Same response with ONLY weak headers -- reproduces the observation that
    # was read as 'never implemented'.
    weak_only = {
        "status": 401,
        "content_type": "text/html",
        "headers": {"WWW-Authenticate": 'Basic realm="lab"',
                    "Content-Type": "text/html", "Server": "Apache"},
    }
    tokens = _response_tokens(_finding(weak_only))
    print("  weak-headers-only entry -> tokens:", sorted(tokens))
    print("  ^ every header here is on _WEAK_RESPONSE_HEADERS, which is why a")
    print("    401 yields status tokens only. That is a policy choice, not a")
    print("    missing code path.")
    print()


def claim_2() -> None:
    print("=" * 72)
    print("CLAIM 2: a bare Server header is untokenizable")
    print("=" * 72)
    samples = ["Server: Apache/2.4.49 (Unix)",
               "server: nginx/1.18.0",
               "X-Powered-By: PHP/7.4.3",
               "server: Apache"]
    for text in samples:
        print(f"  structural_tokens({text!r})")
        print(f"    -> {structural_tokens(text)}")
    # And through the response path, with a non-weak neighbour as a control.
    entry = {"status": 200, "content_type": "text/html",
             "headers": {"Server": "Apache/2.4.49", "X-Generator": "drupal"}}
    tokens = _response_tokens(_finding(entry))
    print(f"  response with Server + X-Generator -> {sorted(tokens)}")
    print("  NOTE: status 200 is not promoted (tautology rule), so the only")
    print("  thing that could appear is the header. X-Generator appears;")
    print("  Server does not.")
    print()


def claim_3() -> None:
    print("=" * 72)
    print("CLAIM 3: oauth-implicit is excluded by its own content-type guard")
    print("=" * 72)
    print(f"  'oauth-implicit' in NON_HTML_FORMATS: "
          f"{'oauth-implicit' in NON_HTML_FORMATS}")
    # The real response the lab serves: an HTML shim carrying an implicit-flow
    # token in a script block.
    body = (
        "<!doctype html><html><head><title>Login complete</title></head>"
        "<body><h1>Signing you in</h1>"
        "<script>window.location.hash = "
        "'#access_token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.&"
        "token_type=bearer&expires_in=3600';</script></body></html>"
    )
    formats = detect_body_formats(body)
    print(f"  detect_body_formats(html_shim, 'text/html') -> {formats}")
    for name in formats:
        allowed = _format_evidence_allowed(name, "text/html", {})
        print(f"    {name:<24} allowed={allowed}")
    tokens = _response_tokens(_finding(
        {"status": 200, "content_type": "text/html", "formats": formats,
         "headers": {"Content-Type": "text/html"}}))
    print(f"  resulting body:* tokens -> "
          f"{[t for t in sorted(tokens) if t.startswith('body:')]}")
    print()


if __name__ == "__main__":
    claim_1()
    claim_2()
    claim_3()
    sys.exit(0)
