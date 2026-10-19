# Mistake: substring hosts and any differential read as proof

**Symptom.** The operator sees `example.org.evil.test` and calls it an open
redirect, or sees any tilde/traversal response differ from the baseline and
calls it a finding.

**Code anchor.** `app/checks.py:check_open_redirect` accepts only a
`Location` host equal to `example.org` or a subdomain, and never follows the
redirect. `app/checks.py:check_oauth_redirect` parses the `Location` host and
query keys instead of substring-matching (the old `"udjat" in loc` test
self-hit on targets whose name contains 'udjat'). `app/checks.py:check_iis_shortname`
returns inconclusive for any differential because custom 404 pages cause
false positives and asks for a double confirmation.
`app/checks.py:check_lfi_traversal_probe` reports any delta as inconclusive
and says no file content was requested.

**Correct reading.** Compare parsed hostnames, not substrings. A differential
is a *signal*: reproduce it twice, rule out custom error pages and generic
URL echoes, and only then treat it as evidence. Off-origin evidence is not
this finding, and following it leaves scope.

**Drill question.** Did you compare a parsed hostname, or did the string
merely contain the canary?

**Related pack card:** `open-redirect-probe`, `oauth-redirect-uri-check`,
`iis-shortname-enum`, `lfi-traversal-probe`.
