# Classification decisions for technique packs

AGENTS.md §"Check classification and independent review" makes the category the
criterion: a check whose category is `AUTHN` is **critical**, and critical checks
are never executed by an agent. Two packs sit close enough to that line that the
reason for their category is written down here, so a later reviewer does not
have to reopen the question or guess.

## JWT key-source inspection — `CONFIG`, not `AUTHN` (operator, 2026-11-24)

**What the check does:** reads the claims of a JWT the scan already captured
(`app/capabilities/jwt_claims_probe.py`), base64-decodes the header only, and
reports the *shape of the key source*: a `jku` URL, an embedded `jwk`, a `kid`
that contains path characters, or `alg: none`. It sends no request of its own.

**What it never does:** it does not forge a token, does not change `alg`, does
not re-sign anything, does not replay a modified token, and does not attempt a
login. There is no authentication attempt to rate-limit or lock out, and no
attacker-chosen token ever reaches the server.

**Why that is `CONFIG` and not `AUTHN`:** the `AUTHN`-is-critical rule exists to
stop an agent from mounting credential or session attacks — spraying, replay,
forged assertions — where a single wrong step locks an account or forges access.
This check only inspects data the server handed out on a normal page load, in the
same class as reading a cookie's attributes (`cookie_prefix_probe`) or a CSP
policy (`csp_nonce_reuse_probe`). The weakness it reports is a key-resolution
configuration error, so the category follows the weakness, not the token.

**Conditions that would move it back to critical:** if the check ever signs,
re-signs, or presents a modified token; if it fetches a `jku`/`jwk` URL; or if it
submits a token to an endpoint to see whether it is accepted. Any of those makes
it an authentication attempt and it returns to dossier-only.

> **Note (2026-11-24):** a second capability, `jwt_key_source_probe`, was
> written for the same shape in round 2 and then removed — it duplicated the
> older `jwt_claims_probe` and sent a redundant request. The surviving probe is
> the offline one named above; the classification reasoning below is unchanged.

## Host header echo — `CONFIG`, `candidate` only

An echo proves the application uses the requester's host as its own. Proving
delivery of a reset mail needs a mailbox the agent must not touch, so the check
stops at the echo and the playbook says so.

## Cookie prefix rules — `CONFIG`

Reads attribute names from `Set-Cookie`; the value is never printed. A prefix
that is absent entirely is a design note, not a finding, and the check says that
in its negative result.

## What stays a dossier on purpose

- Anything whose verdict needs a victim's browser (XS-Leak, clickjacking chains,
  CSS exfiltration).
- Anything that changes account or session state (reset flows, role changes,
  CSRF submission).
- Anything that makes the target fetch an address the operator did not choose
  (ESI evaluation, SSRF payloads): the scanner reports the surface and the
  operator sends the tag.
