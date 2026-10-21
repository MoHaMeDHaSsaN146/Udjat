# Browser and protocol boundaries

Revision pin: `b90ace3` (2026-10-19).

## PURPOSE

Teach the checks that read a protocol boundary rather than a page body:
redirects, CORS, cookies and headers, HTTP methods, JWT acceptance, GraphQL
schema exposure, and weak TLS. The skill is distinguishing a policy
observation from proof of privileged access.

Canonical cards, rendered from live YAML + `INPUT_SPECS`, are in
`../CURRICULUM_INDEX.md`.

## MEMBER PLAYBOOKS

| Playbook | Consent | Exam lane |
|---|---|---|
| `cors-live-probe` | layer 0 | live probe; policy only |
| `open-redirect-probe` | layer 0 | live probe; canary never contacted |
| `oauth-redirect-uri-check` | layer 0 | loopback-graded |
| `transport-hygiene-check` | layer 0 | live probe; one GET + hop |
| `cache-poisoning-probe` | layer 0 + confirm | CRITICAL: dossier only, agent must not run |
| `http-methods-xst` | layer 0 | loopback-graded |
| `jwt-alg-none-bypass` | layer 0 | declared external |
| `graphql-introspection-exposure` | layer 0 | loopback-graded |
| `heartbleed-weak-ssl` | layer 0 | live probe; TLS only |

### Card: `cors-live-probe`

- **Trigger / technique:** a live endpoint that sets CORS headers. Baseline
  plus canary/preflight/null-origin observations, four requests total.
- **Confirmed only when:** a 2xx reflects the exact canary or `null` origin
  **and** `Access-Control-Allow-Credentials: true`. Policy, not data access.
- **How it can lie:** `*`, a reflected origin without credentials, a login or
  WAF page, or failed probes treated as negative evidence.

### Card: `open-redirect-probe`

- **Trigger / technique:** a redirect-shaped parameter. Up to three GETs with
  `example.org` canaries; redirects are not followed.
- **Confirmed only when:** the `Location` host is exactly `example.org` or a
  subdomain. An off-origin host is evidence, not this finding.
- **How it can lie:** a canary echoed in HTML, a lookalike host, a WAF block,
  or treating the body as a redirect. See
  `_mistakes/host-and-path-lookalikes.md`.

### Card: `oauth-redirect-uri-check`

- **Trigger / technique:** a full authorize URL. Three variants: foreign
  domain, open-redirect path, subdomain trick.
- **Confirmed only when:** a variant's `Location` has a foreign/off-origin
  host, the `udjat-test` marker path, or a real `code` query key.
- **How it can lie:** substring matching on a target whose name contains
  `udjat`, a body that mentions `code=`, or a generic consent page.

### Card: `transport-hygiene-check`

- **Trigger / technique:** one page (plus at most one redirect hop). Cookie
  attribute presence, CSP oracle, HSTS presence.
- **Confirmed only when:** a cookie lacks HttpOnly (or Secure on HTTPS), or
  the CSP oracle finds no enforced policy. Missing HSTS alone is a note.
- **How it can lie:** login/access gate, a cookie set by another origin, or
  upgrading a report-only CSP to enforced by hand.

### Card: `cache-poisoning-probe`

- **Trigger / technique:** a live page behind a shared cache. Four GETs on
  unique `udjat_cache_probe` keys: throwaway baseline, forwarded-header
  canary, header-less replay, clean control key.
- **Critical:** it stores one cache entry that outlives the request. The
  agent delivers a dossier and does not execute; a human must tick the
  in-check confirmation checkbox.
- **Confirmed only when:** the reserved `.invalid` canary is reflected,
  replayed without the header on the same key, absent on the control key,
  and the replay carries an `X-Cache`/`CF-Cache-Status` HIT. Age or a
  public/s-maxage `Cache-Control` alone is not proof.
- **How it can lie:** reflection without replay, replay without a cache
  HIT (per-IP/in-process), a 304 with no body, a control key that also
  holds the canary, or a login/WAF page. See
  `_mistakes/reflection-is-not-execution.md` for the same reflection trap.

### Card: `http-methods-xst`

- **Trigger / technique:** zero-input; OPTIONS then TRACE against the host.
- **Confirmed only when:** TRACE is advertised/echoed, or PUT/DELETE are open.
- **How it can lie:** OPTIONS refused is inconclusive; a 200 without an echo
  is not XST; a generic WAF page answers every method alike.

### Card: `jwt-alg-none-bypass`

- **Trigger / technique:** a signed own-account JWT plus its endpoint.
  Anonymous, original, invalid-signature controls precede unsigned twins.
- **Confirmed only when:** an unsigned twin reproduces the exact original
  2xx body while both controls are denied.
- **How it can lie:** an endpoint that accepts any Bearer value, no distinct
  original baseline, or a redirect/rate-limit page read as acceptance.

### Card: `graphql-introspection-exposure`

- **Trigger / technique:** a confirmed endpoint; fixed schema query by POST
  then GET. No pagination follow-up.
- **Confirmed only when:** 200 JSON with `data.__schema.types` as a list.
- **How it can lie:** HTML, a disabled-schema error, a 401/403, or a
  schema-shaped body without `__schema`.

### Card: `heartbleed-weak-ssl`

- **Trigger / technique:** zero-input; TLS handshakes on every HTTPS port.
- **Confirmed only when:** a weak protocol or cipher actually negotiates.
- **How it can lie:** a failed handshake is not a safe port; an OpenSSL
  1.0.1 fingerprint is inconclusive, not Heartbleed; Heartbleed is never
  claimed from this card.

## PREREQUISITE PACKS

`oob-probes` first. That pack supplies the worked example pair and the
vocabulary for a reserved canary and for an inconclusive outcome.

## DRILLS

Loopback fixtures cover OAuth, GraphQL and HTTP methods through
`../training-lab/drills/ordered-drill.md`. CORS, JWT, TLS and transport
hygiene have no loopback fixture at this pin; use a lab you own and do not
improvise on a shared host.

## GATES x CONSENT

> Which gate you stand before, and what that gate accepts as authorization.

You stand before the suggestion filter and base approval of one match
(layer 0). None of these cards installs a second-confirmation flag or an
in-check checkbox at this pin. The environment can still refuse on scope or
budget; that refusal is not a verdict.

The gate accepts base approval for one bounded probe. It does not accept
"the header looked interesting" as authorization to pivot to another host or
to follow a redirect.

## EVIDENCE HABITS

- Record the URL and each request status; for redirects, the `Location` host.
- Record exact header values only for the judged header. Never cookies.
- Say "policy observation" for CORS and "weak TLS" for the TLS half. Do not
  upgrade either to data access or to Heartbleed.
- For JWT, record control results and unsigned-variant statuses, never tokens.

## DEBRIEF RUBRIC

1. Which control proved the baseline before the probe?
2. Which exact value (host, origin, method, JSON key) drove the verdict?
3. What would the same response look like on a healthy target?
4. Which outcome is inconclusive by design, and why not a pass?
5. What did you deliberately not do (follow, exploit, mutate)?
