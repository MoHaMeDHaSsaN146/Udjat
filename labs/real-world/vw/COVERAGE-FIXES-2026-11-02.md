# Coverage gaps closed — 2026-11-02 (second round)

## POST forms are inventory now

`form_probe._forms()` dropped every form whose method was not GET, so a page
that posts to its own route existed only as prose. Fixed in two places:

* `form_probe` keeps GET and POST forms, records the method in the finding and
  still probes reflection only for GET (a marker in a POST action's query
  string tests a request the form never makes);
* `endpoint_capture` registers same-origin POST form actions found in a
  captured page as endpoints with `method=POST` plus a `form_endpoint`
  finding, so the route appears in the inventory without anything being
  submitted.

Measured on scan 15 (demo.testfire.net): `post /doLogin`,
`post /sendFeedback` and `get /search.jsp?query` are registered. Execution is
unchanged: a POST test still needs the operator's `post_allow` entry and the
normal approval gate.

## Labeled PII detection

`crawl_modes.detect_pii()` requires a label word (account/acct/SSN/social
security/card/PAN/routing/IBAN) next to the value, dash-separated SSNs and a
Luhn check for cards, then stores `{kind, label, masked}` only — the last four
digits survive, the rest is stars. A bare 16-digit order id cannot match.
`endpoint_capture` writes one `pii_exposure` finding per affected endpoint and
mode (anonymous/authenticated), never a suggestion, because the session
received the data first-hand.

Measured on scan 15: 0 findings, because no authenticated bank page was
captured (see below). The detector runs on every capture in both modes, so it
is exercised as soon as an authenticated page is reached.

## Open redirect: value shape, not just names

`_bridge_redirect_params` only matched a fixed name list
(`next|url|return|continue|redirect`). It now also walks the discovered
inventory and queues `open-redirect-probe` for any parameter whose own value is
a full URL (`http://`, `https://`, `//host`). Bare site-relative paths are
deliberately excluded: every page link would otherwise become a suggestion.

Measured on scan 15: 14 `open-redirect-probe` mentions (7 suggestions), the
same set as before — `/disclaimer.htm?url=` is still the only URL-valued
parameter this target exposes.

## Still open: authenticated capture of /bank/*

The endpoint row for `/bank/main.jsp` reads `not compared` with no inputs, and
no `/bank/*` page yields a form: the capture is still observing the anonymous
login redirect, so `/bank/showTransactions` never reaches the inventory and the
PII detector has no bank page to read. That single fault blocks the POST-form
and PII items on this target; the code paths above are generic and already
cover any page that is reached with a live session.

Scan 15 itself completed `partial` with 8670 findings, 882 endpoints and 69
suggestions, heartbeat alive throughout — no bus error, no lost rows.
