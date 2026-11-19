# crAPI capability layer — 2026-11-19

The 13 confirmed challenges were rebuilt as capability modules inside Udjat,
not as a driver outside it. `labs/crapi/tools/challenge_round.py` remains an
untracked prototype and is not used by the program.

## Split

- **General logic:** `app/capabilities/*.py`. No crAPI path, field name or id
  appears in these files. Each module is a pure function over a `Context`
  (transport, owner/peer headers, profile, request budget).
- **Lab-specific half:** `labs/crapi/capabilities.json`. Routes, JSON field
  names, object ids, the product price and the SSRF form extras live here.
- **Runner:** `app/collectors/capabilities.py`, registered in `app/scan.py` as
  `capabilities`. It loads the host-matched lab profile, binds the owner and
  peer sessions from `sessions.json`, feeds the endpoint inventory and stored
  object ids, and records only `confirmed`/`candidate` verdicts as findings.

## Safety gates

`capabilities` is off in a normal scan. It runs only when `UDJAT_CAPABILITIES`
is set:

| value | effect |
| --- | --- |
| `off` (default) | no module runs |
| `on` / `all` | every module |
| `name,name` | only those modules |

`UDJAT_CAPABILITY_STATE=allow` allows state-changing requests;
`UDJAT_CAPABILITY_CRITICAL=allow` allows AUTHN claims. They are independent.
Without them the gated modules return a dossier and send nothing.
`UDJAT_SSRF_CALLBACK` supplies the operator-controlled canary; without it the
SSRF module is blocked. `UDJAT_CAPABILITY_BASE_URL` overrides the profile
origin.

## Module map

| Challenge | Module | General technique | crAPI profile |
| --- | --- | --- | --- |
| 1 | `bola_object_read` | replay one path placeholder as owner and peer | `vehicle/{vehicle_id}/location` |
| 2 | `bola_query_read` | replay an id-named query parameter | `mechanic_report?report_id=1` |
| 3 | `otp_reset_flow` | one reset request; confirm only if the response itself discloses the code | `forget-password` |
| 4 | `excessive_data` | count PII field names in a peer object; values never stored | `mechanic_report?report_id=1` |
| 5 | `internal_property_read` | declared internal field, then heuristic candidates | `user/videos/{video_id}` |
| 7 | `admin_bfla` | OPTIONS reachability; DELETE only with explicit opt-in | `admin/videos/{video_id}` |
| 8 | `refund_without_return` | refund versus post-purchase balance, exactly one price | shop orders |
| 9 | `balance_inflation` | inflate client quantity, confirm a refund past a threshold | shop orders |
| 10 | `internal_property_update` | write one inert marker, confirm on read-back | `user/videos/{video_id}` |
| 11 | `ssrf_url_fetch` | callback canary returned by the target | `merchant/contact_mechanic` |
| 13 | `coupon_sqli` | benign versus one-quote response, DB error marker only | `shop/apply_coupon` |
| 14 | `unauth_object_read` | anonymous replay of the object inventory | inventory |
| 15 | `jwt_alg_none` | re-sign captured claims with `alg=none`, critical | `user/dashboard` |

Challenge 6 stays excluded (DoS). Challenge 12 was never automated (the DRF
coupon serializer rejects operator objects); 16–18 need an OpenAI key.

## Verification

- 13 module test files plus `tests/test_collector_capabilities.py` pass on
  Kali; each module test drives the real comparison logic against a local
  fixture with no network.
- Live probe-only run on `crapi2` (2026-11-19): `bola_query_read` and
  `excessive_data` returned `confirmed` 200s. The saved A/B bearer tokens had
  expired (`Invalid Token`), so `bola_object_read` and
  `internal_property_read` were blocked at 401; their logic is covered by the
  unit tests, not by a fresh live token.
- Because the A/B tokens were invalid, the two live 200s may also be anonymous
  exposure; `unauth_object_read` is the module that claims that class.

## Generalization gaps left explicit

- **Challenge 3:** the confirmed lab vector read the OTP from crAPI's
  anonymous `/mailhog/` proxy, not from the reset response. The general module
  only confirms OTP disclosure in the endpoint's own response. A mail-catcher
  adapter is not implemented, so the lab's exact vector stays documented and
  manual.
- **Challenge 13:** the confirmed lab proof was a stacked `DELETE` through the
  coupon parameter. The module deliberately detects only an error differential;
  it never stacks statements or mutates a coupon claim.
- **Challenge 7:** the destructive DELETE needs `confirm_delete` plus
  `UDJAT_CAPABILITY_STATE=allow`; the profile leaves `confirm_delete` false, so
  even an enabled run returns the manual steps and the pre-check only.
- **Challenges 8/9:** confirmation depends on the profile price matching the
  product catalog. A mismatch yields `candidate`, never a false `confirmed`.
