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
| 2 | `bola_query_read` | replay an id-named query parameter | `mechanic_report?report_id=<id>` |
| 3 | `otp_reset_flow` | one reset request; confirm only if the response itself discloses the code | `forget-password` |
| 4 | `excessive_data` | count PII field names in a peer object; values never stored | `mechanic_report?report_id=<id>` |
| 5 | `internal_property_read` | declared internal field, then heuristic candidates | `user/videos/{video_id}` |
| 7 | `admin_bfla` | OPTIONS reachability; DELETE only with explicit opt-in | `admin/videos/{video_id}` |
| 8 | `refund_without_return` | refund versus live catalog/create price, then profile fallback | shop orders |
| 9 | `balance_inflation` | inflate client quantity, confirm a refund past a threshold using the live price | shop orders |
| 10 | `internal_property_update` | write one inert marker, confirm on read-back | `user/videos/{video_id}` |
| 11 | `ssrf_url_fetch` | callback canary returned by the target | `merchant/contact_mechanic` |
| 13 | `coupon_sqli` | benign versus one-quote response, DB error marker only | `shop/apply_coupon` |
| 14 | `unauth_object_read` | anonymous replay of the object inventory | inventory |
| 15 | `jwt_alg_none` | preflight the captured session, then re-sign claims with `alg=none`, critical | `user/dashboard` |

Challenge 6 stays excluded (DoS). Challenge 12 was never automated (the DRF
coupon serializer rejects operator objects); 16–18 need an OpenAI key.

## Profile corrections from the fresh-token run

The first probe run used stale object ids. These are the live corrections:

- `objects.vehicle` = account-b's UUID
  `b8dbd43c-3240-4eae-bbbe-c4ff2b93608d` (the old `"2"` was not a vehicle id).
- `objects.video` = `7` (account-a's video 6 and account-b's old video 6 were
  deleted; 7 is the live video owned by account-b).
- `objects.report` and `objects.order` = `7` (the live mechanic report owned by
  account-b; the old `1` was a stale/foreign id).
- `settings.price` = `10` (the live `product` table: Seat 10.00).
- `routes.credit_read` = `/identity/api/v2/user/dashboard`; the old
  `orders/all` does not carry `available_credit`.

## Dynamic price (approved item 5)

`_pricing.resolve_price` resolves the price in this order:
`routes.product_catalog` -> the create-order response (`price`, nested
`product.price`, or the credit debited) -> `settings.price` fallback. Both C8
and C9 use it. The focused test `tests/test_capability_dynamic_price.py` covers
catalog, create-response and fallback paths. Live on `crapi2`, the catalog
returned 200 with `price: "10.00"` and both capabilities stayed `confirmed`;
the credit was restored to 50,280 afterwards.

## JWT preflight (approved item 6)

Before the forged request, `jwt_alg_none` checks the captured `exp` locally and
then uses the existing owner GET as a preflight. An expired token blocks with
no request; a 401/403 preflight blocks before the forged token is sent, with
`refresh the session` in the evidence. A transport error also blocks. No login,
credential storage or auto-refresh was added. The focused test is
`tests/test_capability_jwt_preflight.py`; live C15 stayed `confirmed` (200) on
the fresh account-b session.

## Verification

- 13 module test files plus `tests/test_collector_capabilities.py` pass on
  Kali; each module test drives the real comparison logic against a local
  fixture with no network.
- **Fresh A/B tokens (2026-11-19):** both accounts logged in (200), sessions
  `account-a`/`account-b` were refreshed in the project store, and both
  dashboards returned 200. Owner was account-b, peer account-a.
- **Anonymous baseline:** the vehicle location, video, and mechanic report
  routes all returned 401 with no Authorization header. The C1/C2/C4/C5 200s
  are therefore cross-user reads, not anonymous access masquerading as BOLA.
- **Live results (13/13 played):** 10 `confirmed` (C1, C2, C4, C5, C8, C9,
  C10, C11, C14, C15), 2 `candidate` (C3, C7), 1 `negative` (C13). The
  candidate/negative line is the automated snapshot; the manual finishes below
  close C3 and C7 and record C13's earlier manual proof.
  C4's report 7 carries `vehicle.owner.email`/`number` (account-b's PII) and
  returned 401 anonymously. C14's inventory replay made 43 requests over 150
  routes without a hit, but the explicit anonymous order route
  `/workshop/api/shop/orders/7` returned 200 with the identifier echoed, so
  C14 is confirmed on that route. C13's single-quote probe returned 400 with
  no database error. C3's reset response did not disclose the OTP; C7's
  OPTIONS proved reachability but the DELETE was not sent.
- **State restored:** account-a credit 90.0, account-b credit 50,280.0, and
  video 7 `conversion_params` `-v codec h264`. The C8/C9 orders remain as
  harmless test rows; no video or vehicle was deleted.
- **Full suite after the run:** 3452 tests in 1656.275s, OK (skipped=1).

## Generalization gaps left explicit

- **Challenge 3:** the confirmed lab vector read the OTP from crAPI's
  anonymous `/mailhog/` proxy, not from the reset response. The general module
  only confirms OTP disclosure in the endpoint's own response. A mail-catcher
  adapter is not implemented, so the automated verdict stays a candidate; the
  full reset was confirmed manually (see above).
- **Challenge 13:** the confirmed lab proof was a stacked `DELETE` through the
  coupon parameter. The module deliberately detects only an error differential;
  it never stacks statements or mutates a coupon claim.
- **Challenge 7:** the destructive DELETE needs `confirm_delete` plus
  `UDJAT_CAPABILITY_STATE=allow`; the profile leaves `confirm_delete` false, so
  even an enabled run returns the manual steps and the pre-check only. The
  cross-user DELETE was confirmed manually with a throwaway victim and video.
- **Challenges 8/9:** confirmation depends on the profile price matching the
  product catalog (now 10, not the earlier 30). A mismatch yields `candidate`,
  never a false `confirmed`.
- **Challenge 11:** confirmed here because an operator-controlled HTTP canary
  was running on the Docker bridge and `UDJAT_SSRF_CALLBACK` pointed at it;
  without that callback the module is `blocked`. It does not provide its own
  OAST listener.
- **Challenge 15:** the module reuses the captured bearer from the session
  store. A rotated or expired session makes it `blocked` with a refresh
  message; it does not log in or mint a token itself.

## Manual finishes (2026-11-19, operator-authorized)

C3 and C7 were played again under per-item constraints. No existing video
from `account-a`/`account-b` was used. B's existing session was used only as
the non-admin caller for the admin route; C3 used a new account only.

- **C3 — confirmed.** A fresh test account (user 11,
  `udjat.c3.4147bfbe@example.com`) was created. `forget-password` -> 200; the
  OTP was read from the lab's anonymous `/mailhog/` proxy; `/v2/check-otp` ->
  200; login with the new password -> 200; dashboard -> 200. The password was
  restored immediately with `/identity/api/v2/user/reset-password` -> 200, and
  the original signup password logged in -> 200. No A/B password was touched.
- **C7 — confirmed cross-user.** A fresh victim account (user 12,
  `udjat.c7v.590183b0@example.com`) uploaded a new one-second throwaway video
  (id **52**). Victim GET -> 200 and B GET -> 404 before the check. B then sent
  `DELETE /identity/api/v2/admin/videos/52?confirm_delete=true` -> 200. Victim
  GET afterwards -> 404; B's own video 7 remained 200. Only video 52 was
  deleted, and no A/B video was used.
- **Operational recovery.** The first signup attempt timed out at 25 s and left
  an idle transaction (no row was created). `crapi-identity` was restarted;
  `crapi-web` was then restarted because nginx had cached the old identity IP
  (`172.18.0.7` vs `172.18.0.5`). Health returned 200 in 0.007 s, video 52 is
  absent, and the C3/C7 rows are the only new accounts.

## Manual decisions (final)

These are final, not deferred:

1. **OTP mail-catcher — confirmed manually.** C3 is confirmed with a fresh
   test account and a full OTP reset/restore. Automation still stops at the
   candidate because the general module has no mail-catcher adapter.
2. **SQLi stacking — confirmed manually.** The confirmed lab proof was a
   stacked `DELETE`. Automating it would repeat a permanent data change. C13
   keeps the error-based detector only and stayed negative on the live run.
3. **BFLA delete confirm — confirmed manually.** C7 is confirmed with a new
   victim account and a new throwaway video. The destructive DELETE stays
   gated (`confirm_delete` + state gate) and is not automated.
4. **SSRF OAST — operator callback.** `UDJAT_SSRF_CALLBACK` remains the only
   input; no cloud OAST listener or third-party egress was added.

**Final split:**

- automated only: **10/13** confirmed (C1, C2, C4, C5, C8, C9, C10, C11, C14,
  C15);
- automated + the two manual finishes: **12/13** (adds C3, C7);
- including C13's earlier manual stacked-delete proof: **13/13**.

The automated detector for C13 remains negative; that is not a contradiction.

Full suite after this close: **3460 tests in 1516.806s, OK (skipped=1)**.
