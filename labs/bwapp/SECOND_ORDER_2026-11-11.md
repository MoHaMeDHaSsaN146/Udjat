# Second order on bWAPP — authorized writes, 2026-11-11

Operator authorized the full mutation on the isolated lab (same terms as the older
product-tampering work): write a canary on each of the eleven `suggested` storage
fields, read a fresh page, restore when the original value is retrievable, and leave
anything irreversible alone with the reason.

Tool: `labs/bwapp/tools/second_order_write.py` (bounded: one GET, one POST, one GET,
one restore POST, one verify GET per field, 0.7 s apart, loopback only, every write
audited by `app/mutation` into `data/mutations.jsonl`).
Raw run: `labs/bwapp/second-order-writes.json`.

## Result

| Route | Field | Baseline | Verdict | Restore |
|---|---|---|---|---|
| `/htmli_stored.php` | `entry` | empty | **stored_raw** — canary present unescaped in a fresh GET | **not_restored** (blog is append-only; no delete) |
| `/bof_1.php` | `title` | empty | inconclusive — value not stored | restored_empty |
| `/clickjacking.php` | `ticket_quantity` | `10` | inconclusive — POST rejected (500) | restored_equal |
| `/commandi.php` | `target` | `www.nsa.gov` | inconclusive — echoed in the POST body only, absent from a fresh GET | restored_equal |
| `/commandi_blind.php` | `target` | empty | inconclusive — not stored | restored_empty |
| `/insecure_direct_object_ref_2.php` | `ticket_quantity` | `1` | inconclusive — POST rejected (500) | restored_equal |
| `/ldap_connect.php` | `server` | empty | inconclusive — not stored | restored_empty |
| `/ldap_connect.php` | `dn` | `DC=bwapp,DC=local` | inconclusive (LDAP bind never succeeds) | restored_equal |
| `/ba_pwd_attacks_1.php` | `password` | hidden | **skipped_not_reversible** | not written |
| `/csrf_3.php` | `secret` | hidden | **skipped_not_reversible** | not written |
| `/insecure_direct_object_ref_1.php` | `secret` | hidden | **skipped_not_reversible** | not written |

## The one that is confirmed

`/htmli_stored.php` `entry`, second write with a markup canary
(`<b id="udjat2o-<ts>">UDJAT2O-MARKUP-<ts></b>`), one POST then one fresh GET:

```
markup_raw_in_fresh_get: True | markup_escaped: False
context: ...<td><b id="udjat2o-142520">UDJAT2O-MARKUP-142520</b></td>...
```

So the value is stored server-side and re-rendered with the markup intact: a genuine
second-order (stored) HTML injection at the blog sink, proven by the fresh GET and not
by the POST echo. The first write on the same field (plain text canary) had already
shown `stored_raw`; this second one shows the markup itself survives. No JavaScript
payload was used: `<b>` with an id is enough to prove the sink does not encode.

## What is left behind (operator decision needed)

The blog is append-only in the UI, so the two canary entries (and the empty entry the
restore POST added) stay in bWAPP's own database. Removing them means touching the
lab's MySQL, which is outside this project's data, so nothing was deleted.

## What stayed pending and why

`ba_pwd_attacks_1.php ?password`, `csrf_3.php ?secret`,
`insecure_direct_object_ref_1.php ?secret` change an account credential / secret answer
that the page never prints back. There is no baseline to restore, so overwriting them
is not reversible: they were skipped **before** any request, not after a failed attempt.

## Recheck after the cookie fix (same day, later)

`check_second_order_sink` used to send no `Cookie` header unless the `cookie` input was
filled, so a page the bound session could read answered as a login gate and the verdict
was a false `inconclusive`. The check now falls back to the bound run session
(`sessions.jar_for`, host-and-port keyed); a pasted cookie still wins, and with neither
the summary says "bind a session for this host or supply the cookie field".

Every field was re-run with **no `cookie` input** and `session="login"` bound, using the
markers already in this file. No new request wrote anything:

| Route | Field | Before the fix | After the fix |
|---|---|---|---|
| `/htmli_stored.php` | `entry` | confirmed (cookie pasted) | **confirmed**, `cookie=session` |
| `/bof_1.php` | `title` | inconclusive — login gate | inconclusive — **marker absent** |
| `/clickjacking.php` | `ticket_quantity` | inconclusive — login gate | inconclusive — marker absent |
| `/commandi.php` | `target` | inconclusive — login gate | inconclusive — marker absent |
| `/commandi_blind.php` | `target` | inconclusive — login gate | inconclusive — marker absent |
| `/insecure_direct_object_ref_2.php` | `ticket_quantity` | inconclusive — login gate | inconclusive — marker absent |
| `/ldap_connect.php` | `server` | inconclusive — login gate | inconclusive — marker absent |
| `/ldap_connect.php` | `dn` | inconclusive — login gate | inconclusive — marker absent |

The fix removed the false *reason*: the page is now read, and the verdict still says
`inconclusive` because the value genuinely is not served back. None of the seven was
blocked by the cookie alone, so the earlier "gate" wording was hiding the real answer.

## Honest limits

- One route confirmed, not eleven: eight of the eleven write a value the page never
  stores and serves back; the three secret fields were never touched.
- `clickjacking.php` and `insecure_direct_object_ref_2.php` answer 500 to the canary
  POST (numeric validation), and their baselines were restored and verified.
- The stored-markup check (`check_second_order_sink`) is read-only and still returns
  `inconclusive` for a page with no marker of its own; this file is the write-side
  evidence, not a replacement for that check.
