# Edit log — hackbot-review session (2026-10-28)

Per the brief: only the edit Task 3 calls for, logged here.

## 1. `playbooks_drafts/production-mock-data-json-directory.yaml` — `notes` rewritten

**Why.** Task 3 asks whether this draft has any real structural signal in
practice, or is permanently silent by design, and to say so plainly in its
notes. The existing note already said "silent", but it gave a mechanism that
is factually wrong, so it was a quiet gap dressed as an explained one.

**Before (excerpt).**
> the draft has no format and no structural token, so a served
> /dummyData/orders.json produces only one Tier A `seg` token and the gate
> refuses it

**Measured contradiction.** On the real lab (`labs/hackbot-review`), the
finding for `127.0.0.1/dummyData/orders.json` has this evidence set:

```
dummydata 1.0, orders.json 1.0,
param:orderid 1.0, param:advertiser 1.0, param:amount 1.0,
param:flightstart 1.0, param:flightend 1.0
```

Five of those are Tier B `param:` tokens promoted from `json_keys` by
`_response_tokens` (`app/playbook_engine.py:1474-1478`). In the same run,
`param:` tokens appear in the evidence of 26 suggestions, so the promotion
path is live, not inert.

**After.** The note now states: the draft is silent in practice (measured 0
suggestions in both crawl modes), the signal does exist, and the real blocker
is that no schema-independent draft may name it. It also records that probe
drafts naming the keys in backticks still produced 0 suggestions — an
observation this session did not fully explain.

**Not changed:** `keywords`, `steps`, `body_formats` (empty), `tier`,
`auto_try`, `requires_second_confirmation`. No behaviour changed; only the
recorded explanation.
