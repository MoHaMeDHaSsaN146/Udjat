# QUESTIONS.md — agent-5 (answers needed, work continues on defaults)

Format: question → default I am proceeding with (so no work is blocked) → what changes if
the answer differs. Nothing here is a claim of approval.

## Q1 — Is every state-changing detector permanently dossier-only?

PD-10 lists "any state-changing thing (dossier only)" under external nodes. Current code marks
all such chains non-executable even with approval.

**Operator answer (2026-11-30): yes, forever.** Any state-changing step stays a dossier, with
no exception — including when an automatic chain discovers it. The engine's refusal is the
intended behaviour; no `approved_state_change` path is added.

## Q2 — Do presence checks that inject no value belong in class A?

`serialized_blob_probe`, `debug_surface_probe`, `config_disclosure_probe` send a request and
judge the response, but no caller value is injected.

**Default:** class A (request→response oracle; role `response-surface`). They are trees with a
surface role, not offline analysis.
**If not:** they move to a separate "surface" class, and PD-10 needs a fourth category.

## Q3 — Class C really has no ports?

`jwt_claims_probe`, `saml_response_probe`, `remember_token_probe` analyse artifacts the
operator supplies; `client_side_path_traversal_probe`/`service_worker_import_probe` read
served source.

**Default:** no ports, no tree (PD-10 type 3). Giving them a port would invent a route.
**If not:** define an `artifact-input` interface separate from `consumes`.

## Q4 — Are failed-login detectors class B even when the oracle is a response differential?

`username_enum_probe` sends two failed logins; `account_lockout_scope_probe` sends several from
different addresses.

**Default:** class B, `auth_attempt`, approval required — the state effect (counter/lockout)
outlives the request even though the signal is read-only.
**If not:** they become A trees with `safety_class=auth_attempt`, still non-executable by the
engine.

## Q5 — May `graphql_depth_probe` be used as the chain consumer although it has no fixture?

It is the only read-only detector that consumes `api-schema`, which makes the first automatic
chain real rather than staged.

**Operator answer (2026-11-30): No.** No node without a real fixture may be a chain
participant. `graphql_depth_probe` is removed from batch A1, recorded with the 28 uncovered
detectors, and barred until a fixture exists. Implemented: batch = 12 trees; test
`test_no_unfixtured_consumer_is_discovered` asserts it is never discovered. The engine's
execution test uses two synthetic `unit-test` trees, never a detector.

## Q6 — Convert the 28 unfixtured detectors before or after fixtures?

**Default:** fixture-first (P-1). No tree is written for a detector with no article evidence.
**If not:** I need permission to design from source only, and those trees must be marked
"unwitnessed" so they cannot be promoted as corpus-backed.

## Q7 — Who owns `app/pathways/` after promotion?

agent-3 and agent-4 are finishing corpus cycles; this package is new, not shared yet.

**Operator answer (2026-11-30):** agent-5 is the sole owner of `app/pathways/` until the
PD-4 promotion happens; ownership is redistributed by the normal AGENTS.md rule at that point.
No move has happened yet — everything remains under `Agent Talk/11-30-2026/`.

## Q8 — Commit policy while Kali is down?

The prompt requires one commit per batch with a real Kali test result. No test can run now.

**Operator answer (2026-11-30):** no commit of executable `pathways/` code before a real
Kali run reproduces the expected result. That run now passed (10/10 tests, batch exit 0 at
10:10 UTC), but the code remains an uncommitted draft; only the four documentation files are
committed, with the message stating the code is still a draft.

## Q9 — Should an AUTHN-critical tree (e.g. `jwt_alg_none`) block a chain even when read-only?

`jwt_alg_none` executes only with `allow_critical`; it produces `token-forgery`.

**Default:** yes — `requires_approval` makes the whole chain non-executable until the operator
approves that segment; otherwise a chain would bypass the per-check approval.
**If not:** the engine needs a per-segment approval token, not a tree-level flag.

## Q10 — Do external nodes ever get tree runners?

PD-10 says their logic stays code. The engine currently treats them as non-executable segments
(the chain is discovered but withheld).

**Default:** they remain code adapters; a chain through one is a dossier until an adapter is
explicitly registered. No fake steps are generated for them.
**If not:** each external node needs a documented runner contract and the same safety gates.
