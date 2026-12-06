# Learning path — on-ramp

Revision pin: `b90ace3` (2026-10-19).

Start here, not at the census. This page is the hand-authored narrative;
`CURRICULUM_INDEX.md` is the generated reference it points at. When they
disagree about a fact, the census wins; when they disagree about order, this
page wins.

## Before stage 1

Read `docs/PLAYBOOK_AUTHORING.md`. It defines the two vocabularies — GATES
(where the tool stops you) and CONSENT (what you do to pass) — and the rule
that a suggestion is never authorization.

Run the training-lab acceptance one-liner from `docs/TRAINING_LAB.md`
("Run it") once, so you have seen the real harness produce a score before
you read any card. Do not tune the ground-truth table; the digest protocol
in that document forbids silent edits.

## Stage 1 — out-of-band confirmation (available)

Pack: `oob-probes/`.

Read both cards in `oob-probes/SKILL.md`, then the redacted example pair.
Do the operator-owned drill only if you have an OAST session and a lab you
are authorized to test. The lesson is signal discipline: a URL echo is not
SSRF, and a parser error is not XXE.

You are ready to move on when you can answer the pack's debrief rubric
without looking at the cards.

## Stage 2 — reading the web boundary (next packs as they land)

All eight packs below exist at this pin. Read them in this order; each names
its prerequisite pack, and `_mistakes/` collects the five seeded traps.

1. **Web boundary** — redirects, CORS, OAuth redirect allow-lists, transport
   hygiene, HTTP methods, JWT soft-fail, GraphQL introspection. These are
   mostly reading-first cards: learn what the check observes before running
   anything loud.
2. **Session hygiene** — fixation, invalidation replay, OTP throttling,
   timing-based user enumeration. Every card here asks you to name the
   second confirmation before you approve.
3. **Lab detection** — the PracticeA companion cards (canary LFI, stored markup,
   numeric session ids, login throttling, declared-role page access,
   encoding oracle, price reflection). These are the natural loopback
   practice set; keep them in their own lab scope.
4. **Loud injection** — SSTI, sqlmap, dalfox, command injection, smuggling.
   Expert lane: each card is a second-confirmation exercise, and the
   environment may refuse the tool. A refusal is an environment fact, not a
   verdict.
5. **Credential and access** — password spraying and the authorization
   matrix. Highest consent burden; never first.
6. **File and path** — traversal, upload, shortname enumeration, Shellshock.
   Two of these four never return confirmed; read their verification blocks
   before approving.

After each stage, reread the matching `_mistakes/` entry: the traps are the
part of the curriculum that survives a code change, because each is anchored
to the symbol that decides the verdict.

## Three-tier capstone

- **Novice:** run the training-lab one-liner and write one evidence draft
  from a loopback fixture.
- **Intermediate:** complete the ordered drill wrapper (fixtures, order,
  prerequisites) and its debrief; the operator-owned PracticeA session sits
  here.
- **Expert:** run the full suite and the `update_docs --check` reflex, then
  complete `reporting/drills/write-a-report.md` and score it against
  `reporting/rubric.md`; explain why a refused tool is not `not_found`.

## Progress ledger

Keep your own progress outside the repository, or in a gitignored file. The
only committed progress artifact is an empty template; engagement-adjacent
numbers are never committed. Same discipline as `Deep Training/`.
