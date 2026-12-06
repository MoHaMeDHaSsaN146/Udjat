# Drill: write a report

Prerequisite: you have completed at least `lab-detection` and seen the
matching `_mistakes/` entries. Use only results from a lab you own.

## Part A — a confirmed result

1. Pick one loopback fixture or PracticeA Low card that returned `confirmed`.
2. Write a one-page report with: scope line, gate chain, observation,
   verdict, impact ceiling, cleanup, and retest note.
3. Score it with `rubric.md`. You need at least 14/18 and no zero in rows
   1, 2, 3 or 7.

## Part B — an inconclusive result

1. Pick a card that stopped at `inconclusive` (the PracticeA drill sheet names
   several).
2. Write the same report shape, but the impact section must say what would
   be required to upgrade the result, and by whom.
3. A report that turns the inconclusive into a "potential finding" without
   new evidence fails row 3.

## Part C — an environment refusal

1. Reproduce a scope or budget refusal (for example, an out-of-scope URL).
2. Write the outcome. The verdict must be an environment fact, not
   `not_found`; a reader must be unable to read it as "the target is safe".

## Reviewer checklist

- Every verdict can be traced to `CHECK_FUNCS`.
- Every claim of impact is bounded by the card's `verification` block.
- No secret value appears anywhere, including captions.
- The gate chain matches the layers the card actually declares.
