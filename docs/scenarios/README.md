# Scenario corpus (self-written)

This tree holds scenario write-ups written for the 2026-11-21 round, not copied
from any source. Each file covers one sub-type and follows the same shape:

```
1. **Short title.** Situation. Signal: what is observed in the response.
   Expected: the impact if the signal is real.
```

Rules the files follow:

- **No product, company or domain names.** Every case is abstract, so the same
  pattern is recognisable on any target.
- **A signal is stated for every case.** A scenario without an observable signal
  is a hypothesis, not a test.
- **The last item of most files is a negative control** — the hardened case that
  must stay quiet, which is how a detector's false positives are measured.
- State-changing cases say so in the file header; those are dossiers for the
  scanner, never auto-executed.

## Counts

Two passes, both in this tree:

| Pass | Files | Scenarios |
|---|---|---|
| **A — simple** (one request, one signal) | `<cat>/<subtype>.md` + `<cat>/00-phase-a-topup.md` | **1,885** |
| **B — complex** (chained, multi-step, defence bypass, false-positive trap, or two classes in one request) | `<cat>/00-complex.md`, `00-complex-extra.md`, `00-complex-extra2.md` | **1,836** |

Per category (simple / complex):

| Category | Sub-types | Simple | Complex |
|---|---|---|---|
| `client-side/` | 11 | 445 | 411 |
| `configuration/` | 9 | 360 | 345 |
| `business-logic/` | 8 | 320 | 320 |
| `file-handling/` | 6 | 240 | 240 |
| `api-security/` | 6 | 240 | 240 |
| `info-disclosure/` | 7 | 280 | 280 |
| **Total** | **47** | **1,885** | **1,836** |

Every simple file reaches 40 (XSS reflected 45). The complex pass matches the
simple count for 44 of 47 sub-types; the three that do not are recorded with
their real ceiling in `Agent Talk/11-21-2026/agent2-report-phase-ab.md` §5:
reverse-tabnabbing (18), crossdomain-policy (25), dangling-markup (28) — the
surface in each is a single attribute, a single file, and a single tag
respectively, so the remaining "complex" variants would be cosmetic.

Complex entries carry a tag: `[CHAINED]` (a second class is the prerequisite),
`[MULTI]` (an ordered sequence), `[BYPASS]` (a defence exists and is worked
around), `[TRAP]` (looks vulnerable, is not), `[COMBO]` (two classes in one
request).

## How these are used
