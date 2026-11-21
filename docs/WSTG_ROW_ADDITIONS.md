# WSTG: the 44 missing rows, converted

Every row of the 44 that remained open after the accounting close-out is mapped
to one of four levels, easiest first:

1. **detector** — a clear signal in the response, judged automatically
   (`negative` / `candidate` / `confirmed`).
2. **collector/probe** — the request is sent and evidence gathered, but the
   verdict cannot exceed `candidate`.
3. **dossier** — a concrete request, the value to change and the comparison to
   make, ready for a tester to run.
4. **suggestion** — the pattern is known and named, but there is no automatic
   way to reach a verdict; recorded so it is not lost.

No application, company or domain name appears anywhere below: each row is
described by its shape, so the same pattern is recognisable in another product.

## Index

| Row | Level | Artifact | Note |
|---|---|---|---|
| INFO-01 | suggestion | — | search-engine recon needs external indexes the tool does not own |
| INFO-10 | suggestion | — | architecture mapping is human inference over responses |
| INFO-11 | suggestion | — | entry-point inventory is assembled by the operator; the crawler supplies the raw material |
| CONF-01 | suggestion | — | network infrastructure sits below the HTTP transport |
| CONF-09 | suggestion | — | file permissions are OS state; no request reveals them |
| CONF-11 | suggestion | — | bucket enumeration goes to a provider API, and a wrong guess reaches a third party |
| CONF-15 | dossier | `CHECK_DOSSIER_killswitch-stale-assertion.md` | stale assertion after a kill-switch |
| IDNT-02 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §1 | registration abuse (duplicate identity, weak policy, no verification) |
| IDNT-03 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §2 | provisioning endpoint (SCIM/admin) and its authorization |
| IDNT-05 | suggestion | — | username policy is prose; its request-level shadow is enumeration, already covered |
| ATHN-02 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §3 | default credentials, one attempt per pair, lockout-aware |
| ATHN-05 | **detector** | `app/capabilities/remember_token_probe.py` | a persistent token that decodes to identity |
| ATHN-08 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §4 | security questions: which are asked, and are they guessable |
| ATHN-09 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §5 | reset token: entropy, binding, reuse |
| ATHN-10 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §6 | alternative channel with weaker controls |
| ATHN-11 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §7 | MFA: session issued before the second factor |
| ATHN-12 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §8 | SAML assertion handling |
| ATHN-13 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §9 | passkey/WebAuthn ceremony |
| ATHN-14 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §10 | OIDC relying party: redirect_uri, state, nonce, audience |
| ATHZ-05.1 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §11 | OAuth authorization server weaknesses |
| ATHZ-05.2 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §12 | OAuth client weaknesses |
| SESS-07 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §13 | session timeout: idle, then replay |
| SESS-08 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §14 | session puzzling: one variable, two flows |
| SESS-11 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §15 | concurrent sessions |
| INJT-05.7 | suggestion | — | ORM injection is internal; the query never crosses the wire |
| INJT-05.8 | suggestion | — | client-side SQLi executes in the browser |
| INJT-10 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §16 | IMAP/SMTP injection through a mail-sending feature |
| INJT-14 | suggestion | — | incubated (second-order) injection needs a trigger the tool cannot schedule |
| INJT-21 | **detector** | `app/capabilities/csv_injection_probe.py` | exported cell starts with a formula character |
| INJT-22 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §17 | prototype pollution through a JSON body |
| INJT-26 | dossier | `CHECK_DOSSIER_json-parser-differential.md` | two parsers, one body |
| CRYP-02 | dossier | `CHECK_DOSSIER_padding-oracle.md` | bit-flip oracle |
| CRYP-04 | suggestion | — | weak primitives have no external oracle |
| BUSL-02 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §18 | forging a request the UI would not send |
| BUSL-03 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §19 | integrity checks on client-supplied values |
| BUSL-04 | suggestion | — | process timing needs a baseline the tool cannot establish |
| BUSL-06 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §20 | workflow circumvention: skip a step |
| BUSL-07 | dossier | `CHECK_DOSSIERS_WSTG_BATCH.md` §21 | misuse defences: rate, replay, sequence |
| CLNT-01.1 | suggestion | — | self DOM XSS needs script execution |
| CLNT-05 | suggestion | — | CSS injection needs a rendering browser |
| CLNT-06 | suggestion | — | resource manipulation is browser-side |
| CLNT-10 | suggestion | — | WebSockets need a WS client |
| CLNT-11 | suggestion | — | postMessage needs a browser context |
| CLNT-12 | suggestion | — | browser storage is client-side by definition |

## Totals

| Level | Rows |
|---|---|
| detector | 2 |
| dossier (3 existing + 21 new) | 24 |
| suggestion | 18 |
| **total** | **44** |

## What is still not generalisable, and why

The 18 suggestions are not work that was skipped; they are patterns whose
verification needs something the tool does not have:

- **7 need a browser runtime** (CLNT-01.1, CLNT-05, CLNT-06, CLNT-10, CLNT-11,
  CLNT-12, INJT-05.8): script execution, a WS client or a rendering engine.
  `app/browser/` has Playwright but no detection mode.
- **6 need an external data source** (INFO-01, INFO-10, INFO-11, CONF-01,
  CONF-09, CONF-11): search indexes, OS state, provider APIs.
- **5 are not observable in a response** (INJT-05.7, INJT-14, CRYP-04, IDNT-05,
  BUSL-04): the decision happens inside the process, in prose, or in a timing
  baseline the tool cannot establish.

Each one keeps its name and its shape here, so a future round that adds a
browser mode or a data source can pick it up without re-deriving it.
