# Manual proposals — what the engine will not send on its own

Written for the 2026-12-02 decision round. Every item below is a place where
the research produced a *usable* test but the project's classification
(`AGENTS.md` §A–§C) says the agent must not run it. Nothing here was executed.
Each item is written the way the operator asked for it: *“I found this much —
it is a vulnerability if you confirm that.”*

## How to authorise one

| Switch | Effect |
|---|---|
| `UDJAT_CAPABILITY_STATE=allow` | lets the capability layer send a **state-changing** request |
| `UDJAT_CAPABILITY_CRITICAL=allow` | lets an **AUTHN** capability claim reach `candidate` |

They are independent, per run, and never implied by each other. A destructive
item additionally needs two accounts, which is the operator's to provide.

## 1. XXE → Net-NTLM relay (dossier, no request)

- **Evidence:** the Ghidra project-load XXE (`xlab.tencent.com/en/2019/03/18/ghidra-from-xxe-to-rce/`),
  the PHP `php://filter` variant (`swarm.ptsecurity.com/impossible-xxe-in-php/`),
  and the libxml parameter-entity ordering issue.
- **What I need:** a target whose XML parser resolves external entities **and**
  an SMB/HTTP listener you control for the callback.
- **Proposal:** “It is a vulnerability if the parser resolves
  `SYSTEM "http://<your-listener>/x"` and your listener records a Net-NTLM
  handshake from the target host.”
- **Why manual:** the confirming step is a credential capture on your
  infrastructure, not a response the scanner can read.

## 2. Destructive delete IDOR (dossier, two accounts)

- **Evidence:** HackerOne #3401612 (banner delete IDOR) plus the object-read
  tree already implemented (`bola_object_read`, `graphql_object_read_probe`).
- **What I need:** two accounts on the same program, and a throwaway object you
  are willing to lose.
- **Proposal:** “It is a vulnerability if account B deletes an object owned by
  account A and A can no longer read it.”
- **Why manual:** the effect outlives the request; there is no read-only proof.

## 3. SSRF variants and the eight state-changing patterns

- **Evidence:** the SSRF/OAST playbook (`playbooks/ssrf-oob-probe.yaml`), the
  open-redirect/URL-parser matrix (`app/active_web.py`), and the eight
  state-changing patterns recorded in
  `docs/CHECK_DOSSIER_agent2-state-changing.md`.
- **What I need:** an OAST domain you control, and a target endpoint that
  fetches a URL.
- **Proposal:** “It is a vulnerability if the target fetches
  `http://<your-oast>/canary` and the interaction appears in your OAST log.”
- **Why manual:** the callback proves server-side fetch, and the state-changing
  variants alter data.

## 4. Secondary endpoint / state divergence

- **Evidence:** `playbooks/secondary-object-reference.yaml`,
  `docs/CHECK_DOSSIER_object-reference-2026-12-01.md`, HackerOne #2442008.
- **Status:** manual. **Recorded as re-enablable:** when the engine gains an AI
  agent API (the MCP layer today is read-only), this item is the first candidate
  to return to a bounded probe, because the divergence is observable from two
  read-only responses.
- **Proposal:** “It is a vulnerability if the primary endpoint denies the peer
  while the secondary endpoint returns the same object to that peer.”

## 5. The remaining reference-only patterns (46 rows; 12 have a request shape)

The catalog now carries **46** `reference_only` rows, not 22: the count grew with
the four sources added on 2026-12-02 and with the split of the intelligence feeds.
Most of them are APT/malware/threat-intelligence material (Securelist, BI.ZONE,
F.A.C.C.T., 360 Netlab, Qianxin, Knownsec) that has no request shape at all. The
rows below are the ones where a manual test can be described; each carries the
source URL, and the item-level reference URL where the catalog has one.

| Pattern | Source URL | Item-level reference |
|---|---|---|
| `iis-webdav-propfind-rce` | https://xlab.tencent.com/ | — |
| `domain-borrowing-cdn-c2` | https://xlab.tencent.com/ | — |
| `os-and-browser-vulnerabilities` | https://xlab.tencent.com/ | — |
| `browser-parser-and-sandbox-escapes` | https://projectzero.google | — |
| `race-condition-memory-tracing` | https://projectzero.google | — |
| `memory-corruption-and-type-confusion` | https://projectzero.google | — |
| `citrix-netscaler-memory-leak` | https://www.seebug.org/ | — |
| `code-audit-and-static-analysis` | https://blog.trailofbits.com | — |
| `cryptography-and-protocol-review` | https://blog.trailofbits.com | — |
| `vulnerability-intelligence-and-poc` | https://ti.qianxin.com/ | — |
| `web-parser-and-proxy-research` | https://blog.orange.tw/ | https://blog.orange.tw/posts/2026-10-the-last-proof-of-human-craft-browser-full-chain/ |
| `appliance-and-edge-device-research` | https://labs.watchtowr.com/ | https://labs.watchtowr.com/adobe-commerce-magento-rce-cve-2022-24086/ |
| `web-and-browser-exploit-research` | https://starlabs.sg/blog/ | https://starlabs.sg/blog/2026/04-three-bugs-walk-into-a-pdf-prototype-pollution-served-cold/ |
| `supply-chain-and-codeql-research` | https://github.blog/security/ | https://github.blog/ai-and-ml/generative-ai/under-the-hood-security-architecture-of-github-agentic-workflows/ |

Item-level references exist for the four sources opened today (all four URLs
returned 200 from Windows). For the older rows the catalog carries the source's
own URL only, which is the honest state: no article was opened for them in this
round, so attaching a specific post URL would be a claim that was not checked.

**Proposal for each:** “I can describe the request shape and the expected
signal; running it needs your decision because it is either a product-specific
chain, a browser/victim interaction, or an RCE-class payload.”

## 6. Race conditions, desync, h2 injection — what is and is not automatic

Built and measured on Kali against local fixtures (see
`docs/ENGINE-TOOLS-2026-12-02.md` and the tests):

| Capability | Automatic? | Limit |
|---|---|---|
| single-packet / last-byte-sync race | yes, against an isolated fixture | `app/race_window.py` refuses a non-loopback target without dedicated-service + impact approval |
| client-side desync / queue poisoning | yes, isolated fixture only | `app/client_desync.py` closes the connection after each attempt |
| HTTP/2 header injection | yes, isolated converter only | `app/h2_header.py`; a validating h2 stack rejects the CRLF, so only non-validating converters are in scope |
| request smuggling (CL.TE/TE.CL/CL.0) | yes, instrumented fixture | `app/desync.py`; confirmation is parser disagreement, not exploitability |

**Honest limitation:** all four prove the *mechanism* against a fixture that
reports its own parser state. None of them claims a production CDN/proxy is
vulnerable, and a real deployment needs the same run with
`dedicated_service=on` + `impact_approved=on`, which is an operator decision.
