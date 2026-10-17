# Priority review and graph hypotheses

Open Priority review & graph hypotheses from a project. The page is local-only: it renders stored watchlist advisories and the project relationships graph, sends nothing, and executes nothing. Reviews are saved locally per project; no automatic execution, no report sending, no HTTP requests from this feature.

SSVC decisions use a pinned copy of CISA Coordinator v2.0.3 (app/data/ssvc_cisa_v2_0_3.json, 36 rows, source revision c0503d9a611abcb64a02049480e3700beaf4e65d, SHA-256 of the decision table e3b4dabd438da2041517399f6d0f8538e48163687f65f2a2c483359a684d3af9 verified at load; a mismatch raises instead of guessing). The upstream CERTCC/SSVC project license text is kept at docs/licenses/certcc-ssvc.txt.

Operator inputs: applicability (local gate), exploitation, automatable, technical impact, mission prevalence, public well-being, plus recorded exposure and criticality context. Unknown inputs stay unknown - no invented values, no numeric ranking is fabricated to fill gaps. Exposure/criticality are stored context; they do not alter the pinned CISA mapping. Marking an advisory not_applicable explicitly overrides its outcome even when KEV/EPSS signals exist: external signals cannot promote an inapplicable CVE.

EPSS and KEV are ranking signals only. EPSS is usable for ordering only when the score is finite within 0..1, the dataset date is known and fresh (48h), and the last observation succeeded. KEV flag is usable only after a successful catalog observation. Neither EPSS nor KEV confirms that the discovered service is vulnerable; rows say so explicitly (confirmation: not established by enrichment).

Feed provenance lives in the watchlist store (feed_observations: source/identifier/retrieved_at/dataset_date/version/status/last_attempt). A failed refresh records the failure and keeps the last successful version/date visible. KEV membership flags refresh only after a complete, valid catalog fetch; OSV source failures are flagged per fingerprint; EPSS ids absent from a successful response are marked missing rather than silently skipped.

Reviews are append-only events plus a current row, keyed by the alert and a context fingerprint (project/host/software/version/identifier/source). A changed fingerprint (for example a version bump) invalidates the stored review and the row returns to unknown until reviewed again. Reviews never execute checks.

Graph hypotheses enumerate cycle-free service paths from stored relationships: origin scope is enforced per service (URL-only scope lines without an allowed origin are conservatively excluded and counted), edge evidence is redacted and truncated, per-edge confidence is kept only when it is a finite 0..1 value (otherwise unknown), depth is capped at 4 and paths at 50, and every path is labeled hypothesis with execution_authorized=false and prerequisites listing the manual verification steps. A possible path is not a confirmed compound vulnerability.
