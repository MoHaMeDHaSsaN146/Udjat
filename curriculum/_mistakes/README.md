# Seeded mistakes gallery

Five code-anchored false-positive/negative traps, derived from the actual
verdict logic in `app/checks.py` and `app/detection_probes.py`. Each entry
names the symbol that decides the verdict, so the lesson stays true when the
code moves. Line numbers are intentionally absent.

These are teaching seeds, not findings. Read the entry after the matching
drill and again before you write the report.

| Entry | Trap | Anchored in | Packs |
|---|---|---|---|
| `http-200-is-not-access.md` | a 200 read as authorization | `detection_probes.check_role_page`, `checks.check_session_invalidation`, `detection_probes.check_login_throttle` | session-hygiene, lab-detection |
| `timing-under-guard.md` | a timing gap under a guard page | `checks.check_timing_user_enum` | session-hygiene |
| `reflection-is-not-execution.md` | a reflected marker read as execution | `checks.check_shellshock_cgi`, `detection_probes.check_stored_markup` | lab-detection, file-and-path |
| `reflected-price-is-not-tampering.md` | a reflected value read as a trusted-pricing break | `checks.check_price_tamper_reflect`, `checks.check_cors_live_probe` | lab-detection, web-boundary |
| `host-and-path-lookalikes.md` | substring hosts or any differential read as proof | `checks.check_open_redirect`, `checks.check_oauth_redirect`, `checks.check_iis_shortname`, `checks.check_lfi_traversal_probe` | web-boundary, file-and-path |

Every entry follows the same shape: symptom, code anchor, correct reading,
and a drill question.
