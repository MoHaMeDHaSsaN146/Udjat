# Live check evidence — 2026-11-11 (Kali, bWAPP at 127.0.0.1:8081)

Three read-only checks were executed directly through `app.checks` inside
`runtime.run_context(project)` with the stored `login` session (bee/bug), one GET
each. They were **not** run through `auto_checks.run`: `projects/bwapp-r4/project.db`
arrived empty on the re-homed Kali (4096 bytes, no tables), so the project has no
suggestion rows to match. The generated pack (`coverage.json`, `bug-status.md`) still
describes the r4 scan and was **not** regenerated from the empty database.

## CSRF surface — `check_csrf_surface`

Claim: a state-changing form declares no anti-CSRF field **and** the session cookie
carries no SameSite attribute. Nothing is submitted; GET forms are not judged.

| Route | Verdict | Evidence |
|---|---|---|
| `/csrf_1.php` (change password) | confirmed | `forms=3; post_forms=2; tokenized_forms=0; anti_csrf_fields=[]; samesite=absent` |
| `/csrf_2.php` (transfer amount) | confirmed | `forms=3; post_forms=2; tokenized_forms=0; anti_csrf_fields=[]; samesite=absent` |
| `/csrf_3.php` (change secret) | confirmed | `forms=3; post_forms=3; tokenized_forms=0; anti_csrf_fields=[]; samesite=absent` |

## phpinfo exposure — `check_phpinfo_page`

Confirmation needs the function marker (or Credits), the `PHP Version` heading and at
least two directive markers; no configuration value is quoted.

| Route | Verdict | Evidence |
|---|---|---|
| `/phpinfo.php` | confirmed | `function_marker=yes; version_heading=yes; structure_markers=3` |
| `/info.php` | not_found | `function_marker=no; version_heading=no; structure_markers=0` (soft-404 200) |

## Second order at the sink — `check_second_order_sink`

Read-only by design: the operator performs the write, the check reads the consuming
page. A marker echoed from our own request URL is refused (`error`), so a reflection
can never be reported as storage.

| Route | Verdict | Evidence |
|---|---|---|
| `/htmli_stored.php` (Blog) | inconclusive | `raw=False; html_escaped=False; marker_has_markup=yes` — nothing with that marker is stored |
| `/xss_stored_1.php` (Blog) | inconclusive | same |

The two inconclusive rows are the honest result: no marker of ours exists in the
blog, so the sink cannot be judged. A positive needs one approved write (the
operator's action), after which the same one-GET check confirms or refutes it.

## Not claimed

- No CSRF request was replayed, no token was dropped and no account state changed.
- No phpinfo configuration value was read into evidence.
- Nothing was written to the bWAPP database by any of these checks.

## auto_checks proof (same day, second pass)

The three playbooks were promoted to `playbooks/` and the checks were then executed **by
`auto_checks.run`**, not by hand: with only
`csrf-detection-methodology-state-changing-endpoint-with-no-a` and
`phpinfo-page-exposed` allowlisted, the pipeline resolved inputs from the findings,
attached the stored session and wrote the verdicts itself.

| Match | Playbook | Verdict |
|---|---|---|
| 802 | csrf (change-password page) | confirmed — `3 of 3` forms without an anti-CSRF field |
| 803 | csrf | confirmed — `2 of 2` |
| 804 | csrf | confirmed — `3 of 3` |
| 805 | csrf | confirmed — `3 of 3` |
| 640 | phpinfo-page-exposed | confirmed — function marker + version heading + directives |
| 641 | phpinfo-page-exposed | not_found — HTTP 200 without phpinfo structure (soft-404) |

The allowlist was restored to its previous value after the run. `second-order-injection-candidate`
was deliberately **not** allowlisted: it requires the operator's marker and
`auto_checks.inputs_for` refuses it with "missing required input(s)".
