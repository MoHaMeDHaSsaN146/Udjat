# Superseded playbooks

Files here were **merged into another playbook** and are no longer loaded:
`app/playbook_engine.load_playbooks` globs `playbooks_drafts/*.yaml` and does not
descend into subfolders.

They are kept, not deleted. `AGENTS.md` (duplicate/near-duplicate policy,
operator directive 2026-10-23) allows a merge but requires the diff to be shown
for approval, and forbids deleting a playbook without explicit operator
approval every time. Moving the file here is the reversible half of that
decision: the bytes are intact, a one-line `mv` puts any of them back, and
`git log` still has the original.

| file | merged into | why |
| --- | --- | --- |
| `broad-etcd-version-anonymous.yaml` | `cybergym-etcd-version-exposure` | Same `GET /version`, same two markers, identical score 0.7957 at `/version` on `exact-208-stable.db`. Category AUTHN dropped — the observable is a version string. |
| `broad-crossdomain-policy-wildcard.yaml` | `crossdomain-wildcard-trust-observation` | Same `GET /crossdomain.xml`, same `domain="*"` marker, identical score 0.7288. Its `keywords`/`body_formats` were absorbed and its CLIENT category replaced the survivor's CONFIG (OWASP WSTG v4.2 WSTG-CLNT-08). |
| `broad-graphql-field-suggestions.yaml` | `opencode4-graphql-suggestions` | Same class and marker, identical score 0.5919. Its GET request shape was absorbed as step 1; the survivor's own method is POST. Complementary methods, so the merge is a sequence. |
| `broad-saml-metadata-public.yaml` | `r3-saml-metadata-exposure` | Same `GET /saml/metadata`, same EntityDescriptor marker, identical score 0.8224. Its `entitydescriptor` keyword and "report the entity ID only" restraint were absorbed. |

Each file carries a `# SUPERSEDED` header saying the same thing, so it explains
itself if it is ever moved back.

Measured effect of all four, on `labs/matrix-all/snapshots/exact-208-stable.db`
(223 findings, 208 endpoints, 0 pending): **266 -> 262 suggestions**, four
removed, none added, no material change on any route outside the four bands.
The per-band reasoning, the diff and the open questions are in
`labs/disambig/REPORT-2026-10-26-merges.md`.

**Deleting these four files is a separate action that needs operator approval.**
