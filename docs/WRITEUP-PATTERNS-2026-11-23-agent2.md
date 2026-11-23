# Writeup-derived patterns — agent-2, 2026-11-23

Technique patterns extracted from public research, with the code each one
changed.  No text is copied from any source; each row is a summary in my own
words plus the link.

## 1. API schema exposure → `api_schema_exposure_probe`

Sources:
- HackTricks, Swagger/OpenAPI UI — <https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/swagger-openapi-ui.html>
- OWASP API Security Top 10 2023, API9 — <https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/>

What the sources establish:

1. Framework defaults are a ready-made path list; Springdoc, FastAPI and
   Swashbuckle each publish the definition at a different well-known path, and
   each is also tried under the API prefix.
2. A Swagger UI page is an application that *renders* a definition; the
   definition itself is the JSON document it loads.  Only the document is a
   disclosure of the API surface.
3. The document names every operation, the `servers`/`host` entry, the
   security schemes, and the operations with no `security` block.  Those
   operations are a target list, not a verdict: the document describes intent.
4. API9 adds the inventory angle: an old version or a non-production host is
   the same API with weaker controls, and exposed documentation is how it is
   found.

What the probe does:

- tries eight JSON definition paths (framework defaults and two prefixes);
- parses only a real definition (`openapi`/`swagger` plus a non-empty `paths`);
- reports the operation count, how many have no security requirement, the
  `servers` entry and the scheme names;
- GETs up to three documented-public operations that have no path parameter and
  reports which answered with content;
- a catch-all handler makes the result `inconclusive`, a 401 makes it
  `negative`, and the control path is always recorded.

Deliberately not done: `.yaml` decoding (no YAML dependency), filling a
`{param}` with a guess, and any non-GET request.

## 2. Open-redirect filter bypass → `check_open_redirect`

Source: PayloadsAllTheThings, Open Redirect —
<https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Open%20Redirect>

The page's bypass list is a list of *filter mistakes*, not of URLs.  Five of
them are now sent, each aimed at a different mistake:

| Spelling | Allowlist mistake it defeats |
|---|---|
| `////example.org/` | `startswith("//")` then strip one pair |
| `https:example.org/` | searching for `"//"` |
| `%2f%2fexample.org/` | checking the raw value before decoding |
| `https://<target>@example.org/` | "the value contains the trusted host" |
| `//example。org/` | searching for the literal `"."` |

The Location reader had to learn the same shapes: decode once, drop NUL, fold
`\u3002 \uff0e \uff61`, collapse leading slashes, and parse `scheme:host`
without slashes.  Without that, the new spellings would be sent and then
mis-read — a payload added without an oracle change is not a detection.

Measured on three local filter levels (`tests/test_open_redirect_bypass_levels.py`):
the legacy three spellings catch **1 of 3**; the eight-spelling table catches
**3 of 3**; a correct allowlist is never flagged.

## 3. VCS and deployment artifacts → `vcs_exposure_probe`

Sources:
- PayloadsAllTheThings, Insecure Source Code Management —
  <https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Insecure%20Source%20Code%20Management>
- HackTricks 403/401 bypass page (the 403-where-404 nuance) —
  <https://hacktricks.wiki/en/pentesting-web/403-and-401-bypasses.html>

Four surfaces were added: `.svn/wc.db` (SQLite header), `.bzr/README`
(`Bazaar-NG`), `CVS/Entries` (revision lines) and `WEB-INF/web.xml`
(`<web-app>` / `<servlet>` + `<servlet-mapping>`).  A 403 where the control is
404 is reported as a `candidate`: the deny rule proves the path exists even
though the bytes are withheld, and a rule written for one VCS is routinely
forgotten for the next.

Measured on five surfaces: **1 of 5 before, 5 of 5 after**.

## 4. Left as dossiers

- **Server-side prototype pollution** — the published non-destructive
  confirmation pollutes a behavioural option (`status`, `json spaces`,
  `exposedHeaders`, `parameterLimit`) and reads the HTTP effect.  Those are
  process-global mutations: `Object.prototype` is shared by every request the
  process serves, so `status: 510` would break every response until restart.
  Manual only; the recipe is in
  `docs/CHECK_DOSSIER_sspp-and-swagger-ui-2026-11-23.md`.
- **Swagger UI `?url=` remote definition and Markdown DOM XSS** — needs an
  attacker-controlled document on a second origin plus a browser session.
- **CSRF bypass via domain confusion (cookie tossing)** — needs a second
  origin that can set a cookie for the target's parent domain; a real browser
  and a lab with two subdomains.

## 5. What was already covered

Host-header reset poisoning, debug-surface exposure, parameter tampering,
hidden schema fields (mass assignment), CSP weakness and API version rollback
already have code.  The archive review named them; the tool did not need a new
detector, and adding one would have been noise.

## 6. Sources that could not be used

NVD returns 403 to a plain client, `paper.seebug.org` returns 521, and the two
Positive Technologies hosts do not resolve from this network.  HackerOne
Hacktivity, Bugcrowd and Exploit-DB are reachable but their indexes carry no
report body in the HTML; they need a per-report read, which is the next round's
work rather than a claim of coverage here.
