# Information disclosure — round 3 (sourced)

> Real reports and advisories, abstracted. Nothing here is fetched from a live
> target; the references are public documents.

1. **Source map with `sourcesContent`.** The production bundle references a
   `.js.map` whose `sourcesContent` array holds the original TypeScript. Signal:
   the map is reachable without a session and embedded sources are non-empty.
   Expected: full original source, comments and internal paths. Source:
   <https://hackerone.com/reports/2308654> and
   <https://blog.sentry.security/abusing-exposed-sourcemaps>

2. **Source map without embedded content.** The map has no `sourcesContent` but
   still lists `sources`, `file` and `sourceRoot`. Signal: file and directory
   names of the original project. Expected: an architecture map and hidden
   route names. Source: <https://blog.sentry.security/abusing-exposed-sourcemaps>

3. **Extension package ships its maps.** A distributed desktop extension keeps
   `*.js.map` next to the bundled code, and the map contains the original
   source of a closed product. Signal: the map ships in the package and has
   `sourcesContent`. Expected: proprietary source disclosure (a paid report in
   the referenced case). Source:
   <https://note.com/pnd3871/n/n9603c141266e?hl=en>

4. **Build output published by mistake.** A framework's production build
   directory (including maps) is copied to the web root. Signal: the map's
   `file` names a bundle the site actually serves. Expected: source disclosure
   of the current release, not a stale artefact. Source:
   <https://hackindex.io/services/web/vulnerability-discovery/source-map-exposure>

5. **Traversal through `sourceMappingURL`.** A build tool that auto-loads a
   previous map follows a `sourceMappingURL` with `../` and folds another
   project's `.map` into the output. Signal: the emitted map contains sources
   from outside the input directory. Expected: arbitrary `.map` disclosure, and
   source disclosure of a second project. Source:
   <https://github.com/advisories/ghsa-r28c-9q8g-f849> (CVE-2026-73646).

6. **Stack trace with environment values.** A 500 page prints the exception,
   the framework version and the values of configuration keys. Signal: the body
   contains a stack frame and a key name, not just an error code. Expected:
   database host, internal paths and sometimes credentials. Source:
   <https://portswigger.net/web-security/information-disclosure>

7. **Backup copy of a live script.** `app.js.bak` or `app.js~` is served next to
   the minified bundle and contains the unminified logic. Signal: the backup has
   the same content type and a larger body than the live asset. Expected: source
   disclosure without any map. Source:
   <https://portswigger.net/web-security/information-disclosure>

8. **Username enumeration by response shape.** A failed login for a known
   account and an unknown one differ in status, message or timing. Signal: a
   stable difference across repeated anonymous attempts, with the same password
   both times. Expected: a list of valid accounts for credential stuffing.
   Source: <https://portswigger.net/web-security/authentication>
