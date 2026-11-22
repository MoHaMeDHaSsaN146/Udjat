# File handling — round 3 (sourced)

> Real CVEs and Academy material, abstracted. Writes and reads outside the
> document root are **dossiers**; nothing here is executed automatically.

1. **Path normalization bypass.** A server decodes `%2e%2e` one character at a
   time, so an encoded traversal passes the check and maps outside the alias
   directory. Signal: a file outside the document root is returned with its
   real content type. Expected: arbitrary file read, and RCE when CGI is
   enabled. Source: <https://www.cve.org/CVERecord?id=CVE-2021-41773> and
   <https://hackerone.com/reports/1394916>

2. **Incomplete traversal fix.** The first patch blocks one encoding but not a
   second form, so the same class survives the update. Signal: the patched
   build still returns a file for a differently encoded traversal. Expected:
   the same disclosure on a "fixed" version. Source:
   <https://hackerone.com/reports/1400238> (CVE-2021-42013).

3. **Archive entry traversal ("Zip Slip").** An archive entry named
   `../../…/file` is extracted without normalizing the destination, so the
   write lands outside the extraction directory. Signal: a file appears outside
   the target directory after extraction. Expected: arbitrary file write, often
   RCE through a startup script. Source:
   <https://nvd.nist.gov/vuln/detail/cve-2018-1002200> and
   <https://github.com/snyk/zip-slip-vulnerability>

4. **Archive library variant.** The same traversal exists in a different
   language's extraction library, with its own CVE. Signal: the archive entry
   name contains `../` and the extracted path is not canonicalized. Expected:
   the same arbitrary write on that stack. Source:
   <https://github.com/snyk/zip-slip-vulnerability> (CVE-2018-1002203 for the
   JavaScript `unzipper` case).

5. **Path confusion is not traversal.** The origin abstracts `/account/extra`
   to `/account` while the cache treats it as a file; the bug is the mapping
   difference, not a `..` escape. Signal: the extra segment is ignored by the
   application but not by the cache. Expected: cache deception. Source:
   <https://owasp.org/www-project-web-security-testing-guide/> (WSTG CONF-13,
   path confusion).

6. **SVG upload served inline.** The upload is accepted as an image and served
   with `image/svg+xml` and no `Content-Disposition`, so its script runs on the
   application origin. Signal: the stored file is fetched with an SVG content
   type and executes in the browser. Expected: stored XSS from a "profile
   picture". Source: <https://portswigger.net/web-security/file-upload>

7. **Uploaded configuration file changes handler mapping.** A `.htaccess` (or
   equivalent) file is accepted into a served directory; the server then
   executes a second uploaded file as code. Signal: the previously inert upload
   is requested through a new handler. Expected: RCE from two uploads. Source:
   <https://portswigger.net/web-security/file-upload>

8. **XSLT `document()` reads local files.** A stylesheet supplied by the user
   can call `document('file:///…')` when the processor allows it. Signal: the
   rendered output contains content of a file the stylesheet named. Expected:
   local file disclosure, and RCE when extension functions are enabled.
   Source: OWASP WSTG INJT-27 (server-side document rendering), as classified in
   `Agent Talk/11-20-2026/agent2-source-owasp-coverage.md`. **Dossier**: the
   fetch is the state-changing half and is never automated.
