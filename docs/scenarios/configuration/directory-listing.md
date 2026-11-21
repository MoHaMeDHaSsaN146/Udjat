# Directory listing

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Apache autoindex on `/uploads/`.** Signal: `<title>Index of /uploads</title>` and `[DIR]` rows. Expected: every user file enumerable.
2. **nginx autoindex on `/backup/`.** Signal: `<pre><a href="...">` list. Expected: database dumps downloadable.
3. **IIS directory browsing.** Signal: `<pre><A HREF=...>` with `[To Parent Directory]`. Expected: file listing.
4. **Tomcat default listing.** Signal: the directory list with `Name Size Last Modified`. Expected: deployed apps enumerated.
5. **Listing behind a login.** The index requires a session but the files do not. Signal: direct file URLs return 200 without a cookie. Expected: auth bypass by URL guessing.
6. **Listing with `.git` present.** Signal: a `.git` row in the index. Expected: source recovery.
7. **Listing with editor backups.** `file.php~`, `file.php.swp`. Signal: those names in the index. Expected: source disclosure.
8. **Listing with SQL dumps.** `dump.sql`, `backup-2026.sql`. Signal: listed. Expected: full data.
9. **Listing with keys.** `id_rsa`, `server.key`. Signal: listed. Expected: authentication bypass.
10. **Listing with logs.** `access.log`. Signal: listed. Expected: tokens and paths in logs.
11. **Listing of a cache directory.** `cache/` exposes rendered pages. Signal: HTML files listed. Expected: other users' pages.
12. **Listing of a temp upload directory.** Signal: files from other sessions. Expected: cross-tenant file access.
13. **Listing paginated.** The index only shows 100 rows. Signal: `?C=N;O=D` sorting links. Expected: the rest of the directory.
14. **Listing JSON API.** `/files?list=1` returns names as JSON. Signal: a JSON array of file names. Expected: easy enumeration.
15. **Listing through WebDAV.** `PROPFIND` with `Depth: 1`. Signal: a 207 multistatus body. Expected: full listing even when the HTML index is off.
16. **Listing through a search endpoint.** A file search returns everything for `*`. Signal: the result set equals the directory. Expected: enumeration without an index page.
17. **Listing exposed by a rewrite.** `/static` → `/static/` shows the index. Signal: a 301 then an index. Expected: listing at a path the scanner did not try.
18. **Listing of an S3-compatible bucket.** Signal: XML with `<Key>` entries. Expected: object download.
19. **Listing of a CDN origin.** Signal: origin responds with an index when hit directly. Expected: bypass of CDN protections.
20. **Listing with a source map.** `app.js.map` listed. Signal: `.map` in the index. Expected: full front-end source.
21. **Listing of a package registry.** `/npm/` lists tarballs. Signal: package names. Expected: dependency confusion surface.
22. **Listing of a CI artifact store.** Signal: build artifacts listed. Expected: secrets in artifacts.
23. **Listing of a database admin UI.** Signal: a table list. Expected: data access if unauthenticated.
24. **Listing of a mail spool.** Signal: `.eml` files. Expected: message content.
25. **Negative control.** A custom 404 for directories and `autoindex off`. Signal: 403/404 with no entries. Expected: no finding.
