# Source code disclosure

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **`.git/HEAD` readable.** Signal: `ref: refs/heads/main`. Expected: full source via `objects/`.
2. **`.git/index` readable.** Signal: a binary index with file names. Expected: file list and hashes.
3. **`.git/config` readable.** Signal: remote URLs and credentials. Expected: repository access.
4. **`.svn/entries`.** Signal: an entries file. Expected: source recovery.
5. **`.hg/requires`.** Signal: a requirements list. Expected: history recovery.
6. **Backup with source.** `index.php.bak`. Signal: PHP source in the body. Expected: code review for secrets and logic.
7. **Editor swap.** `index.php.swp`. Signal: a Vim swap header. Expected: partial source.
8. **Source map.** `app.js.map` with `sourcesContent`. Signal: original sources. Expected: full front-end code.
9. **`composer.json`/`package.json` served.** Signal: dependency versions. Expected: CVE targeting.
10. **`web.config`/`appsettings.json`.** Signal: connection strings. Expected: DB/cloud access.
11. **`Dockerfile` served.** Signal: build steps and secrets. Expected: registry or env access.
12. **`.env` served.** Signal: keys. Expected: secret reuse.
13. **Directory listing of a source dir.** Signal: `.php` files listed. Expected: download.
14. **PHP filter wrapper.** `php://filter/convert.base64-encode/resource=index`. Signal: base64 source. Expected: read.
15. **Template source via traversal.** Signal: template file content. Expected: logic and secrets.
16. **Error with a code fragment.** A parse error prints the line. Signal: a code line in the message. Expected: partial source.
17. **Debug page with source.** A framework debug page shows the file. Signal: a code excerpt. Expected: source.
18. **`.DS_Store`.** Signal: file names. Expected: hidden paths.
19. **`Thumbs.db`.** Signal: names. Expected: the same.
20. **`.idea/workspace.xml`.** Signal: local paths and run configs. Expected: internal paths.
21. **`sitemap.xml` with dev paths.** Signal: staging URLs. Expected: a weaker environment.
22. **`robots.txt` naming admin paths.** Signal: `Disallow` entries. Expected: route discovery.
23. **`CHANGELOG` with security notes.** Signal: "fixed auth bypass in…". Expected: targeting an unpatched instance.
24. **`README` with setup commands.** Signal: default credentials. Expected: login.
25. **Negative control.** VCS directories return 404, backups are blocked, maps are absent. Signal: no source-like body. Expected: no finding.
