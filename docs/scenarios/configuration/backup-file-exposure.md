# Sensitive file / backup exposure

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **`.git/HEAD`.** Signal: `ref: refs/heads/main`. Expected: repository reconstruction via `objects/`.
2. **`.git/config`.** Signal: remote URLs with embedded credentials. Expected: source host access.
3. **`.svn/entries`.** Signal: an XML/text entries file. Expected: source recovery.
4. **`.hg/requires`.** Signal: a list of requirements. Expected: Mercurial history recovery.
5. **`.env`.** Signal: `DB_PASSWORD=`, `APP_KEY=`. Expected: secret reuse.
6. **`.env.local` / `.env.production`.** Signal: environment-specific secrets. Expected: production access.
7. **`config.php.bak`.** Signal: PHP source with credentials. Expected: DB and mail credentials.
8. **`config.php~`.** Editor backup. Signal: same source, different suffix. Expected: same.
9. **`web.config`.** Signal: XML with connection strings. Expected: DB access.
10. **`appsettings.json`.** Signal: JSON with connection strings and keys. Expected: cloud and DB access.
11. **`docker-compose.yml`.** Signal: service definitions with env values. Expected: internal topology.
12. **`Dockerfile`.** Signal: build steps and secrets in `ARG`. Expected: registry access.
13. **`.dockerignore`/`.npmrc`.** Signal: registry tokens in `.npmrc`. Expected: package publishing.
14. **`id_rsa`.** Signal: a private key block. Expected: SSH access.
15. **`*.pem` / `*.pfx`.** Signal: certificate bundles with keys. Expected: TLS impersonation.
16. **`backup.zip` / `site.tar.gz`.** Signal: a downloadable archive. Expected: full source.
17. **`db.sql` / `dump.sql`.** Signal: `INSERT INTO` statements. Expected: full data.
18. **`phpinfo.php`.** Signal: the PHP info page. Expected: paths, modules, env.
19. **`server-status`.** Signal: Apache status page. Expected: active requests with URLs.
20. **`elmah.axd`.** Signal: .NET error log. Expected: stack traces with secrets.
21. **`trace.axd`.** Signal: request trace list. Expected: headers and cookies.
22. **`swagger.json` / `openapi.json`.** Signal: the API spec. Expected: every route and parameter.
23. **`graphql.schema`.** Signal: an SDL dump. Expected: full schema without introspection.
24. **`package-lock.json` served.** Signal: dependency versions. Expected: known-CVE targeting.
25. **`composer.lock`.** Signal: PHP dependency versions. Expected: same.
26. **Source maps.** `app.js.map`. Signal: `sourcesContent` in the map. Expected: original source.
27. **`.DS_Store`.** Signal: a binary listing of filenames. Expected: hidden file names.
28. **`Thumbs.db`.** Signal: a Windows thumbnail cache. Expected: file names.
29. **Editor project files.** `.idea/workspace.xml`, `.vscode/settings.json`. Signal: local paths and tokens. Expected: internal paths.
30. **Log files.** `error.log`, `debug.log`. Signal: paths, tokens, SQL. Expected: credentials and structure.
31. **`.htpasswd`.** Signal: hashed credentials. Expected: offline cracking.
32. **`web.xml` / `application.properties`.** Signal: Java config with datasource creds. Expected: DB access.
33. **`robots.txt` naming secrets.** Signal: `Disallow: /internal-notes`. Expected: a map to sensitive paths.
34. **`sitemap.xml` with admin paths.** Signal: entries under `/admin`. Expected: route discovery.
35. **Negative control.** All variants return a generic 404 with identical body and length. Signal: no differential. Expected: no finding — a soft 404 must not be reported.
