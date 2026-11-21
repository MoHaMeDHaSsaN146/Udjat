# Unrestricted file upload

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. التنفيذ على
> السيرفر state-changing → dossier؛ الفحص الآمن يقتصر على قبول النوع/الاسم.

1. **`.php` accepted and executed.** The upload takes any extension. Signal: the stored file is served by the PHP handler. Expected: code execution.
2. **`.phtml`/`.php5`/`.phar`.** Only `.php` is blocked. Signal: the alternate extension executes. Expected: the same.
3. **Case variation.** `.PHP` passes a case-sensitive blacklist. Signal: executed on a case-insensitive filesystem. Expected: the same.
4. **Double extension.** `shell.php.jpg` executed by Apache with a misconfigured handler. Signal: the file runs. Expected: the same.
5. **Trailing dot/space.** `shell.php.` stored as `shell.php` on Windows. Signal: the normalised name executes. Expected: the same.
6. **Null byte in the name.** `shell.php%00.jpg`. Signal: the stored name truncates at NUL on old stacks. Expected: the same.
7. **Content-Type only check.** The server trusts the multipart type. Signal: a PHP body sent as `image/png` is accepted. Expected: stored and possibly executed.
8. **Magic-byte only check.** A valid GIF header followed by PHP. Signal: accepted as an image. Expected: execution if the extension is honoured.
9. **Polyglot image.** A valid JPEG with an embedded script. Signal: the image renders and the script is in the file. Expected: XSS when served inline, or execution in some handlers.
10. **SVG with script.** Accepted as an image and served inline. Signal: `<script>` inside the SVG. Expected: stored XSS on the asset origin.
11. **HTML uploaded.** `.html` accepted. Signal: served as `text/html`. Expected: XSS on the app origin, and a phishing page.
12. **JS uploaded.** `.js` accepted and served. Signal: a script tag can load it. Expected: XSS through a trusted asset host.
13. **`.htaccess` uploaded.** Signal: the file is stored in a served directory. Expected: rewrite rules that execute other uploads.
14. **`web.config` uploaded.** Signal: accepted on IIS. Expected: handler remapping → execution.
15. **Filename traversal.** `../../web/shell.php`. Signal: the stored path escapes the upload dir. Expected: write into a served directory.
16. **Absolute path in the name.** `/var/www/shell.php`. Signal: the path is honoured. Expected: arbitrary write.
17. **Filename with a semicolon.** `shell.php;.jpg`. Signal: the handler takes the part before `;`. Expected: execution.
18. **Unicode normalisation of the extension.** A fullwidth `.php`. Signal: normalised after the check. Expected: execution.
19. **Double extension with an alternate separator.** `shell.php:.jpg` (Windows ADS). Signal: the stream name is stored. Expected: execution or hidden content.
20. **Zip upload extracted.** A zip with `../` entries. Signal: files land outside the target. Expected: zip slip (see that file).
21. **Archive bomb.** A small zip expands hugely. Signal: disk fills. Expected: DoS.
22. **Image re-encode skipped.** The "image" is stored as-is. Signal: the bytes are unchanged. Expected: payload survives.
23. **Image re-encode bypass via metadata.** The payload sits in EXIF and a later step writes it into HTML. Signal: the metadata appears in the page. Expected: XSS.
24. **Filename reflected unescaped.** The name is printed in the "uploaded" message. Signal: a tag in the name executes. Expected: reflected XSS.
25. **Filename stored and rendered in a list.** Signal: stored XSS in the file manager.
26. **Content-Disposition inline.** The download serves inline with a user-controlled type. Signal: `inline` plus `text/html`. Expected: XSS on the file origin.
27. **No `X-Content-Type-Options`.** Signal: the asset is sniffed as HTML. Expected: XSS from a text upload.
28. **Upload to a path served by a different vhost.** Signal: the file is reachable on a subdomain with a weaker CSP. Expected: XSS with a trusted origin.
29. **Quota not enforced.** Signal: unlimited uploads. Expected: storage exhaustion.
30. **Upload without auth.** Signal: the endpoint accepts anonymous multipart. Expected: anonymous hosting of malicious content.
31. **Upload with another user's id.** `owner=other`. Signal: the file lands in their account. Expected: planting content.
32. **Replace another user's file.** A predictable stored name overwrites. Signal: the target file changes. Expected: content substitution.
33. **Race in the name check.** Two uploads with the same name. Signal: one overwrites the other. Expected: substitution.
34. **Symlink upload.** An archive or a crafted name creates a symlink. Signal: the link points outside. Expected: read/write outside the root.
35. **Executable upload.** `.exe`/`.sh` accepted and downloadable. Signal: served with a binary type. Expected: malware distribution from a trusted host.
36. **PDF with JavaScript.** Accepted and served inline. Signal: `/OpenAction` in the file. Expected: execution in a permissive viewer.
37. **HTML in an SVG in an image tag.** Signal: the SVG is served as `image/svg+xml` and rendered as a document when opened directly. Expected: XSS.
38. **Upload endpoint accepts a URL.** "Import from URL" fetches an internal address. Signal: the server fetches it. Expected: SSRF (see that class).
39. **File type inferred from the name only.** A PHP file named `.txt` is served as text. Signal: the body is readable. Expected: source disclosure of other users' uploads.
40. **Negative control.** Type checked by content, name normalised, stored outside the web root, served with `Content-Disposition: attachment` and `nosniff`. Signal: every bypass above fails. Expected: no finding.
