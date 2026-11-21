# Zip slip

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الكتابة خارج
> المجلد هي الإشارة؛ التنفيذ الكامل state-changing → dossier.

1. **`../` in an entry name.** A zip entry `../../app/shell.php`. Signal: the file appears outside the extract dir. Expected: arbitrary write.
2. **Absolute entry path.** `/etc/cron.d/x`. Signal: written at the absolute path. Expected: privilege escalation on the host.
3. **Windows drive path.** `C:\inetpub\wwwroot\x.aspx`. Signal: written there. Expected: execution.
4. **Backslash separators.** `..\..\x`. Signal: normalised on Windows. Expected: the same.
5. **Mixed separators.** `..\/..\/x`. Signal: normalised. Expected: the same.
6. **Encoded entry name.** `%2e%2e%2fx`. Signal: decoded by the extractor. Expected: the same.
7. **Unicode dot.** A fullwidth dot normalised later. Signal: the path resolves. Expected: the same.
8. **Nested archive.** A zip inside a zip with traversal entries. Signal: the inner extract runs too. Expected: the same, one layer deeper.
9. **Symlink entry.** The archive contains a symlink to `/`. Signal: subsequent entries write through the link. Expected: arbitrary write.
10. **Hardlink entry.** The same with a hard link. Signal: a file outside is overwritten. Expected: the same.
11. **Entry with a trailing slash then a file.** Directory creation outside, then a file inside it. Signal: the directory exists outside. Expected: write.
12. **Long path to bypass a prefix check.** A path that normalises outside after truncation. Signal: the check sees the prefix. Expected: the same.
13. **Case-insensitive filesystem.** `../../App/Shell.php` overwrites `app/shell.php`. Signal: the target changes. Expected: code substitution.
14. **Overwrite a config.** `../../config/app.yml`. Signal: the config changes. Expected: takeover of the app's settings.
15. **Overwrite a cron job.** `../../etc/cron.d/backup`. Signal: the job is written. Expected: command execution as root.
16. **Overwrite an authorized_keys.** Signal: a new key is added. Expected: SSH access.
17. **Overwrite a `.htaccess`.** Signal: rewrite rules added. Expected: execution of other uploads.
18. **Overwrite a template.** Signal: the template renders the payload. Expected: RCE or XSS.
19. **Overwrite a service worker.** Signal: the SW file is replaced. Expected: persistent client-side control.
20. **Extract to a temp dir with a predictable name.** Signal: the path is guessable. Expected: a race with another user's extraction.
21. **Extract as root.** The service runs privileged. Signal: the written file is owned by root. Expected: full host compromise.
22. **Tar variant.** `tar` with `../` entries or a symlink. Signal: the same. Expected: the same.
23. **7z/rar variant.** The extractor honours `..`. Signal: the same. Expected: the same.
24. **Quota bypass.** The extraction writes outside the counted directory. Signal: disk usage not attributed. Expected: storage exhaustion.
25. **Negative control.** Every entry is resolved and must stay under the target; symlinks are refused. Signal: the archive is rejected with a clear error. Expected: no finding.
