# Reverse tabnabbing

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كلها تُكتشف من
> HTML ثابت: `target="_blank"` بلا `rel="noopener"` على رابط يذهب لمصدر آخر.

1. **Plain `_blank` to a third party.** A footer link opens a partner site in a new tab without `rel`. Signal: `target="_blank"` and no `rel="noopener"`. Expected: the new tab can rewrite the original page.
2. **`rel="noreferrer"` present.** `noreferrer` implies `noopener` in modern browsers. Signal: the rel attribute exists with `noreferrer`. Expected: no finding — the check must not flag it.
3. **`rel="noopener"` present.** Signal: explicit. Expected: no finding.
4. **User-supplied link.** A profile or comment allows a URL rendered as a link with `_blank`. Signal: the `rel` is fixed but the href is user-controlled. Expected: a user can tabnab another user.
5. **Markdown-generated links.** The renderer adds `target="_blank"` globally. Signal: every link in user content opens a new tab without `noopener`. Expected: a stored tabnabbing primitive.
6. **Link inside an email template.** The HTML email uses `_blank` for the "view in browser" link. Signal: no rel in the email source. Expected: tabnabbing from a trusted email, if the mail client exposes `window.opener`.
7. **Link in an OAuth consent screen.** A "learn more" link opens a new tab. Signal: no rel. Expected: the consent page can be replaced while the user reads the new tab.
8. **Link in a payment page.** "Terms" opens a new tab without rel. Signal: no rel on a page holding a session. Expected: the payment tab is rewritten to a phishing form.
9. **Admin console link.** A help link in the staff console. Signal: `_blank` with no rel on an authenticated page. Expected: the staff tab is replaced; the next action goes to the attacker.
10. **Iframe with `allow-top-navigation`.** A sandboxed iframe can navigate the top window. Signal: the sandbox attribute includes `allow-top-navigation`. Expected: embedded content redirects the parent.
11. **`window.open` without `noopener`.** JS opens a URL with `window.open(url)` and no features string. Signal: the opener reference is retained. Expected: the new window rewrites the opener.
12. **`window.open(url, "_blank")` with no third argument.** Same effect: `opener` is set. Signal: the call site. Expected: the child page controls the parent.
13. **`target="_blank"` on a form.** A form submits into a new tab. Signal: `<form target="_blank">` with no rel (forms do not accept rel). Expected: the result page can rewrite the opener.
14. **Link with `target` set by JS from a data attribute.** The attribute says `_blank`, the rel is not set. Signal: the rendered anchor has no rel. Expected: same as case 1, missed by static greps on templates.
15. **PDF or document link.** A link to an uploaded file opens a new tab. Signal: `_blank` and no rel; the file is user-uploaded. Expected: the uploaded document's viewer can rewrite the page.
16. **Redirect chain link.** The link points to an internal redirector that forwards externally. Signal: `_blank` on the first hop, no rel. Expected: tabnabbing after the redirect.
17. **`rel="opener"` explicitly set.** The developer opted in. Signal: `rel="opener"`. Expected: finding — intentional but dangerous.
18. **Multiple rel tokens.** `rel="nofollow noopener"`. Signal: `noopener` among the tokens. Expected: no finding.
19. **Legacy browser fallback.** The app targets a browser without implicit `noopener`. Signal: `_blank` and no rel on any link. Expected: exploitable there even where modern browsers are safe.
20. **Negative control.** All `_blank` links carry `rel="noopener noreferrer"`. Signal: consistent. Expected: no finding across the page.
