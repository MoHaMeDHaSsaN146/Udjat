# Clickjacking

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **No XFO, no CSP, action page.** A page with a "transfer" button sends neither header. Signal: the response has no `X-Frame-Options` and no `frame-ancestors`. Expected: a transparent iframe over a decoy button performs the action.
2. **Login page protected, action page not.** Only the login sets `DENY`. Signal: the post-login page has neither header. Expected: the interesting page is the unprotected one.
3. **SAMEORIGIN on the app, attacker on a sibling.** `SAMEORIGIN` blocks a different origin, but a sibling subdomain that hosts user content is a different origin too. Signal: user HTML on the sibling can frame the app only if the header is absent there. Expected: confirm per-host, not per-app.
4. **ALLOW-FROM.** The header is `ALLOW-FROM https://partner`. Signal: modern browsers ignore the directive entirely. Expected: the page is frameable by anyone.
5. **frame-ancestors wildcard.** CSP contains `frame-ancestors *`. Signal: the directive exists but allows all. Expected: framing works; a scanner that only greps for "frame-ancestors" is wrong.
6. **frame-ancestors with a scheme wildcard.** `frame-ancestors https:`. Signal: any HTTPS site may frame. Expected: framing from an attacker HTTPS page.
7. **Nested framing.** A framebuster checks `top !== self` and breaks out, but a second iframe isolates it. Signal: the page loads inside two levels and the buster only reloads the inner frame. Expected: the outer frame keeps the page in place.
8. **Framebuster suppressed by sandbox.** `sandbox="allow-scripts"` on the attacker iframe blocks top navigation. Signal: the buster's `top.location` assignment throws. Expected: the page stays framed.
9. **Framebuster suppressed by onbeforeunload.** The buster navigates away, but a `beforeunload` dialog stalls it. Signal: the dialog appears repeatedly. Expected: the user gives up and clicks the framed button.
10. **Opacity overlay.** The iframe is fully transparent over a "play" button. Signal: the click coordinates map to the framed control. Expected: one click performs the action.
11. **Cursorjacking.** A fake cursor is drawn offset from the real one. Signal: the visible cursor and the real pointer disagree. Expected: the user clicks a different control than they see.
12. **Drag-and-drop jacking.** The user drags text into a framed field. Signal: the drop target is the iframe. Expected: attacker-controlled content lands in a victim field.
13. **Rapid clickjacking.** Two clicks in quick succession, the first enabling the second. Signal: the UI requires two confirmations; both land on the iframe. Expected: the destructive action completes.
14. **Double-click jacking.** A double click on a decoy selects text inside the frame. Signal: `user-select` and z-index allow it. Expected: a selection plus a click triggers the action.
15. **Zoom/scale alignment.** CSS `transform: scale()` aligns the target button under the decoy. Signal: the iframe is scaled, not just positioned. Expected: precise clicks without visible offset.
16. **Pointer-events overlay.** An overlay with `pointer-events:none` passes clicks through while showing decoy content. Signal: the decoy is visible, the iframe receives the click. Expected: silent action.
17. **Tapjacking on mobile.** A toast or overlay covers the confirm button. Signal: the touch lands on the framed control. Expected: an unintended confirmation on a phone.
18. **OAuth consent framed.** The authorize page can be framed. Signal: no headers on the consent screen. Expected: the victim grants access to the attacker's client.
19. **2FA disable framed.** The security settings page is frameable. Signal: no headers on the settings route. Expected: the second factor is removed with one click.
20. **Permission grant framed.** A camera/location prompt page is frameable. Signal: no headers. Expected: permissions granted to the attacker's origin through a framed flow.
21. **Payment confirmation framed.** The "pay" step is frameable. Signal: no headers on the checkout confirm route. Expected: a charge the user never intended.
22. **Delete-account framed.** The dangerous action sits behind a single button. Signal: no headers and no re-auth. Expected: account deletion by one click.
23. **Share/export framed.** A "share publicly" toggle is frameable. Signal: no headers on the share dialog. Expected: private data becomes public.
24. **Admin panel framed.** The staff console has no headers. Signal: no `frame-ancestors` on admin routes. Expected: an admin visiting a decoy performs staff actions.
25. **Clickjacking plus tabnabbing.** The framed page opens a new tab that the attacker then rewrites. Signal: `target=_blank` without `noopener` inside the frame. Expected: the victim's new tab becomes a phishing page.
26. **History manipulation to hide the URL.** The attacker pushes a state so the address bar shows the trusted host. Signal: the visible URL differs from the framed content. Expected: the victim trusts the page.
27. **SVG-based overlay.** The decoy is an SVG with a foreignObject iframe. Signal: the frame is embedded inside SVG. Expected: the same click theft with different markup.
28. **Frame the error page.** The 404/500 template lacks headers. Signal: no headers on error responses. Expected: a framed error page that asks for credentials.
29. **Frame the password-reset page.** The reset form is frameable. Signal: no headers on the reset route. Expected: the victim submits a new password chosen by the attacker (with a prefilled field).
30. **Negative control.** `frame-ancestors 'none'` plus `X-Frame-Options: DENY`. Signal: both present. Expected: no finding — the check must stay quiet here.
