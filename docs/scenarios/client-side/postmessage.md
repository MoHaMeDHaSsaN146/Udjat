# postMessage abuse

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كلها تحتاج متصفح
> وسياق صفحة حقيقي.

1. **No origin check, navigation.** The handler does `location = e.data.url`. Signal: a message from any window navigates the page. Expected: an open redirect that survives URL filters.
2. **No origin check, innerHTML.** The handler writes `e.data.html`. Signal: a message inserts markup. Expected: DOM XSS from any opener.
3. **Origin check with `indexOf`.** `e.origin.indexOf("trusted")`. Signal: `trusted.other.example` passes. Expected: a lookalike origin injects.
4. **Origin check with `startsWith`.** `e.origin.startsWith("https://trusted")`. Signal: `https://trusted.other.example` passes. Expected: same.
5. **Origin check against `e.origin` after a redirect.** The frame is navigated to an attacker page that then posts. Signal: the check compares against the *current* frame origin. Expected: the attacker page is now the sender.
6. **Wildcard targetOrigin.** `postMessage(data, "*")` sends secrets to any opener. Signal: the second argument is `*`. Expected: any site that frames the page reads the data.
7. **Token leak to opener.** The page posts an access token to `window.opener`. Signal: the message body contains a token. Expected: the opener harvests it.
8. **Broadcast without origin filter.** A widget posts state to all frames. Signal: `window.parent.postMessage(..., "*")`. Expected: an attacker frame learns the state.
9. **Handler trusts `e.data` type.** It assumes an object and reads `e.data.cmd`; a string throws or coerces. Signal: sending a string changes behaviour. Expected: a bypass of the command allowlist.
10. **Command dispatch.** `switch(e.data.action)` with `action:"navigate"`. Signal: the handler implements privileged actions. Expected: the frame drives the parent UI.
11. **`eval` of message data.** The handler evaluates a message field. Signal: `eval(` on `e.data`. Expected: arbitrary JS in the page.
12. **Function call by name.** `window[e.data.fn](e.data.arg)`. Signal: the handler indexes `window` with attacker input. Expected: calling privileged globals.
13. **Prototype pollution via message.** The handler merges `e.data` into an object. Signal: a `__proto__` key in the message reaches a merge. Expected: client-side prototype pollution.
14. **Storage write from message.** The handler writes `e.data` to `localStorage`. Signal: attacker-controlled persistence. Expected: stored XSS on next load if a sink reads it.
15. **Message triggers a fetch.** The handler fetches `e.data.url` with credentials. Signal: the URL is attacker-controlled. Expected: CSRF-like reads with the page's cookies.
16. **Message triggers a form post.** The handler submits a form built from the message. Signal: action and fields come from `e.data`. Expected: a state change driven from another window.
17. **Origin allowlist too broad.** `["https://a.example", "https://b.example"]` where one hosts user content. Signal: the allowlisted origin serves user HTML. Expected: user content posts privileged messages.
18. **Origin checked, source not.** The handler verifies `e.origin` but replies to `e.source` with data. Signal: the reply goes to whatever window sent the message. Expected: a malicious frame receives the response.
19. **Nested frame relay.** A trusted frame relays messages without re-checking. Signal: the parent trusts the relay, the relay trusts everyone. Expected: the check is defeated one hop away.
20. **`messageerror` ignored.** The handler falls back to a permissive path on error. Signal: malformed messages hit the fallback. Expected: a bypass with a crafted payload.
21. **Sandbox escape via message.** A sandboxed frame posts a "resize" message that the parent applies to `style`. Signal: CSS injection from the message. Expected: UI redressing inside the parent.
22. **Handler runs before origin check.** The code touches `e.data` then checks `e.origin`. Signal: side effects occur before the guard. Expected: partial exploitation even when the guard exists.
23. **Origin compared to `document.referrer`.** The check uses the referrer, which the sender controls. Signal: a crafted referrer passes. Expected: bypass.
24. **Message opens a popup.** The handler calls `window.open(e.data.url)`. Signal: the URL is attacker-controlled. Expected: a popup with `opener` access back.
25. **Message sets `document.domain`.** The handler relaxes the origin. Signal: `document.domain = e.data.domain`. Expected: the frame joins a broader origin.
26. **Message registers a service worker.** The handler passes a URL from the message. Signal: `serviceWorker.register(e.data.sw)`. Expected: persistent interception of the origin.
27. **Message disables a security control.** `action:"disable-2fa"` handled without re-auth. Signal: the handler implements it. Expected: a framed page disables the factor.
28. **Message leaks form values.** The handler posts the current form state to the opener. Signal: the payload includes field values. Expected: credential harvesting.
29. **Target origin computed from input.** `postMessage(data, e.data.origin)`. Signal: the destination comes from the message. Expected: secrets sent to the attacker.
30. **Negative control.** The handler checks `e.origin === "https://trusted.example"` and ignores anything else. Signal: a message from another origin has no effect. Expected: no finding.
