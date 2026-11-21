# XSS — DOM-based

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. كلها تحتاج سياق
> متصفح: الحكم من grep مش دليل.

1. **hash → innerHTML.** `location.hash.slice(1)` is written to `innerHTML`. Signal: a marker in `#` appears as markup in the DOM. Expected: execution with no server round-trip.
2. **search → document.write.** A query parameter is passed to `document.write`. Signal: the marker becomes an element. Expected: execution during parse.
3. **search → eval.** A parameter is `eval`'d (feature flag parsing). Signal: `eval(` with the parameter in the bundle. Expected: arbitrary JS in page context.
4. **hash → jQuery selector.** `$(location.hash)` with a selector starting `#`. Signal: `#<img onerror=…>` reaches `$()`. Expected: HTML parsing by jQuery → execution.
5. **postMessage → innerHTML.** The handler writes `event.data` without checking `event.origin`. Signal: a message from another window changes the DOM. Expected: execution from any opener.
6. **document.referrer → innerHTML.** The referrer is printed as "you came from". Signal: a crafted referrer becomes markup. Expected: execution when the page loads from a link.
7. **window.name → innerHTML.** The name survives cross-origin navigation. Signal: setting `window.name` then navigating renders the payload. Expected: execution with no URL trace.
8. **localStorage → innerHTML.** A saved draft is rendered raw. Signal: a stored payload executes on reload. Expected: persistent client-side XSS.
9. **sessionStorage → eval.** A config blob is evaluated. Signal: the stored value reaches `eval`. Expected: execution in the tab's context.
10. **pathname → innerHTML.** A route segment is printed in a breadcrumb. Signal: `/x<img src=x onerror=…>` renders as an element. Expected: execution after client routing.
11. **hash → setTimeout(string).** A string argument to `setTimeout`. Signal: the timer argument is user input. Expected: execution when the timer fires.
12. **hash → setInterval(string).** Same with `setInterval`. Signal: repeated execution attempts. Expected: execution.
13. **hash → Function constructor.** `new Function(userInput)`. Signal: the constructor receives the parameter. Expected: execution.
14. **jQuery `.html()` with a parameter.** A widget renders a parameter with `.html()`. Signal: the marker is parsed. Expected: execution.
15. **Angular `$sce.trustAsHtml`.** The app trusts a query value. Signal: `ng-bind-html` renders the tag. Expected: execution inside Angular's sandbox-free trust.
16. **React `dangerouslySetInnerHTML`.** A route param feeds it. Signal: the DOM contains the element. Expected: execution after hydration.
17. **Vue `v-html`.** A route param feeds it. Signal: the marker becomes an element. Expected: execution.
18. **DOMPurify with `ALLOW_UNKNOWN_PROTOCOLS`.** The sanitiser allows `javascript:`. Signal: the option is in the bundle and the href survives. Expected: execution on click.
19. **Sanitiser namespace confusion.** Markup that is inert as HTML becomes active after re-serialisation (mXSS). Signal: the DOM differs from the sanitised string. Expected: execution after a framework re-render.
20. **Library gadget.** A UI library reads a `data-*` attribute and evaluates it. Signal: a crafted attribute triggers the gadget without any inline script. Expected: execution with a strict CSP.
21. **hash → insertAdjacentHTML.** A "scroll to section" feature. Signal: the marker is parsed next to an anchor. Expected: execution.
22. **hash → outerHTML.** A template replaces a node's outer HTML. Signal: the payload replaces the node. Expected: execution.
23. **title → innerHTML later.** `document.title = param` is safe, but a later widget reads the title and writes it to `innerHTML`. Signal: the value round-trips through the title. Expected: execution in the widget.
24. **hash → iframe src `javascript:`.** A preview frame takes the hash as src. Signal: the frame URL scheme is user-controlled. Expected: execution inside the frame origin.
25. **hash → anchor href then `.click()`.** An "open" button builds a link and clicks it. Signal: `javascript:` reaches the href. Expected: execution on the synthetic click.
26. **hash → form.action.** A search form's action is set from the hash. Signal: the form posts to a `javascript:` action. Expected: execution on submit.
27. **hash → img.src with a preset onerror.** The page already has an `onerror`; only the src is user-controlled. Signal: the src becomes a value that fails and fires the handler. Expected: execution.
28. **hash parsed as JSON → innerHTML.** `JSON.parse(decodeURIComponent(hash))` then render. Signal: the parsed value is written raw. Expected: execution.
29. **hash → base64 eval.** A "state" blob is base64-decoded and evaluated. Signal: the decode path reaches `eval`. Expected: execution.
30. **hash → location assignment with `javascript:`.** A router redirect. Signal: `location = hash` accepts the scheme. Expected: execution instead of navigation.
31. **DOM clobbering of form.action.** Injected markup creates `<form id=action>` so `form.action` resolves to an element. Signal: the script reads a clobbered global. Expected: the form posts to an attacker-chosen URL.
32. **DOM clobbering of script.src.** Injected `<img name=src>` changes a loader's `script.src`. Signal: the loader reads a clobbered property. Expected: the page loads an attacker bundle.
33. **Trusted Types absent.** The app has no `require-trusted-types-for 'script'`. Signal: `innerHTML` accepts strings. Expected: every DOM sink above is reachable; adding TT would block them.
34. **Service worker cache poisoning.** The page caches a response built from a DOM value. Signal: the cached entry contains the payload. Expected: execution on later navigations, even offline.
35. **history.pushState → render.** A router writes the state then renders it. Signal: the state value is printed raw after `popstate`. Expected: execution on back/forward.
36. **Hash → template literal in inline script.** The server inlines `var q = "${hash}"` from the URL fragment. Signal: the quote escapes the literal. Expected: execution at parse time.
37. **URL searchParams → `document.write` in a legacy widget.** An old analytics snippet writes a parameter. Signal: the marker becomes markup. Expected: execution before the app boots.
