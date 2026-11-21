# DOM Clobbering

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. تحتاج نقطة حقن
> HTML + كود يقرأ global/`document` بالاسم.

1. **`id` clobbers a config global.** The page reads `window.config.apiBase`. Injected `<a id=config>` makes `config` an element. Signal: `config.apiBase` is `undefined` and requests go to a relative path. Expected: traffic redirected to the attacker's origin.
2. **`<img name=…>` clobbers `document.x`.** The script reads `document.endpoint`. Signal: the property resolves to the element. Expected: a wrong endpoint is used.
3. **Form clobbering of `form.action`.** Injected `<form id=action>` shadows the form's action property. Signal: `form.action` is an element, not a URL. Expected: submission goes to the attacker-controlled base.
4. **`<input name=action>` inside a form.** The named input shadows `form.action`. Signal: the property is an element. Expected: the same redirect with only an input injection.
5. **Clobber `document.body`.** Injected `<img name=body>` shadows it in some parsers. Signal: the script's body reference breaks. Expected: fallback path that skips a check.
6. **Clobber `document.querySelector`.** An element with `id=querySelector` shadows the method. Signal: calling it throws, and the error path runs. Expected: the guard is skipped.
7. **Clobber `window.name`.** Injected `<iframe name=…>` sets `window.name` on navigation. Signal: the value survives a cross-origin hop. Expected: data injection into a name-reading sink.
8. **Clobber `location`.** `document.location` cannot be replaced, but a global named `location` can shadow in some scopes. Signal: the script uses a bare `location`. Expected: the assignment goes to the element.
9. **Clobber a loader's `src`.** `<img name=src>` shadows `script.src`. Signal: the loader reads an element. Expected: the bundle URL becomes `undefined` and a fallback loads.
10. **Clobber `dataset`.** `<img id=dataset>` shadows an element's dataset read. Signal: the read returns an element. Expected: config values become element strings.
11. **Clobber `attributes`.** `<img name=attributes>` shadows the property. Signal: the iteration breaks. Expected: a bypass of attribute-based validation.
12. **Clobber `children`.** Same idea on a container. Signal: `children.length` is wrong. Expected: a loop processes attacker markup as trusted.
13. **Clobber `firstChild`.** Injected markup becomes the first child. Signal: the code picks the attacker node. Expected: the attacker controls the "trusted" node.
14. **Clobber `href` on a base.** `<a id=base>` shadows `base.href`. Signal: relative resolution changes. Expected: assets from the attacker.
15. **Clobber `currentScript`.** `<script id=currentScript>` shadows it in some engines. Signal: `document.currentScript` resolves to an element the attacker placed. Expected: the loader trusts attacker-controlled attributes.
16. **Clobber `cookie`.** Not possible via `document.cookie`, but a global `cookie` variable can be shadowed. Signal: the script reads a bare `cookie`. Expected: the value is an element, so the check passes trivially.
17. **Clobber `token`.** A global `token` from an element with `id=token`. Signal: the script sends `[object HTMLDivElement]`. Expected: the server may accept it or fail open.
18. **Clobber `role`.** A global `role` read from `id=role`. Signal: the authorization branch compares an element. Expected: comparison fails open to admin.
19. **Two-element clobbering.** `<a id=x><a id=x>` makes `x` a collection; `x.href` is undefined. Signal: the property read differs from the single-element case. Expected: a bypass only when two nodes exist.
20. **Nested clobbering.** `<form id=x><input name=y>` gives `x.y`. Signal: a two-level property read resolves. Expected: deep config injection.
21. **Clobber inside SVG.** `<svg id=config>` — SVG elements participate in the named-access map. Signal: `window.config` is an SVG element. Expected: the same clobber with a different namespace.
22. **Negative control.** The script reads `document.getElementById("config")` and validates the type. Signal: an injected element fails the check. Expected: no finding.
