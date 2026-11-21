# Prototype Pollution — client-side

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**. الإثبات يحتاج
> سياق صفحة: `({}).x` بعد الحقن، مش مجرد وجود `__proto__` في الطلب.

1. **Query parser merge.** The router merges `?__proto__[x]=1` into a config object. Signal: `({}).x === "1"` in the console after load. Expected: global pollution visible to every script.
2. **`constructor[prototype]` path.** `?constructor[prototype][x]=1` bypasses a `__proto__` filter. Signal: the same global effect. Expected: the filter is incomplete.
3. **Dot-notation key.** `?__proto__.x=1` with a parser that splits on dots. Signal: pollution through a different syntax. Expected: same.
4. **JSON body merge.** The API merges a client-supplied object into defaults. Signal: a `__proto__` key in the body changes server or client defaults. Expected: the effect crosses the client/server boundary.
5. **Hash-based config.** `#__proto__[x]=1` parsed by the router. Signal: pollution from the fragment, which never reaches the server logs. Expected: silent pollution.
6. **localStorage merge.** A stored object is merged with defaults on boot. Signal: a crafted stored value pollutes. Expected: persistent pollution until storage is cleared.
7. **postMessage merge.** The handler merges `e.data`. Signal: a message pollutes. Expected: cross-window pollution.
8. **Deep merge library.** `lodash.merge` style recursion without key filtering. Signal: the merge walks into `__proto__`. Expected: classic pollution.
9. **`Object.assign` shallow copy.** `Object.assign({}, userInput)` does not pollute `__proto__` in modern engines, but a `constructor` key can. Signal: the copied object's `constructor` differs. Expected: a variant that survives hardened engines.
10. **Pollution changes `isAdmin`.** The auth check reads `user.isAdmin`, which inherits from `Object.prototype`. Signal: `isAdmin` becomes true without a user flag. Expected: privilege escalation in the UI and in client-side guards.
11. **Pollution disables sanitisation.** A library reads `Object.prototype.ALLOW_HTML`. Signal: the sanitiser becomes permissive. Expected: stored XSS becomes reachable.
12. **Pollution sets `innerHTML` defaults.** A widget reads a default from the prototype. Signal: a sink becomes attacker-controlled. Expected: DOM XSS without a direct source.
13. **Pollution sets `src`.** An image loader reads `Object.prototype.src`. Signal: requests go to the attacker. Expected: data exfiltration.
14. **Pollution sets `timeout`.** A fetch wrapper reads a default timeout. Signal: requests hang or skip. Expected: denial of service, or a race window.
15. **Pollution sets `headers`.** A request helper merges prototype headers. Signal: an extra header appears on every request. Expected: header injection into all calls.
16. **Pollution sets `status`.** A response validator reads `Object.prototype.status`. Signal: validation passes regardless. Expected: a client-side guard is disabled.
17. **Pollution sets `role`.** A router guard reads `route.role`. Signal: guards open. Expected: navigation to admin routes.
18. **Pollution via array index.** `?a[__proto__][x]=1` with a parser that treats arrays as objects. Signal: pollution through the array branch. Expected: a bypass of object-only filters.
19. **Pollution via `toString`.** Overriding `toString` breaks logging and comparisons. Signal: `String(obj)` returns attacker text. Expected: log injection and filter bypass.
20. **Pollution blocks freeze.** The app calls `Object.freeze(Object.prototype)` too late (after parsing). Signal: the pollution happens before the freeze. Expected: the defence is ineffective.
21. **Pollution survives navigation.** A SPA keeps the polluted realm across routes. Signal: the effect persists without a reload. Expected: a one-time injection affects the whole session.
22. **`__proto__` in a cookie.** A preferences cookie is parsed into an object. Signal: pollution from a cookie, no URL trace. Expected: silent, persistent.
23. **Pollution through `structuredClone` fallback.** A polyfill merges keys. Signal: the polyfill walks `__proto__`. Expected: pollution in older browsers only.
24. **Pollution changes `JSON.stringify`.** An overridden `toJSON` leaks fields. Signal: serialised payloads include extra keys. Expected: data exposure to a third-party endpoint.
25. **Negative control.** The parser rejects `__proto__`, `constructor` and `prototype` keys. Signal: `({}).x` stays undefined after every payload. Expected: no finding.
