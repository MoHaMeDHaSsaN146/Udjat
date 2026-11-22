"""Instrumentation: hooks that turn a browser side effect into evidence.

A finding may only be reported when the unique canary planted by this run
reached a named sink (or executed).  The hooks below record *what* reached the
sink and *where the call came from* (a short stack), never page variables, form
values or cookies beyond what is already in the argument being recorded.

Only sinks enabled in the config are installed.  Each hook is wrapped in
try/catch and always calls the original: instrumentation must not be able to
break the page it is observing.
"""

from __future__ import annotations

import json

from app.browser.config import Instrumentation


def new_token(prefix: str = "udjat") -> str:
    import secrets

    return f"{prefix}{secrets.token_hex(6)}"


def prototype_property(token: str) -> str:
    """A JS-identifier-safe property name derived from the run canary."""
    safe = "".join(c for c in token if c.isalnum() or c == "_")
    return f"udjat_pp_{safe}"


def build_init_script(instrumentation: Instrumentation, token: str) -> str:
    """Return the init script for one probe.

    The script is regenerated per probe because both the canary and the
    prototype property are per-probe values.
    """
    enabled = set(instrumentation.enabled())
    pp = prototype_property(token)
    parts: list[str] = [
        "(() => {",
        f"  const TOKEN = {json.dumps(token)};",
        f"  const PP = {json.dumps(pp)};",
        "  if (window.__UDJAT__ && window.__UDJAT__.token === TOKEN) return;",
        "  const MAX = 300;",
        "  const events = [];",
        "  const hits = [];",
        "  const state = {pp: undefined};",
        "  const push = (sink, kind, detail) => {",
        "    try {",
        "      if (events.length >= MAX) return;",
        "      let stack = '';",
        "      try { stack = String(new Error().stack || '').split('\\n').slice(1, 4).join(' | '); } catch (e) {}",
        "      events.push({sink: sink, kind: kind, detail: String(detail).slice(0, 600), stack: stack});",
        "    } catch (e) {}",
        "  };",
        # The decoder is a detached textarea: it parses entities without
        # executing anything and without touching the live document.
        "  const decode = (s) => {",
        "    try {",
        "      const t = document.createElement('textarea');",
        "      t.innerHTML = s;",
        "      return t.value;",
        "    } catch (e) { return s; }",
        "  };",
        "  const has = (v) => {",
        "    try {",
        "      if (typeof v !== 'string') return false;",
        "      if (v.indexOf(TOKEN) !== -1) return true;",
        # A sink is often fed markup, not plain text: an app (or a template
        # engine) that escapes the payload hands innerHTML '&#117;djat…'. The
        # browser decodes it and the payload runs, while a raw indexOf sees
        # nothing — a silent false negative in the one place the canary exists.
        "      try { if (decode(v).indexOf(TOKEN) !== -1) return true; } catch (e) {}",
        # URL contexts (location, anchor.href) carry %75-encoded values.
        "      try { if (decodeURIComponent(v).indexOf(TOKEN) !== -1) return true; } catch (e) {}",
        "      return false;",
        "    } catch (e) { return false; }",
        "  };",
        # CSP is recorded as a *behavioural* fact, not by reading the policy
        # text: the browser fires securitypolicyviolation when it refuses to
        # run something. A detector can then say "CSP blocked this" instead of
        # guessing between an inert sink and a policy, which is the difference
        # between a note an operator can act on and a note they cannot.
        "  const csp = [];",
        "  try {",
        "    document.addEventListener('securitypolicyviolation', (e) => {",
        "      try {",
        "        if (csp.length >= 20) return;",
        "        csp.push({",
        "          directive: String(e.effectiveDirective || e.violatedDirective || ''),",
        "          blocked: String(e.blockedURI || ''),",
        "          sample: String(e.sample || '').slice(0, 300)",
        "        });",
        "      } catch (err) {}",
        "    }, true);",
        "  } catch (e) {}",
        # postMessage surface: a listener that trusts event.data without an
        # origin check turns any window into a markup/code source.  The count
        # distinguishes "no listener at all" (nothing to report) from "listener
        # received a foreign-origin message and stayed inert" (inconclusive).
        # Only the origin, a short data preview and whether the run canary is
        # present are kept; page data is never copied wholesale.
        "  const messages = [];",
        "  let messageListeners = 0;",
        "  try {",
        "    window.addEventListener('message', (e) => {",
        "      try {",
        "        if (messages.length >= 20) return;",
        "        let preview = '';",
        "        try { preview = typeof e.data === 'string' ? e.data.slice(0, 300) : JSON.stringify(e.data).slice(0, 300); } catch (err) { preview = String(e.data).slice(0, 300); }",
        "        messages.push({origin: String(e.origin || ''), data: preview, token: preview.indexOf(TOKEN) !== -1});",
        "      } catch (err) {}",
        "    }, true);",
        "  } catch (e) {}",
        "  try {",
        "    const origAdd = EventTarget.prototype.addEventListener;",
        "    EventTarget.prototype.addEventListener = function(type) {",
        "      try { if (String(type) === 'message') messageListeners += 1; } catch (e) {}",
        "      return origAdd.apply(this, arguments);",
        "    };",
        "  } catch (e) {}",
        "  const U = {token: TOKEN, events: events, hits: hits, csp: csp,",
        "    messages: messages, message_listeners: messageListeners,",
        "    clobber: (name) => {",
        "      try {",
        "        const el = window[String(name)];",
        "        if (!el) return null;",
        "        return {tag: String(el.tagName || ''), id: String(el.id || ''),",
        "          name: String(el.name || ''),",
        "          isElement: (typeof Element !== 'undefined' && el instanceof Element)};",
        "      } catch (e) { return null; }",
        "    },",
        "    hit: (kind, tok) => { try { hits.push({kind: String(kind), token: String(tok || ''), url: location.href, at: Date.now()}); } catch (e) {} },",
        "    pp: () => state.pp };",
        "  window.__UDJAT__ = U;",
    ]

    if "innerHTML" in enabled:
        parts += [
            "  try {",
            "    const d = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');",
            "    if (d && d.set) Object.defineProperty(Element.prototype, 'innerHTML', {",
            "      configurable: true, enumerable: d.enumerable, get: d.get,",
            "      set(v) { try { if (has(v)) push('innerHTML', 'sink', v); } catch (e) {} return d.set.call(this, v); }",
            "    });",
            "  } catch (e) {}",
        ]
    if "outerHTML" in enabled:
        parts += [
            "  try {",
            "    const d = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');",
            "    if (d && d.set) Object.defineProperty(Element.prototype, 'outerHTML', {",
            "      configurable: true, enumerable: d.enumerable, get: d.get,",
            "      set(v) { try { if (has(v)) push('outerHTML', 'sink', v); } catch (e) {} return d.set.call(this, v); }",
            "    });",
            "  } catch (e) {}",
        ]
    if "insertAdjacentHTML" in enabled:
        parts += [
            "  try {",
            "    const orig = Element.prototype.insertAdjacentHTML;",
            "    Element.prototype.insertAdjacentHTML = function(pos, html) {",
            "      try { if (has(html)) push('insertAdjacentHTML', 'sink', html); } catch (e) {}",
            "      return orig.apply(this, arguments);",
            "    };",
            "  } catch (e) {}",
        ]
    if "document_write" in enabled:
        parts += [
            "  try {",
            "    ['write', 'writeln'].forEach((name) => {",
            "      const orig = Document.prototype[name];",
            "      if (!orig) return;",
            "      Document.prototype[name] = function() {",
            "        try {",
            "          const joined = Array.prototype.join.call(arguments, '');",
            "          if (has(joined)) push(name, 'sink', joined);",
            "        } catch (e) {}",
            "        return orig.apply(this, arguments);",
            "      };",
            "    });",
            "  } catch (e) {}",
        ]
    if "eval" in enabled:
        parts += [
            "  try {",
            "    const orig = window.eval;",
            "    window.eval = function(src) {",
            "      try { if (has(src)) push('eval', 'sink', src); } catch (e) {}",
            "      return orig.apply(this, arguments);",
            "    };",
            "  } catch (e) {}",
        ]
    if "function_ctor" in enabled:
        parts += [
            "  try {",
            "    const Orig = window.Function;",
            "    const Wrapped = function() {",
            "      try {",
            "        const body = Array.prototype.join.call(arguments, ',');",
            "        if (has(body)) push('Function', 'sink', body);",
            "      } catch (e) {}",
            "      return Orig.apply(this, arguments);",
            "    };",
            "    Wrapped.prototype = Orig.prototype;",
            "    window.Function = Wrapped;",
            "  } catch (e) {}",
        ]
    if "timer_string" in enabled:
        parts += [
            "  try {",
            "    ['setTimeout', 'setInterval'].forEach((name) => {",
            "      const orig = window[name];",
            "      if (!orig) return;",
            "      window[name] = function(handler) {",
            "        try { if (has(handler)) push(name, 'sink', handler); } catch (e) {}",
            "        return orig.apply(this, arguments);",
            "      };",
            "    });",
            "  } catch (e) {}",
        ]
    if "location" in enabled:
        parts += [
            "  try {",
            "    ['assign', 'replace'].forEach((name) => {",
            "      const orig = Location.prototype[name];",
            "      if (!orig) return;",
            "      Location.prototype[name] = function(url) {",
            "        try { if (has(url)) push('location.' + name, 'sink', url); } catch (e) {}",
            "        return orig.apply(this, arguments);",
            "      };",
            "    });",
            "  } catch (e) {}",
            "  try {",
            "    const origOpen = window.open;",
            "    window.open = function(url) {",
            "      try { if (has(url)) push('window.open', 'sink', url); } catch (e) {}",
            "      return origOpen.apply(this, arguments);",
            "    };",
            "  } catch (e) {}",
        ]
    if "set_attribute" in enabled:
        parts += [
            "  try {",
            "    const orig = Element.prototype.setAttribute;",
            "    Element.prototype.setAttribute = function(name, value) {",
            "      try { if (has(value)) push('setAttribute[' + String(name) + ']', 'dom', value); } catch (e) {}",
            "      return orig.apply(this, arguments);",
            "    };",
            "  } catch (e) {}",
        ]
    if "text_content" in enabled:
        parts += [
            "  try {",
            "    const d = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent');",
            "    if (d && d.set) Object.defineProperty(Node.prototype, 'textContent', {",
            "      configurable: true, enumerable: d.enumerable, get: d.get,",
            "      set(v) { try { if (has(v)) push('textContent', 'dom', v); } catch (e) {} return d.set.call(this, v); }",
            "    });",
            "  } catch (e) {}",
            "  try {",
            "    const d = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'innerText');",
            "    if (d && d.set) Object.defineProperty(HTMLElement.prototype, 'innerText', {",
            "      configurable: true, enumerable: d.enumerable, get: d.get,",
            "      set(v) { try { if (has(v)) push('innerText', 'dom', v); } catch (e) {} return d.set.call(this, v); }",
            "    });",
            "  } catch (e) {}",
        ]
    if "input_value" in enabled:
        parts += [
            "  try {",
            "    ['HTMLInputElement', 'HTMLTextAreaElement', 'HTMLSelectElement'].forEach((iface) => {",
            "      const proto = window[iface] && window[iface].prototype;",
            "      const d = proto && Object.getOwnPropertyDescriptor(proto, 'value');",
            "      if (!d || !d.set) return;",
            "      Object.defineProperty(proto, 'value', {",
            "        configurable: true, enumerable: d.enumerable, get: d.get,",
            "        set(v) { try { if (has(v)) push('input.value', 'dom', v); } catch (e) {} return d.set.call(this, v); }",
            "      });",
            "    });",
            "  } catch (e) {}",
        ]
    if "anchor_href" in enabled:
        parts += [
            "  try {",
            "    ['HTMLAnchorElement', 'HTMLAreaElement'].forEach((iface) => {",
            "      const proto = window[iface] && window[iface].prototype;",
            "      const d = proto && Object.getOwnPropertyDescriptor(proto, 'href');",
            "      if (!d || !d.set) return;",
            "      Object.defineProperty(proto, 'href', {",
            "        configurable: true, enumerable: d.enumerable, get: d.get,",
            "        set(v) { try { if (has(v)) push('anchor.href', 'dom', v); } catch (e) {} return d.set.call(this, v); }",
            "      });",
            "    });",
            "  } catch (e) {}",
        ]
    if "object_prototype" in enabled:
        parts += [
            "  try {",
            "    Object.defineProperty(Object.prototype, PP, {",
            "      configurable: true, enumerable: false,",
            "      get() { return state.pp; },",
            "      set(v) { state.pp = v; push('Object.prototype', 'pollution', String(v)); }",
            "    });",
            "  } catch (e) {}",
        ]

    parts += [
        "  return true;",
        "})();",
    ]
    return "\n".join(parts)


SNAPSHOT_JS = """() => {
  const U = window.__UDJAT__;
  if (!U) return null;
  let text = '';
  try { text = (document.body && document.body.innerText) ? document.body.innerText : (document.documentElement ? document.documentElement.innerText : ''); } catch (e) {}
  let html = '';
  try { html = document.documentElement ? document.documentElement.outerHTML : ''; } catch (e) {}
  const scripts = [];
  try {
    document.querySelectorAll('script[src]').forEach((s) => { if (s.src && scripts.length < 200) scripts.push(s.src); });
  } catch (e) {}
  const runtime = {};
  const put = (name, value) => { try { if (value) runtime[name] = String(value); } catch (e) {} };
  try { if (window.jQuery && window.jQuery.fn) put('jquery', window.jQuery.fn.jquery); } catch (e) {}
  try { if (window.jQuery && window.jQuery.fn && window.jQuery.fn.modal && window.jQuery.fn.modal.Constructor) put('bootstrap', window.jQuery.fn.modal.Constructor.VERSION); } catch (e) {}
  try { if (window.angular && window.angular.version) put('angular', window.angular.version.full); } catch (e) {}
  try { if (window.Vue) put('vue', window.Vue.version); } catch (e) {}
  try { if (window._ && window._.VERSION) put('lodash', window._.VERSION); } catch (e) {}
  try { if (window.React && window.React.version) put('react', window.React.version); } catch (e) {}
  try { if (window.moment && window.moment.version) put('moment', window.moment.version); } catch (e) {}
  try { if (window.DOMPurify && window.DOMPurify.version) put('dompurify', window.DOMPurify.version); } catch (e) {}
  try { if (window.Backbone && window.Backbone.VERSION) put('backbone', window.Backbone.VERSION); } catch (e) {}
  try { if (window.Ember && window.Ember.VERSION) put('ember', window.Ember.VERSION); } catch (e) {}
  return {
    token: U.token,
    events: U.events || [],
    hits: U.hits || [],
    pp: U.pp ? U.pp() : undefined,
    csp: U.csp || [],
    messages: U.messages || [],
    message_listeners: U.message_listeners || 0,
    message_handlers: (typeof window.onmessage === 'function') ? 1 : 0,
    clobber: U.clobber ? U.clobber(U.token) : null,
    location: location.href,
    text: String(text).slice(0, 20000),
    html: String(html).slice(0, 60000),
    scripts: scripts,
    runtime: runtime
  };
}"""

# Deliberately matches the *attribute* only.  ``element.href`` resolves against
# the current URL, so on a page whose own query string carries the canary every
# relative link would look like a match and the click would be attributed to the
# wrong element.
CLICK_TOKEN_LINK_JS = """(token) => {
  const candidates = Array.from(document.querySelectorAll('a[href], area[href]'));
  const target = candidates.find((el) => (el.getAttribute('href') || '').indexOf(token) !== -1);
  if (!target) return false;
  try { target.click(); } catch (e) { return false; }
  return true;
}"""

# Some DOM redirects only run from an inline handler, not on load.  Clicking
# *every* link would be noisy and could trigger a state change, so this stays
# narrow: an inert href ("", "#", javascript:void) whose inline handler
# mentions a location assignment.  Nothing else is clicked.
# Raw string: the JS regex below carries \s. In a normal string Python keeps the
# backslash but emits a SyntaxWarning on every compile, and a future version
# turns that into an error — a module-level constant that breaks the import.
CLICK_LOCATION_ANCHOR_JS = r"""() => {
  const anchors = Array.from(document.querySelectorAll('a[href]'));
  const target = anchors.find((a) => {
    const href = (a.getAttribute('href') || '').trim().toLowerCase();
    const inert = href === '' || href === '#' || href.indexOf('javascript:void') === 0;
    const handler = (a.getAttribute('onclick') || '').toLowerCase();
    return inert && /location\s*(=|\.|\[)/.test(handler);
  });
  if (!target) return false;
  try { target.click(); } catch (e) { return false; }
  return true;
}"""

# A page that accepts messages from any origin is exploitable by any window
# that can obtain a handle to it.  The probe sends the same markup payload in
# the shapes a listener commonly reads (a bare string, .html, .data, .message,
# and a typed envelope) twice: once as a forged MessageEvent whose origin is a
# foreign host, and once through the real postMessage path.  A hit from the
# forged event is the proof that no origin check stands between the message and
# an executable sink; the real event only catches listeners that reject
# synthetic events.  `source` is the page itself so a listener that checks
# "came from my opener" is not accidentally excused.
POST_MESSAGE_JS = r"""(token) => {
  const payload = '<img src=x onerror="window.__UDJAT__.hit(\'postmessage\',\'' + token + '\')">';
  const shapes = [
    payload,
    {html: payload},
    {data: payload},
    {message: payload},
    {type: 'render', html: payload},
    {type: 'message', data: payload}
  ];
  const dispatch = (data, origin, source) => {
    try {
      const ev = new MessageEvent('message', {data: data, origin: origin, source: source});
      window.dispatchEvent(ev);
    } catch (e) {}
  };
  shapes.forEach((shape) => {
    dispatch(shape, 'https://udjat-invalid.example', window);
    dispatch(shape, 'null', null);
    try { window.postMessage(shape, '*'); } catch (e) {}
  });
  return true;
}"""
