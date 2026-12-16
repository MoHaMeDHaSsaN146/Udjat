"""Does a parameter reach a server-side template engine?

The cheapest honest oracle is arithmetic the engine evaluates and the page
renders: a product that is unlikely to appear on its own, sent in the three
syntaxes that cover most engines — ``{{a*b}}`` (Jinja/Twig/Nunjucks),
``${a*b}`` (EL/FreeMarker/Thymeleaf) and ``<%= a*b %>`` (ERB/EJS).  The literal
must disappear and the product must appear, while a benign baseline must not
contain the product.

The probe never sends an object traversal, a filter, a command or a file read:
evaluating ``a*b`` proves the engine ran, and everything past that is the
exploitation step the card keeps manual.  GET only, four requests, no body
stored.

* a product appears and the literal is gone -> ``candidate``;
* every syntax comes back literally -> ``negative``;
* no syntax is reflected at all -> ``inconclusive`` (the parameter is not the
  rendered field, or the page strips the braces).
"""
from __future__ import annotations

import re
import uuid

from app.capabilities._query import resolve, with_value
from app.capabilities.base import Context, Result, text

NAME = "ssti_probe"
CATEGORY = "INPVAL"
MODE = "probe"
ANONYMOUS = True

_LEFT = 731
_RIGHT = 17
_PRODUCT = str(_LEFT * _RIGHT)

SYNTAXES = (
    ("jinja", "{{" + str(_LEFT) + "*" + str(_RIGHT) + "}}"),
    ("el", "${" + str(_LEFT) + "*" + str(_RIGHT) + "}"),
    ("erb", "<%= " + str(_LEFT) + "*" + str(_RIGHT) + " %>"),
)
_NUMBER = re.compile(r"\b" + re.escape(_PRODUCT) + r"\b")


def run(ctx: Context) -> list[Result]:
    path, param = resolve(ctx, "ssti")
    if not path or not param:
        return [Result(
            NAME, CATEGORY, "blocked",
            "No parameter available for the template test",
            "profile.routes.ssti (path + param) or a discovered GET route with "
            "a query parameter is required")]
    url = ctx.url(path)
    token = uuid.uuid4().hex[:8]
    baseline = ctx.get(with_value(url, param, "udjat-ssti-" + token),
                       headers=ctx.headers)
    status = int(baseline.get("status") or 0)
    if status == 0:
        return [Result(
            NAME, CATEGORY, "blocked",
            "The parameter could not be reached",
            f"{param}: {baseline.get('error') or 'no response'}", url=url)]
    baseline_body = text(baseline)

    seen: list[str] = []
    hits: list[tuple[str, str]] = []
    for label, payload in SYNTAXES:
        response = ctx.get(with_value(url, param, payload), headers=ctx.headers)
        body = text(response)
        code = int(response.get("status") or 0)
        literal = payload in body
        evaluated = (not literal and _NUMBER.search(body) is not None
                     and _NUMBER.search(baseline_body) is None)
        seen.append(f"{label}={code}{' [literal]' if literal else ''}"
                    f"{' [product]' if evaluated else ''}")
        if evaluated:
            hits.append((label, payload))
    evidence = f"{param}: baseline={status}; " + "; ".join(seen)
    if hits:
        label, payload = hits[0]
        return [Result(
            NAME, CATEGORY, "candidate",
            "A parameter is evaluated by a server-side template engine",
            evidence + f"; {label} rendered {_PRODUCT} instead of the literal "
            "expression, so the value reached the template engine. No object "
            "traversal, filter or command was sent; exploitation is manual.",
            url=with_value(url, param, payload),
            status=int(baseline.get("status") or 0),
            raw={"param": param, "syntax": label, "product": _PRODUCT})]
    if any("literal" in item for item in seen):
        return [Result(
            NAME, CATEGORY, "negative",
            "Every template syntax comes back literally",
            evidence + "; the engine is not evaluating this field", url=url,
            status=status)]
    return [Result(
        NAME, CATEGORY, "inconclusive",
        "No template syntax is reflected, so evaluation cannot be read",
        evidence + "; the field may not be rendered, or the braces are stripped",
        url=url, status=status)]
