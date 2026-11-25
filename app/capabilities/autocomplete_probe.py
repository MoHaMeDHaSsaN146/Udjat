"""A password field the browser is allowed to remember and autofill.

`autocomplete="off"` (or `new-password`) on a password input is a weak control,
but its absence on a shared-device or admin form is a real hygiene gap.  The
probe reads one page and reports password inputs without the attribute; it
does not submit anything.
"""
from __future__ import annotations

import re

from app.capabilities.base import Context, Result, text

NAME = "autocomplete_probe"
CATEGORY = "CONFIG"
MODE = "probe"
ANONYMOUS = True

_INPUT = re.compile(r"<input\b[^>]*>", re.I)


def run(ctx: Context) -> list[Result]:
    response = ctx.get(ctx.base_url)
    status = int(response.get("status") or 0)
    if status == 0:
        return [Result(NAME, CATEGORY, "blocked", "The page could not be read",
                       f"{ctx.base_url}: {response.get('error') or 'no response'}")]
    body = text(response)[:300000]
    passwords = [tag for tag in _INPUT.findall(body)
                 if re.search(r'type\s*=\s*["\']?password', tag, re.I)]
    missing = [tag[:80] for tag in passwords
               if not re.search(r'autocomplete\s*=\s*["\']?(off|new-password)', tag, re.I)]
    evidence = f"{ctx.base_url}: password_inputs={len(passwords)}; without_off={len(missing)}"
    if missing:
        return [Result(NAME, CATEGORY, "candidate",
                       "Password inputs allow browser autofill",
                       evidence + "; first: " + missing[0].replace("\n", " "),
                       url=ctx.base_url, status=status,
                       raw={"count": len(missing)})]
    return [Result(NAME, CATEGORY, "negative",
                   "Every password input carries autocomplete=off/new-password",
                   evidence, url=ctx.base_url, status=status)]
