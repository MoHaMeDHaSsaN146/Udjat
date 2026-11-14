"""Deterministic fake responses for pilot batch 4 unit tests."""
from __future__ import annotations


class _Vars(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def _fmt(value: str, variables: dict) -> str:
    return str(value).format_map(_Vars(variables))


def _response(rules: dict, variables: dict):
    status = (rules.get("status") or [200])[0]
    headers: dict[str, str] = {}
    for condition in rules.get("header_all", []):
        if "!" in condition:
            name, sub = condition.split("!", 1)
            name = name.strip().lower()
            if name in headers and sub.lower() in headers[name].lower():
                headers[name] = "present"
            else:
                headers.setdefault(name, "present")
        elif "~" in condition:
            name, sub = condition.split("~", 1)
            name = name.strip().lower()
            if name not in headers:
                headers[name] = sub
            elif sub.lower() not in headers[name].lower():
                headers[name] += "; " + sub
        elif "=" in condition:
            name, value = condition.split("=", 1)
            headers[name.strip().lower()] = _fmt(value.strip(), variables)
        else:
            headers.setdefault(condition.lower(), "present")
    for name in rules.get("header_none", []):
        headers.pop(name.lower(), None)
    body = " ".join(rules.get("body_all", []))
    if rules.get("body_any"):
        body = (body + " " + rules["body_any"][0]).strip()
    return status, headers, body


def _not_found_status(rules_list: list[dict]) -> int:
    allowed = set()
    for rules in rules_list:
        allowed.update(rules.get("status", []))
    return 599 if 418 in allowed else 418


def responses(spec: dict, confirmed: bool) -> list[tuple]:
    mode = spec.get("mode", "get")
    if mode in ("get", "post", "options"):
        rules = spec.get("confirm", {})
        if confirmed:
            return [_response(rules, spec.get("defaults", {}))]
        return [(_not_found_status([rules]), {}, "")]
    confirm = spec.get("confirm", {})
    base_rules = confirm.get("base", {})
    probe_rules = confirm.get("probe", {})
    if confirmed:
        return [_response(base_rules, spec.get("defaults", {})),
                _response(probe_rules, spec.get("defaults", {}))]
    status = _not_found_status([base_rules, probe_rules])
    return [(status, {}, ""), (status, {}, "")]
