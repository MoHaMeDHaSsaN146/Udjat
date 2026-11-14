"""End-to-end check of the param-weak patch through the real match_all path.

Three claims to prove, all of them the review's own wording:
  1. a generic form field now yields `param:name` at weight 0.5, class param-weak
  2. that token CANNOT admit a pair on its own (Tier A two-token rule)
  3. it DOES admit together with a route word, which is the DVWA
     reflected-XSS / brute-force shape the old full-weight Tier B rule dropped

raw_json is a JSON *string* here on purpose: that is how app/scan.py stores it,
and _raw_for_generic_tokens only strips the response block for a string.
Passing a dict makes the block's own envelope keys look like parameters.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import playbook_engine as pe  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (("  -> " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def finding(path, fields, status=200):
    block = {"response": {"anon": {
        "status": status,
        "final_url": "http://10.10.10.5" + path,
        "headers": {},
        "forms": [{"action": path, "method": "post",
                   "fields": [{"name": f, "type": t} for f, t in fields]}],
    }}}
    return {"id": 1, "kind": "endpoint", "host": "10.10.10.5",
            "value": "10.10.10.5" + path, "endpoint_path": path,
            "category": "web", "raw_json": json.dumps(block)}


def pb(pid, indicator):
    return pe.Playbook(id=pid, category="INPVAL", trigger=pe.Trigger(indicator=indicator),
            steps=["synthetic test body"])


def suggested(pbs, f):
    return {s.playbook_id for s in pe.match_all(pbs, [f])}


# ---- 1. weight and class --------------------------------------------------
f = finding("/vulnerabilities/xss_r/", [("name", "text")])
ev = pe._finding_evidence(f)
rt = pe._response_tokens(f)
check("generic field 'name' is emitted", "param:name" in ev,
      f"param:name={ev.get('param:name')}")
check("weight is 0.5 (half)", ev.get("param:name") == 0.5, str(ev.get("param:name")))
check("class is param-weak", rt.get("param:name", (None, None))[1] == "param-weak",
      str(rt.get("param:name")))
check("param-weak is Tier A (cannot admit alone)", "param-weak" in pe.TIER_A_CLASSES)
check("param-weak is NOT Tier B", "param-weak" not in pe.TIER_B_CLASSES)

# ---- 1b. the response block's envelope keys must NOT leak as params ------
leaked = sorted(k for k in ev if k in (
    "param:action", "param:method", "param:fields", "param:forms",
    "param:headers", "param:final_url", "param:anon", "param:response"))
check("envelope keys are not mined as params", not leaked, str(leaked))

# ---- 2. alone it must NOT admit ------------------------------------------
only_weak = [pb("weak-only", "name")]
check("weak param ALONE suggests nothing",
      suggested(only_weak, f) == set(), str(suggested(only_weak, f)))

# ---- 3. with a route word it DOES admit ----------------------------------
combo = [pb("xss-combo", "xss")]
check("route word alone (xss) suggests nothing (Tier A)",
      suggested(combo, f) == set(), str(suggested(combo, f)))
both = [pb("xss-and-field", "xss name")]
got = suggested(both, f)
check("route word + weak field DOES suggest", got == {"xss-and-field"}, str(got))

# ---- 4. DVWA brute force shape ------------------------------------------
fb = finding("/vulnerabilities/brute/",
             [("username", "text"), ("password", "password")])
brute = [pb("brute-combo", "brute username")]
gotb = suggested(brute, fb)
check("brute: route + username suggests", gotb == {"brute-combo"}, str(gotb))

# ---- 5. no form at all: nothing invented --------------------------------
f4 = {"id": 2, "kind": "endpoint", "host": "10.10.10.5",
      "value": "10.10.10.5/vulnerabilities/weak_id/",
      "endpoint_path": "/vulnerabilities/weak_id/", "category": "web",
      "raw_json": json.dumps({"response": {"anon": {
          "status": 200, "final_url": "http://10.10.10.5/vulnerabilities/weak_id/",
          "headers": {}, "forms": []}}})}
check("no form -> no param-weak token",
      "param-weak" not in {c for _, c in pe._response_tokens(f4).values()})
check("no form -> route+field combo still silent",
      suggested([pb("weak-combo", "weak id")], f4) == set(),
      str(suggested([pb("weak-combo", "weak id")], f4)))

# ---- 6. STRONG params keep full weight ---------------------------------
f5 = finding("/login.php", [("user_token", "hidden")])
ev5 = pe._finding_evidence(f5)
check("user_token keeps full weight",
      ev5.get("param:user_token", 0) == 1.0, str(ev5.get("param:user_token")))
check("user_token alone still admits (Tier B)",
      suggested([pb("csrf-token", "user_token")], f5) == {"csrf-token"})

print()
print("FAILURES:", len(FAIL))
for n in FAIL:
    print("  -", n)
sys.exit(1 if FAIL else 0)
