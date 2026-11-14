"""Apply the evidence-scoring blocks to app/playbook_engine.py (one shot)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "app" / "playbook_engine.py"
BLOCKS = Path(__file__).resolve().parent / "blocks"
text = TARGET.read_text(encoding="utf-8")
if "_playbook_evidence" in text:
    raise SystemExit("already patched")


def block(name):
    return (BLOCKS / name).read_text(encoding="utf-8").rstrip("\n") + "\n"


def replace_between(start, end, new, include_end=False):
    global text
    i = text.index(start)
    j = text.index(end, i)
    if include_end:
        j += len(end)
    text = text[:i] + new + text[j:]


replace_between("Matcher design (deliberately simple",
                "can see WHY it was suggested; a later execution overwrites it.\n",
                block("doc_new.txt"), include_end=True)
text = text.replace('_TOKEN_RE = re.compile(r"[a-z0-9]+")\n',
                    block("const_new.txt"), 1)
text = text.replace("def _main_tokens(finding: dict) -> set[str]:\n",
                    block("helpers_new.txt"), 1)
replace_between("def match_score(playbook: Playbook, finding: dict)",
                "def _load_one(path: Path)", block("score_new.txt"))
replace_between("    forced = forced or set()\n",
                '        boost, boost_note = boosts.get(host, (1.0, ""))\n',
                block("match_all_new.txt"), include_end=True)
old_call = ("            score, matched = _score_with(pb, kind, tech, ind_kws, ctx_kws,\n"
            "                                         main_tokens, json_tokens)\n")
if text.count(old_call) != 1:
    raise SystemExit("score call anchor missing")
text = text.replace(old_call, block("score_call_new.txt"))
if "\nimport math\n" not in text:
    text = text.replace("import json\nimport logging\n",
                        "import json\nimport logging\nimport math\n", 1)
TARGET.write_text(text, encoding="utf-8")
print("patched", TARGET)
