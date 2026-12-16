"""Fixed prompts for LLM features. The extraction prompt below is verbatim
from the Udjat spec — do not reword it (the engine depends on its shape)."""

EXTRACTION_PROMPT = """You are extracting a structured testing-technique record from a penetration-test write-up.
Read the write-up below and output ONLY a YAML object with exactly these fields, no other text:
id, category, trigger.indicator, trigger.context, technique, tool_hint, confidence, severity, source, notes.
category must be one of: INFO, CONFIG, IDENT, AUTHN, AUTHZ, SESS, INPVAL, ERR, CRYPST, BUSLOGIC, CLIENT.
Keep "technique" and "notes" strictly descriptive of the TESTING/detection method, not a weaponized payload
or multi-step exploitation chain.
If the write-up doesn't give enough information for a field, write null instead of inventing detail.
Optional skill fields (use null when the write-up gives nothing — never invent):
steps (ordered test steps, list of strings), verification.true_positive / verification.false_positive
(how to confirm the finding vs dismiss it as a false positive), references (source links),
applies_to.tech / applies_to.kind (only when the technique fits specific stacks),
exclude (terms that rule the technique out).

Write-up:
{{writeup_text}}"""

# A11: the web extract path sends these rules as system and the write-up as a
# separate untrusted user message. Only the trailing write-up section is
# removed; the rules themselves stay verbatim.
EXTRACTION_RULES = EXTRACTION_PROMPT.replace("\n\nWrite-up:\n{{writeup_text}}", "")
assert EXTRACTION_RULES != EXTRACTION_PROMPT
