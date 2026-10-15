"""Fixed prompts for LLM features. The extraction prompt below is verbatim
from the Udjat spec — do not reword it (the engine depends on its shape)."""

EXTRACTION_PROMPT = """You are extracting a structured testing-technique record from a penetration-test write-up.
Read the write-up below and output ONLY a YAML object with exactly these fields, no other text:
id, category, trigger.indicator, trigger.context, technique, tool_hint, confidence, severity, source, notes.
category must be one of: INFO, CONFIG, IDENT, AUTHN, AUTHZ, SESS, INPVAL, ERR, CRYPST, BUSLOGIC, CLIENT.
Keep "technique" and "notes" strictly descriptive of the TESTING/detection method, not a weaponized payload
or multi-step exploitation chain.
If the write-up doesn't give enough information for a field, write null instead of inventing detail.

Write-up:
{{writeup_text}}"""
