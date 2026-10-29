"""Pilot batch 4 check: CORS expose-headers wildcard."""
from app.checks import CheckResult
from app.models import Project
from app.checks_pilot_batch4._engine import run_check
from app.checks_pilot_batch4._specs import BY_ID

SPEC = BY_ID["opencode4-cors-expose-headers-wildcard"]


def check_cors_expose_headers_wildcard(finding: dict, inputs: dict, project: Project) -> CheckResult:
    return run_check(SPEC, finding, inputs, project)
