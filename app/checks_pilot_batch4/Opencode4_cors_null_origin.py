"""Pilot batch 4 check: CORS null origin reflection."""
from app.checks import CheckResult
from app.models import Project
from app.checks_pilot_batch4._engine import run_check
from app.checks_pilot_batch4._specs import BY_ID

SPEC = BY_ID["opencode4-cors-null-origin"]


def check_cors_null_origin(finding: dict, inputs: dict, project: Project) -> CheckResult:
    return run_check(SPEC, finding, inputs, project)
