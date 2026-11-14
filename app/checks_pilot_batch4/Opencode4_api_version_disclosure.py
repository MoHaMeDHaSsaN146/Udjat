"""Pilot batch 4 check: API version disclosure."""
from app.checks import CheckResult
from app.models import Project
from app.checks_pilot_batch4._engine import run_check
from app.checks_pilot_batch4._specs import BY_ID

SPEC = BY_ID["opencode4-api-version-disclosure"]


def check_api_version_disclosure(finding: dict, inputs: dict, project: Project) -> CheckResult:
    return run_check(SPEC, finding, inputs, project)
