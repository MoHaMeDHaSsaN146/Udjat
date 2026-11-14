"""Pilot batch 4 check: ASP.NET MVC version disclosure."""
from app.checks import CheckResult
from app.models import Project
from app.checks_pilot_batch4._engine import run_check
from app.checks_pilot_batch4._specs import BY_ID

SPEC = BY_ID["opencode4-x-aspnetmvc-version-disclosure"]


def check_x_aspnetmvc_version_disclosure(finding: dict, inputs: dict, project: Project) -> CheckResult:
    return run_check(SPEC, finding, inputs, project)
