"""Pilot batch 4 check: __Host- cookie without Secure."""
from app.checks import CheckResult
from app.models import Project
from app.checks_pilot_batch4._engine import run_check
from app.checks_pilot_batch4._specs import BY_ID

SPEC = BY_ID["opencode4-host-prefix-cookie-insecure"]


def check_host_prefix_cookie_insecure(finding: dict, inputs: dict, project: Project) -> CheckResult:
    return run_check(SPEC, finding, inputs, project)
