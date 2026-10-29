"""Pilot batch 4 check: Admin static-extension bypass."""
from app.checks import CheckResult
from app.models import Project
from app.checks_pilot_batch4._engine import run_check
from app.checks_pilot_batch4._specs import BY_ID

SPEC = BY_ID["opencode4-admin-static-extension-bypass"]


def check_admin_static_extension_bypass(finding: dict, inputs: dict, project: Project) -> CheckResult:
    return run_check(SPEC, finding, inputs, project)
