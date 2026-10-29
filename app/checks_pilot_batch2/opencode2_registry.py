"""Pilot batch 2 check registry (not wired into app.checks.CHECK_FUNCS)."""
from app.checks_pilot_batch2.Opencode2_2fa_simple_bypass import (
    check_2fa_simple_bypass,
)
from app.checks_pilot_batch2.Opencode2_api_doc_exposure import (
    check_api_doc_exposure,
)
from app.checks_pilot_batch2.Opencode2_api_mass_assignment import (
    check_api_mass_assignment,
)
from app.checks_pilot_batch2.Opencode2_api_sspp_query import check_api_sspp_query
from app.checks_pilot_batch2.Opencode2_api_unused_endpoint import (
    check_api_unused_endpoint,
)
from app.checks_pilot_batch2.Opencode2_info_auth_bypass_header import (
    check_info_auth_bypass_header,
)
from app.checks_pilot_batch2.Opencode2_info_backup_source import (
    check_info_backup_source,
)
from app.checks_pilot_batch2.Opencode2_info_debug_page import check_info_debug_page
from app.checks_pilot_batch2.Opencode2_info_git_history import (
    check_info_git_history,
)
from app.checks_pilot_batch2.Opencode2_websocket_cswsh import check_websocket_cswsh

CHECKS = {
    "opencode2-info-backup-source": check_info_backup_source,
    "opencode2-info-auth-bypass-header": check_info_auth_bypass_header,
    "opencode2-info-debug-page": check_info_debug_page,
    "opencode2-info-git-history": check_info_git_history,
    "opencode2-api-sspp-query": check_api_sspp_query,
    "opencode2-api-unused-endpoint": check_api_unused_endpoint,
    "opencode2-api-mass-assignment": check_api_mass_assignment,
    "opencode2-api-doc-exposure": check_api_doc_exposure,
    "opencode2-websocket-cswsh": check_websocket_cswsh,
    "opencode2-2fa-simple-bypass": check_2fa_simple_bypass,
}
