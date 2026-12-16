"""Pilot batch 3 check registry (not wired into app.checks.CHECK_FUNCS)."""
from app.checks_pilot_batch3.Opencode3_cors_credentials import (
    check_cors_credentials,
)
from app.checks_pilot_batch3.Opencode3_graphql_introspection import (
    check_graphql_introspection,
)
from app.checks_pilot_batch3.Opencode3_idor_anonymous_read import (
    check_idor_anonymous_read,
)
from app.checks_pilot_batch3.Opencode3_jwt_none_alg import check_jwt_none_alg
from app.checks_pilot_batch3.Opencode3_ldap_error_differential import (
    check_ldap_error_differential,
)
from app.checks_pilot_batch3.Opencode3_oauth_redirect_uri import (
    check_oauth_redirect_uri,
)
from app.checks_pilot_batch3.Opencode3_open_redirect import check_open_redirect
from app.checks_pilot_batch3.Opencode3_reflected_xss_marker import (
    check_reflected_xss_marker,
)
from app.checks_pilot_batch3.Opencode3_sqli_boolean_differential import (
    check_sqli_boolean_differential,
)
from app.checks_pilot_batch3.Opencode3_ssti_arithmetic import (
    check_ssti_arithmetic,
)
from app.checks_pilot_batch3.Opencode3_xxe_file_read import check_xxe_file_read
from app.checks_pilot_batch3.Opencode3_xxe_internal_entity import (
    check_xxe_internal_entity,
)

CHECKS = {
    "opencode3-sqli-boolean-differential": check_sqli_boolean_differential,
    "opencode3-reflected-xss-marker": check_reflected_xss_marker,
    "opencode3-ssti-arithmetic": check_ssti_arithmetic,
    "opencode3-xxe-internal-entity": check_xxe_internal_entity,
    "opencode3-xxe-file-read": check_xxe_file_read,
    "opencode3-idor-anonymous-read": check_idor_anonymous_read,
    "opencode3-ldap-error-differential": check_ldap_error_differential,
    "opencode3-open-redirect": check_open_redirect,
    "opencode3-cors-credentials": check_cors_credentials,
    "opencode3-graphql-introspection": check_graphql_introspection,
    "opencode3-jwt-none-alg": check_jwt_none_alg,
    "opencode3-oauth-redirect-uri": check_oauth_redirect_uri,
}
