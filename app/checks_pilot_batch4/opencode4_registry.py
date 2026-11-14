"""Pilot batch 4 check registry (not wired into app.checks.CHECK_FUNCS)."""
from app.checks_pilot_batch4.Opencode4_apache_server_status import check_apache_server_status
from app.checks_pilot_batch4.Opencode4_nginx_stub_status import check_nginx_stub_status
from app.checks_pilot_batch4.Opencode4_svn_entries_exposed import check_svn_entries_exposed
from app.checks_pilot_batch4.Opencode4_hg_requires_exposed import check_hg_requires_exposed
from app.checks_pilot_batch4.Opencode4_web_inf_web_xml_exposed import check_web_inf_web_xml_exposed
from app.checks_pilot_batch4.Opencode4_dockerfile_exposed import check_dockerfile_exposed
from app.checks_pilot_batch4.Opencode4_docker_compose_exposed import check_docker_compose_exposed
from app.checks_pilot_batch4.Opencode4_package_json_exposed import check_package_json_exposed
from app.checks_pilot_batch4.Opencode4_composer_json_exposed import check_composer_json_exposed
from app.checks_pilot_batch4.Opencode4_ds_store_exposed import check_ds_store_exposed
from app.checks_pilot_batch4.Opencode4_hsts_missing_on_https import check_hsts_missing_on_https
from app.checks_pilot_batch4.Opencode4_x_powered_by_disclosure import check_x_powered_by_disclosure
from app.checks_pilot_batch4.Opencode4_server_banner_disclosure import check_server_banner_disclosure
from app.checks_pilot_batch4.Opencode4_x_aspnet_version_disclosure import check_x_aspnet_version_disclosure
from app.checks_pilot_batch4.Opencode4_x_aspnetmvc_version_disclosure import check_x_aspnetmvc_version_disclosure
from app.checks_pilot_batch4.Opencode4_x_generator_disclosure import check_x_generator_disclosure
from app.checks_pilot_batch4.Opencode4_symfony_debug_token import check_symfony_debug_token
from app.checks_pilot_batch4.Opencode4_rails_runtime_header import check_rails_runtime_header
from app.checks_pilot_batch4.Opencode4_permissions_policy_missing import check_permissions_policy_missing
from app.checks_pilot_batch4.Opencode4_referrer_policy_missing import check_referrer_policy_missing
from app.checks_pilot_batch4.Opencode4_cors_null_origin import check_cors_null_origin
from app.checks_pilot_batch4.Opencode4_cors_http_origin import check_cors_http_origin
from app.checks_pilot_batch4.Opencode4_cors_wildcard_credentials import check_cors_wildcard_credentials
from app.checks_pilot_batch4.Opencode4_samesite_missing import check_samesite_missing
from app.checks_pilot_batch4.Opencode4_host_prefix_cookie_insecure import check_host_prefix_cookie_insecure
from app.checks_pilot_batch4.Opencode4_cookie_domain_broad import check_cookie_domain_broad
from app.checks_pilot_batch4.Opencode4_cache_control_missing_auth import check_cache_control_missing_auth
from app.checks_pilot_batch4.Opencode4_cors_methods_wildcard import check_cors_methods_wildcard
from app.checks_pilot_batch4.Opencode4_cors_expose_headers_wildcard import check_cors_expose_headers_wildcard
from app.checks_pilot_batch4.Opencode4_csp_report_only import check_csp_report_only
from app.checks_pilot_batch4.Opencode4_admin_case_bypass import check_admin_case_bypass
from app.checks_pilot_batch4.Opencode4_admin_trailing_slash_bypass import check_admin_trailing_slash_bypass
from app.checks_pilot_batch4.Opencode4_admin_semicolon_bypass import check_admin_semicolon_bypass
from app.checks_pilot_batch4.Opencode4_admin_encoded_bypass import check_admin_encoded_bypass
from app.checks_pilot_batch4.Opencode4_admin_double_encoded_bypass import check_admin_double_encoded_bypass
from app.checks_pilot_batch4.Opencode4_admin_static_extension_bypass import check_admin_static_extension_bypass
from app.checks_pilot_batch4.Opencode4_admin_dot_segment_bypass import check_admin_dot_segment_bypass
from app.checks_pilot_batch4.Opencode4_admin_double_slash_bypass import check_admin_double_slash_bypass
from app.checks_pilot_batch4.Opencode4_method_override_header_bypass import check_method_override_header_bypass
from app.checks_pilot_batch4.Opencode4_x_rewrite_url_bypass import check_x_rewrite_url_bypass
from app.checks_pilot_batch4.Opencode4_graphql_suggestions import check_graphql_suggestions
from app.checks_pilot_batch4.Opencode4_graphql_get_query import check_graphql_get_query
from app.checks_pilot_batch4.Opencode4_graphql_batching import check_graphql_batching
from app.checks_pilot_batch4.Opencode4_json_accepts_form import check_json_accepts_form
from app.checks_pilot_batch4.Opencode4_method_override_param import check_method_override_param
from app.checks_pilot_batch4.Opencode4_csrf_token_missing import check_csrf_token_missing
from app.checks_pilot_batch4.Opencode4_csrf_token_invalid import check_csrf_token_invalid
from app.checks_pilot_batch4.Opencode4_api_version_disclosure import check_api_version_disclosure
from app.checks_pilot_batch4.Opencode4_jsonp_callback import check_jsonp_callback
from app.checks_pilot_batch4.Opencode4_content_type_confusion import check_content_type_confusion

CHECKS = {
    "opencode4-apache-server-status": check_apache_server_status,
    "opencode4-nginx-stub-status": check_nginx_stub_status,
    "opencode4-svn-entries-exposed": check_svn_entries_exposed,
    "opencode4-hg-requires-exposed": check_hg_requires_exposed,
    "opencode4-web-inf-web-xml-exposed": check_web_inf_web_xml_exposed,
    "opencode4-dockerfile-exposed": check_dockerfile_exposed,
    "opencode4-docker-compose-exposed": check_docker_compose_exposed,
    "opencode4-package-json-exposed": check_package_json_exposed,
    "opencode4-composer-json-exposed": check_composer_json_exposed,
    "opencode4-ds-store-exposed": check_ds_store_exposed,
    "opencode4-hsts-missing-on-https": check_hsts_missing_on_https,
    "opencode4-x-powered-by-disclosure": check_x_powered_by_disclosure,
    "opencode4-server-banner-disclosure": check_server_banner_disclosure,
    "opencode4-x-aspnet-version-disclosure": check_x_aspnet_version_disclosure,
    "opencode4-x-aspnetmvc-version-disclosure": check_x_aspnetmvc_version_disclosure,
    "opencode4-x-generator-disclosure": check_x_generator_disclosure,
    "opencode4-symfony-debug-token": check_symfony_debug_token,
    "opencode4-rails-runtime-header": check_rails_runtime_header,
    "opencode4-permissions-policy-missing": check_permissions_policy_missing,
    "opencode4-referrer-policy-missing": check_referrer_policy_missing,
    "opencode4-cors-null-origin": check_cors_null_origin,
    "opencode4-cors-http-origin": check_cors_http_origin,
    "opencode4-cors-wildcard-credentials": check_cors_wildcard_credentials,
    "opencode4-samesite-missing": check_samesite_missing,
    "opencode4-host-prefix-cookie-insecure": check_host_prefix_cookie_insecure,
    "opencode4-cookie-domain-broad": check_cookie_domain_broad,
    "opencode4-cache-control-missing-auth": check_cache_control_missing_auth,
    "opencode4-cors-methods-wildcard": check_cors_methods_wildcard,
    "opencode4-cors-expose-headers-wildcard": check_cors_expose_headers_wildcard,
    "opencode4-csp-report-only": check_csp_report_only,
    "opencode4-admin-case-bypass": check_admin_case_bypass,
    "opencode4-admin-trailing-slash-bypass": check_admin_trailing_slash_bypass,
    "opencode4-admin-semicolon-bypass": check_admin_semicolon_bypass,
    "opencode4-admin-encoded-bypass": check_admin_encoded_bypass,
    "opencode4-admin-double-encoded-bypass": check_admin_double_encoded_bypass,
    "opencode4-admin-static-extension-bypass": check_admin_static_extension_bypass,
    "opencode4-admin-dot-segment-bypass": check_admin_dot_segment_bypass,
    "opencode4-admin-double-slash-bypass": check_admin_double_slash_bypass,
    "opencode4-method-override-header-bypass": check_method_override_header_bypass,
    "opencode4-x-rewrite-url-bypass": check_x_rewrite_url_bypass,
    "opencode4-graphql-suggestions": check_graphql_suggestions,
    "opencode4-graphql-get-query": check_graphql_get_query,
    "opencode4-graphql-batching": check_graphql_batching,
    "opencode4-json-accepts-form": check_json_accepts_form,
    "opencode4-method-override-param": check_method_override_param,
    "opencode4-csrf-token-missing": check_csrf_token_missing,
    "opencode4-csrf-token-invalid": check_csrf_token_invalid,
    "opencode4-api-version-disclosure": check_api_version_disclosure,
    "opencode4-jsonp-callback": check_jsonp_callback,
    "opencode4-content-type-confusion": check_content_type_confusion,
}
