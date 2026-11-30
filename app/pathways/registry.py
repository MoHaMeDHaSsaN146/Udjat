"""Classification-backed registry: external nodes and outside detectors.

Class B (PD-10 type 2) keeps its own code and exposes ports here.  Class C
(type 3) is intentionally absent — it has no ports.
"""
from __future__ import annotations

from .engine import ExternalNode

# The 10 class-B detectors, ports from CLASSIFICATION.md.  Safety is what the
# detector actually needs: a write, an auth attempt, or repeated stateful work.
EXTERNAL_NODES: tuple[ExternalNode, ...] = (
    ExternalNode("ssrf_url_fetch",
                 produces=("internal-network-reach",),
                 safety_class="state_change", requires_approval=True,
                 reason="callback fetch can create a record; dossier unless approved"),
    ExternalNode("mass_assignment_probe",
                 produces=("privilege-write",), consumes=("owner-session",),
                 safety_class="state_change", requires_approval=True,
                 reason="writes an object, then reads it back"),
    ExternalNode("default_credentials_probe",
                 produces=("authenticated-session",),
                 optional_consumes=("credential-material",),
                 safety_class="auth_attempt", requires_approval=True,
                 reason="login creates a session and can lock the account"),
    ExternalNode("username_enum_probe",
                 produces=("username-enumeration",),
                 safety_class="auth_attempt", requires_approval=True,
                 reason="two failed logins; lockout risk"),
    ExternalNode("weak_password_policy_probe",
                 produces=("authenticated-session",),
                 safety_class="state_change", requires_approval=True,
                 reason="creates an account"),
    ExternalNode("token_randomness_probe",
                 produces=("predictable-token",), consumes=("session-material",),
                 safety_class="read_only", requires_approval=True,
                 reason="repeated sampling; statistical claim needs its own harness"),
    ExternalNode("password_reset_host_probe",
                 produces=("host-header-poisoning",),
                 optional_consumes=("host-header-reflection",),
                 safety_class="state_change", requires_approval=True,
                 reason="sends a reset mail"),
    ExternalNode("cache_deception_probe",
                 produces=("shared-cache-entry",),
                 consumes=("authenticated-session",),
                 safety_class="state_change", requires_approval=True,
                 reason="writes a cache entry that outlives the request"),
    ExternalNode("account_lockout_scope_probe",
                 produces=("distributed-auth-attempt",),
                 safety_class="auth_attempt", requires_approval=True,
                 reason="failed logins from several source addresses"),
    ExternalNode("session_fixation_probe",
                 produces=("session-hijack",),
                 safety_class="auth_attempt", requires_approval=True,
                 reason="real login with a pre-set cookie"),
)

# Class C: no tree, no ports (PD-10 type 3).
OUTSIDE: tuple[str, ...] = (
    "jwt_claims_probe",
    "client_side_path_traversal_probe",
    "service_worker_import_probe",
    "oauth_state_probe",
    "saml_response_probe",
    "remember_token_probe",
    "oauth_request_review_probe",
)
