"""Body formats for the 2026-07 hackbot write-up review (2026-10-28).

Source of the *ideas* (not of the fixtures): Joseph Thacker & xssdoctor,
"The Bug Bounty Singularity: Our Hackbot" (2026-07-01),
https://josephthacker.com/hacking/2026/07/01/we-built-a-hackbot.html

Everything here is a *document grammar* a producer emits, or a response shape
the write-up showed leaking data. No payload, no exploit, no vendor name. The
lab fixtures under ``labs/hackbot-recon/`` are invented instances of the same
classes, not copies of the reported targets.
"""

from __future__ import annotations

RECON_FORMATS: dict[str, dict] = {
    # A source map is JSON with a version, a source list and VLQ mappings.
    # Served alone it is a build artifact; served with sourcesContent it is the
    # original source (the write-up's "pull production sourcemaps" step).
    "sourcemap-json": {
        "phrases": ("source map", "sourcemap", ".js.map"),
        "markers": (
            ('"version":3', '"mappings"', '"sources"'),
            ('"version": 3', '"mappings"', '"sources"'),
        ),
    },
    "sourcemap-sourcescontent": {
        "phrases": ("sourcescontent", "source map with sources"),
        "markers": (
            ('"sourcescontent"', '"mappings"'),
            ('"sourcescontent"', '"webpack://"'),
        ),
    },
    # RFC 8414 authorization-server metadata: the document that tells a client
    # where to register. `registration_endpoint` being present with
    # `token_endpoint_auth_methods_supported: ["none"]` is the open-DCR shape
    # described in the write-up (public client, no redirect validation).
    "oauth-as-metadata": {
        "phrases": ("authorization server metadata", "oauth-authorization-server",
                    "registration_endpoint"),
        "markers": (
            ('"registration_endpoint"', '"authorization_endpoint"',
             '"token_endpoint"'),
        ),
    },
    # Client-side Firebase config: a normal thing for a Firebase app to ship,
    # and the exact pivot the write-up used (apiKey -> project config ->
    # authorized domains). Weak evidence on its own by design.
    "firebase-client-config": {
        "phrases": ("firebase config", "firebaseconfig"),
        "markers": (
            ('"apikey"', '"authdomain"', '"projectid"'),
            ("apikey:", "authdomain:", "projectid:"),
        ),
    },
    # A bcrypt hash returned next to OTP vocabulary. The hash is the leaked
    # secret; `otp` is what makes it this class rather than any password reset.
    "otp-hash-response": {
        "phrases": ("otp hash", "otp verification"),
        "markers": (
            ("$2b$", "otp"),
            ("$2a$", "otp"),
            ("$2y$", "otp"),
        ),
    },
}

# Machine documents: a text/html page quoting one is documentation, so the
# content-type guard applies (see _format_evidence_allowed).
RECON_NON_HTML = frozenset({"sourcemap-json", "sourcemap-sourcescontent",
                            "oauth-as-metadata", "firebase-client-config",
                            "otp-hash-response"})

# Only the two formats whose presence IS the exposure: a complete original
# source or a live OTP hash. Metadata and client config stay weak.
RECON_STRONG = frozenset({"sourcemap-sourcescontent", "otp-hash-response"})
