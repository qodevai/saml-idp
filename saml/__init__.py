"""SAML 2.0 IdP XML builders, signing, and parsing.

Public API — re-exported from submodules.
"""

from .assertion import build_saml_assertion, sign_assertion
from .authn_request_verify import (
    SignatureVerificationError,
    verify_post_signature,
    verify_redirect_signature,
)
from .certs import generate_self_signed_cert
from .metadata import build_metadata
from .parser import parse_authn_request
from .response import build_logout_response, build_saml_response

__all__ = [
    "SignatureVerificationError",
    "build_logout_response",
    "build_metadata",
    "build_saml_assertion",
    "build_saml_response",
    "generate_self_signed_cert",
    "parse_authn_request",
    "sign_assertion",
    "verify_post_signature",
    "verify_redirect_signature",
]
