"""Shared fixtures for the SAML IdP test suite.

Tests are designed to double as executable documentation: each test name
describes a SAML property or attack scenario, and the body reads like a
small spec vignette.

Fixtures here produce:
  - An isolated test certificate + key (not the project's real cert).
  - A realistic `user` dict matching what auth.py pushes into assertions.
  - Namespace maps ready for XPath queries against SAML documents.
"""

import os
from pathlib import Path

import pytest


# Ensure Config has values before any module imports it.
# Config reads env vars at import time, so we must set these BEFORE the
# test collector triggers imports from saml/, auth.py, etc.
os.environ.setdefault("JWT_SECRET", "test-secret-for-pytest-only")


@pytest.fixture(scope="session")
def test_cert_dir(tmp_path_factory) -> Path:
    """Directory holding a fresh key+cert for this test session.

    We generate a separate cert to avoid coupling tests to the dev cert
    and to prove the signing logic works against arbitrary keys.
    """
    d = tmp_path_factory.mktemp("certs")
    return d


@pytest.fixture(scope="session")
def test_key_path(test_cert_dir) -> Path:
    return test_cert_dir / "test_key.pem"


@pytest.fixture(scope="session")
def test_cert_path(test_cert_dir) -> Path:
    return test_cert_dir / "test_cert.pem"


@pytest.fixture(scope="session", autouse=True)
def _generate_test_cert(test_cert_path, test_key_path):
    """Generate RSA key + self-signed cert once per test session."""
    from saml.certs import generate_self_signed_cert

    generate_self_signed_cert(cert_path=test_cert_path, key_path=test_key_path)
    yield


@pytest.fixture
def user() -> dict:
    """A representative authenticated user — shape matches auth.get_current_user."""
    return {
        "email": "alice@example.com",
        "display_name": "Alice Smith",
        "roles": ["admin", "user"],
    }


@pytest.fixture
def request_id() -> str:
    """A stable AuthnRequest ID used as InResponseTo across assertions."""
    return "_sp_req_12345abcdef"


@pytest.fixture
def sp_entity_id() -> str:
    return "http://sp.example.com"


@pytest.fixture
def acs_url() -> str:
    return "https://sp.example.com/acs"


@pytest.fixture
def ns() -> dict:
    """Namespace map for XPath queries against SAML XML documents."""
    from saml.constants import NS_DS, NS_SAML, NS_SAMLP, NS_MD

    return {
        "saml": NS_SAML,
        "samlp": NS_SAMLP,
        "ds": NS_DS,
        "md": NS_MD,
    }
