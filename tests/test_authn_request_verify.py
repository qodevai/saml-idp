"""AuthnRequest signature verification — both HTTP bindings.

Spec: OASIS SAML Bindings 2.0 §3.4.4.1 (Redirect), §3.5.6 (POST).

These tests teach trust boundaries: the IdP can accept AuthnRequests
without signatures (default, convenient), but turning on verification
blocks forged requests from attackers who impersonate a legitimate SP's
entityID.
"""

import base64
import urllib.parse
import zlib

import pytest
from lxml import etree
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConstructionMethod,
    SignatureMethod,
    XMLSigner,
)

from saml.authn_request_verify import (
    SignatureVerificationError,
    sign_redirect_query,
    verify_post_signature,
    verify_redirect_signature,
)


SAMPLE_XML = """<?xml version="1.0"?>
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_signed_req_abc"
    Version="2.0"
    IssueInstant="2024-01-01T00:00:00Z"
    Destination="http://localhost:5001/sso"
    AssertionConsumerServiceURL="https://sp.example.com/acs">
  <saml:Issuer>http://sp.example.com</saml:Issuer>
</samlp:AuthnRequest>"""


# --- HTTP-Redirect binding ---------------------------------------------------


def test_redirect_signature_verifies_with_matching_key(test_key_path, test_cert_path):
    """Happy path: SP signs query string with its key; IdP verifies with cert."""
    # Build the deflated+base64 SAMLRequest the way an SP would
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(SAMPLE_XML.encode()) + c.flush()
    saml_request_b64 = base64.b64encode(deflated).decode("ascii")

    # SP signs
    query = sign_redirect_query(
        saml_request_b64,
        relay_state="/protected",
        private_key_pem=test_key_path.read_bytes(),
    )

    # IdP verifies — raises nothing on success
    verify_redirect_signature(query, test_cert_path.read_bytes())


def test_redirect_signature_rejects_tampered_query(test_key_path, test_cert_path):
    """Tamper with the SAMLRequest param — signature must fail."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(SAMPLE_XML.encode()) + c.flush()
    saml_request_b64 = base64.b64encode(deflated).decode("ascii")

    query = sign_redirect_query(
        saml_request_b64,
        relay_state=None,
        private_key_pem=test_key_path.read_bytes(),
    )
    # Flip one character in the SAMLRequest value
    tampered = query.replace("SAMLRequest=", "SAMLRequest=X", 1)

    with pytest.raises(SignatureVerificationError):
        verify_redirect_signature(tampered, test_cert_path.read_bytes())


def test_redirect_signature_rejects_wrong_cert(test_key_path, test_cert_path, tmp_path):
    """Sign with SP-A's key, verify with SP-B's cert — must fail.

    Models the "forged issuer" attack: attacker claims to be SP-A but
    doesn't have SP-A's private key.
    """
    from saml.certs import generate_self_signed_cert

    other_key = tmp_path / "other_key.pem"
    other_cert = tmp_path / "other_cert.pem"
    generate_self_signed_cert(cert_path=other_cert, key_path=other_key)

    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(SAMPLE_XML.encode()) + c.flush()
    saml_request_b64 = base64.b64encode(deflated).decode("ascii")

    # Attacker signs with their own key (other_key)
    query = sign_redirect_query(
        saml_request_b64,
        relay_state=None,
        private_key_pem=other_key.read_bytes(),
    )
    # IdP verifies against the registered SP cert (test_cert) — fails.
    with pytest.raises(SignatureVerificationError):
        verify_redirect_signature(query, test_cert_path.read_bytes())


def test_redirect_signature_rejects_disallowed_algorithm(test_key_path, test_cert_path):
    """SHA-1 is legacy; default allow-list excludes it."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(SAMPLE_XML.encode()) + c.flush()
    saml_request_b64 = base64.b64encode(deflated).decode("ascii")

    query = sign_redirect_query(
        saml_request_b64,
        relay_state=None,
        private_key_pem=test_key_path.read_bytes(),
        sig_alg="http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    )
    # Default allow-list is SHA-256 only → rejects SHA-1.
    with pytest.raises(SignatureVerificationError, match="not in allow-list"):
        verify_redirect_signature(query, test_cert_path.read_bytes())


def test_redirect_signature_rejects_missing_signature(test_cert_path):
    """An unsigned request must be rejected when verification is required."""
    # Build query without Signature param
    query = "SAMLRequest=" + urllib.parse.quote("abc") + "&SigAlg=" + urllib.parse.quote(
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    )
    with pytest.raises(SignatureVerificationError, match="no Signature"):
        verify_redirect_signature(query, test_cert_path.read_bytes())


# --- HTTP-POST binding -------------------------------------------------------


def _sign_xml(xml_bytes: bytes, key_bytes: bytes, cert_bytes: bytes) -> bytes:
    """Produce a signed <samlp:AuthnRequest> with enveloped signature.

    We can't use sign_assertion (which is Assertion-specific) so we
    replicate the pattern: inject a Signature placeholder as child #2,
    then call XMLSigner.
    """
    doc = etree.fromstring(xml_bytes)
    # Insert Signature placeholder right after Issuer (the AuthnRequest
    # schema requires Issuer first, Signature second — same order as
    # Assertion).
    DS = "{http://www.w3.org/2000/09/xmldsig#}"
    placeholder = etree.Element(DS + "Signature", attrib={"Id": "placeholder"})
    # Issuer is the first child
    doc.insert(1, placeholder)

    signer = XMLSigner(
        method=SignatureConstructionMethod.enveloped,
        signature_algorithm=SignatureMethod.RSA_SHA256,
        digest_algorithm=DigestAlgorithm.SHA256,
        c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
    )
    signed = signer.sign(doc, key=key_bytes, cert=cert_bytes)
    return etree.tostring(signed)


def test_post_signature_verifies_with_matching_cert(test_key_path, test_cert_path):
    """Happy path for POST binding — enveloped XML signature."""
    signed_xml = _sign_xml(
        SAMPLE_XML.encode(),
        test_key_path.read_bytes(),
        test_cert_path.read_bytes(),
    )
    # Round-trip through base64 like a real request would
    b64 = base64.b64encode(signed_xml).decode()
    back = base64.b64decode(b64)

    verify_post_signature(back, test_cert_path.read_bytes())


def test_post_signature_rejects_tampering(test_key_path, test_cert_path):
    """Tamper a byte in the XML — digest mismatch."""
    signed_xml = _sign_xml(
        SAMPLE_XML.encode(),
        test_key_path.read_bytes(),
        test_cert_path.read_bytes(),
    )
    tampered = signed_xml.replace(b"_signed_req_abc", b"_signed_req_xyz")

    with pytest.raises(SignatureVerificationError):
        verify_post_signature(tampered, test_cert_path.read_bytes())


def test_post_signature_rejects_malformed_xml(test_cert_path):
    with pytest.raises(SignatureVerificationError, match="malformed"):
        verify_post_signature(b"not xml at all", test_cert_path.read_bytes())


# --- SP registry integration -------------------------------------------------


def test_sp_registry_loads_from_json(tmp_path, test_cert_path):
    """Registry maps entityID → ServiceProvider with cert path."""
    from sp_registry import load_registry

    import json
    path = tmp_path / "sp_registry.json"
    path.write_text(json.dumps({
        "service_providers": [
            {"entity_id": "http://sp.example.com", "cert_path": str(test_cert_path)}
        ]
    }))

    registry = load_registry(path)
    assert "http://sp.example.com" in registry
    sp = registry["http://sp.example.com"]
    assert sp.cert_path == test_cert_path


def test_sp_registry_empty_when_missing(tmp_path):
    from sp_registry import load_registry

    registry = load_registry(tmp_path / "does_not_exist.json")
    assert registry == {}
