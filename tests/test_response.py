"""SAML Response and LogoutResponse builders.

The Response wraps one or more Assertions with a Status and routing metadata
(Destination, InResponseTo). Tests focus on envelope correctness — the
Assertion itself is covered in test_assertion.py.

Spec: OASIS SAML Core 2.0 §3.2.2 (Response), §3.7.2 (LogoutResponse).
"""

import base64

from lxml import etree

from saml.response import build_logout_response, build_saml_response


def test_response_is_base64_and_parseable(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """The HTTP-POST binding requires base64-encoded SAMLResponse."""
    b64 = build_saml_response(
        user, request_id, acs_url, sp_entity_id,
        key_path=test_key_path, cert_path=test_cert_path,
    )
    # Base64 decode must succeed
    xml_bytes = base64.b64decode(b64)
    # And produce parseable XML
    root = etree.fromstring(xml_bytes)
    assert etree.QName(root).localname == "Response"


def test_response_destination_matches_acs(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """Destination MUST equal the SP's ACS URL (SAML Core §3.2.2).

    The SP uses this to detect misrouted responses (e.g. via open redirector).
    """
    b64 = build_saml_response(
        user, request_id, acs_url, sp_entity_id,
        key_path=test_key_path, cert_path=test_cert_path,
    )
    root = etree.fromstring(base64.b64decode(b64))
    assert root.get("Destination") == acs_url


def test_response_in_response_to_echoes_request(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """InResponseTo correlates Response with the originating AuthnRequest.

    SP MUST verify this matches a request ID it actually sent and still
    considers "in flight" (i.e., not yet consumed).
    """
    b64 = build_saml_response(
        user, request_id, acs_url, sp_entity_id,
        key_path=test_key_path, cert_path=test_cert_path,
    )
    root = etree.fromstring(base64.b64decode(b64))
    assert root.get("InResponseTo") == request_id


def test_response_status_is_success(
    user, request_id, sp_entity_id, acs_url, ns, test_key_path, test_cert_path
):
    """Status/StatusCode MUST be Success for positive responses.

    Failure responses use codes like Requester, Responder, AuthnFailed.
    """
    b64 = build_saml_response(
        user, request_id, acs_url, sp_entity_id,
        key_path=test_key_path, cert_path=test_cert_path,
    )
    root = etree.fromstring(base64.b64decode(b64))
    status_code = root.find("samlp:Status/samlp:StatusCode", ns)
    assert status_code.get("Value") == "urn:oasis:names:tc:SAML:2.0:status:Success"


def test_response_contains_signed_assertion(
    user, request_id, sp_entity_id, acs_url, ns, test_key_path, test_cert_path
):
    """The Response must carry exactly one <saml:Assertion> with a <ds:Signature>."""
    b64 = build_saml_response(
        user, request_id, acs_url, sp_entity_id,
        key_path=test_key_path, cert_path=test_cert_path,
    )
    root = etree.fromstring(base64.b64decode(b64))

    assertions = root.findall("saml:Assertion", ns)
    assert len(assertions) == 1
    # And it has a signature child
    sig = assertions[0].find("ds:Signature", ns)
    assert sig is not None


def test_logout_response_success(ns):
    """LogoutResponse is a minimal Status=Success echo."""
    b64 = build_logout_response(request_id="_lr_123", destination="https://sp/slo")
    root = etree.fromstring(base64.b64decode(b64))

    assert etree.QName(root).localname == "LogoutResponse"
    assert root.get("InResponseTo") == "_lr_123"
    assert root.get("Destination") == "https://sp/slo"
    code = root.find("samlp:Status/samlp:StatusCode", ns)
    assert code.get("Value") == "urn:oasis:names:tc:SAML:2.0:status:Success"
