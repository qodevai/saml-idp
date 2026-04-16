"""SAML Response and LogoutResponse builders.

Spec: OASIS SAML Core 2.0 §3.2.2 (Response), §3.7.2 (LogoutResponse).
"""

import base64

from lxml import etree

from config import Config

from .assertion import build_saml_assertion, sign_assertion
from .constants import NS_SAML, NS_SAMLP, NSMAP_PROTOCOL
from .helpers import fmt, now, random_id


def build_saml_response(
    user: dict,
    request_id: str,
    acs_url: str,
    sp_entity_id: str,
    key_path=None,
    cert_path=None,
) -> str:
    """Build a complete signed SAML Response, returned as base64.

    Why we sign the Assertion but NOT the Response:
      SAML Web SSO profile (SAML Profiles §4.1.4.3) requires that either the
      Response OR the Assertion be signed. Signing only the Assertion is
      simpler and sufficient: the Assertion carries all trust-sensitive
      data (identity, attributes, validity). Signing the Response adds no
      security guarantee unless the Response itself carries unsigned
      contents the SP trusts — it doesn't here.

    A "belt and braces" IdP would sign both. Production compliance tests
    (e.g., samltest.id) accept either.
    """
    assertion = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    signed_assertion = sign_assertion(assertion, key_path, cert_path)

    P = "{%s}" % NS_SAMLP
    S = "{%s}" % NS_SAML

    response = etree.Element(
        P + "Response",
        nsmap=NSMAP_PROTOCOL,
        attrib={
            "ID": random_id(),
            "Version": "2.0",
            "IssueInstant": fmt(now()),
            # Destination MUST match the SP's ACS URL (SAML Core §3.2.2).
            # The SP uses this to detect misrouted responses.
            "Destination": acs_url,
            # InResponseTo correlates this Response with the SP's AuthnRequest.
            # The SP MUST verify this matches a request it actually sent.
            "InResponseTo": request_id,
        },
    )

    issuer = etree.SubElement(response, S + "Issuer")
    issuer.text = Config.IDP_ENTITY_ID

    # Status (SAML Core §3.2.2.1) — required even for success responses.
    status = etree.SubElement(response, P + "Status")
    etree.SubElement(
        status,
        P + "StatusCode",
        # Standard success code. Failure codes include Requester, Responder,
        # VersionMismatch, plus second-level codes like AuthnFailed,
        # NoAuthnContext, InvalidNameIDPolicy.
        attrib={"Value": "urn:oasis:names:tc:SAML:2.0:status:Success"},
    )

    response.append(signed_assertion)

    # Serialize with XML declaration so the bytes round-trip cleanly. Base64
    # encoding is required by the HTTP-POST binding (SAML Bindings §3.5.4):
    # form values can't safely carry raw XML with arbitrary encoding.
    xml_bytes = etree.tostring(response, xml_declaration=True, encoding="UTF-8")
    return base64.b64encode(xml_bytes).decode("ascii")


def build_logout_response(request_id: str, destination: str) -> str:
    """Build a SAML LogoutResponse as base64.

    Single Logout (SAML Core §3.7) lets an IdP or SP terminate sessions
    across all parties in a federation. Our implementation is minimal:
    we acknowledge the request but don't propagate logout to other SPs
    (true SLO is notoriously brittle due to browser constraints).
    """
    P = "{%s}" % NS_SAMLP
    S = "{%s}" % NS_SAML

    response = etree.Element(
        P + "LogoutResponse",
        nsmap=NSMAP_PROTOCOL,
        attrib={
            "ID": random_id(),
            "Version": "2.0",
            "IssueInstant": fmt(now()),
            "Destination": destination,
            "InResponseTo": request_id,
        },
    )

    issuer = etree.SubElement(response, S + "Issuer")
    issuer.text = Config.IDP_ENTITY_ID

    status = etree.SubElement(response, P + "Status")
    etree.SubElement(
        status,
        P + "StatusCode",
        attrib={"Value": "urn:oasis:names:tc:SAML:2.0:status:Success"},
    )

    xml_bytes = etree.tostring(response, xml_declaration=True, encoding="UTF-8")
    return base64.b64encode(xml_bytes).decode("ascii")
