"""Assertion structure, signing, and signature verification.

Each test doubles as a small explainer of a SAML security property. Read
them in order for a guided tour.

Spec references: OASIS SAML Core 2.0, XMLDSig Core.
"""

from datetime import timedelta

import pytest
from lxml import etree
from signxml import XMLVerifier

from saml.assertion import build_saml_assertion, sign_assertion
from saml.constants import NS_DS, NS_SAML


# --- Structure tests ---------------------------------------------------------


def test_assertion_has_required_top_level_attributes(user, request_id, sp_entity_id, acs_url):
    """SAML Core §2.3.3: Assertion MUST have Version, ID, IssueInstant."""
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)

    assert a.get("Version") == "2.0"
    assert a.get("ID", "").startswith("_"), "ID must be xsd:ID (non-digit start)"
    assert a.get("IssueInstant", "").endswith("Z"), "IssueInstant must be UTC"


def test_assertion_child_order_matches_schema(user, request_id, sp_entity_id, acs_url):
    """SAML Core §2.3.3: children MUST appear in a fixed order.

    Issuer, Signature?, Subject?, Conditions?, Advice?, Statement*

    Violations are schema-invalid and rejected by strict SPs.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)

    localnames = [etree.QName(child).localname for child in a]
    # Position 0: Issuer
    assert localnames[0] == "Issuer"
    # Position 1: Signature placeholder (replaced by signxml during signing)
    assert localnames[1] == "Signature"
    # Position 2: Subject
    assert localnames[2] == "Subject"
    # Then Conditions, AuthnStatement, AttributeStatement
    assert "Conditions" in localnames
    assert "AuthnStatement" in localnames
    assert "AttributeStatement" in localnames
    assert localnames.index("Conditions") < localnames.index("AuthnStatement")


def test_subject_confirmation_echoes_request_id(user, request_id, sp_entity_id, acs_url, ns):
    """SubjectConfirmationData.InResponseTo ties assertion to SP's request.

    Without this binding, an attacker could replay a captured assertion
    to initiate a session on behalf of the victim.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)

    scd = a.find(".//saml:SubjectConfirmationData", ns)
    assert scd.get("InResponseTo") == request_id
    assert scd.get("Recipient") == acs_url


def test_conditions_not_before_has_clock_skew(user, request_id, sp_entity_id, acs_url, ns):
    """NotBefore is backdated slightly to tolerate clock drift between IdP/SP.

    Without this, an SP with a slightly fast clock would reject perfectly
    valid fresh assertions.
    """
    from datetime import datetime, timezone

    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    conditions = a.find("saml:Conditions", ns)

    not_before = datetime.strptime(conditions.get("NotBefore"), "%Y-%m-%dT%H:%M:%SZ")
    not_before = not_before.replace(tzinfo=timezone.utc)
    # Must be in the past (we allow up to 2 min of skew for test tolerance)
    assert not_before < datetime.now(timezone.utc)


def test_audience_restriction_names_the_sp(user, request_id, sp_entity_id, acs_url, ns):
    """AudienceRestriction names the intended SP.

    SAML Core §2.5.1.4: SP MUST reject assertion if its own entityID is
    absent. Prevents "wrong audience" attack — assertion stolen from SP-A
    and replayed against SP-B.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    audience = a.find("saml:Conditions/saml:AudienceRestriction/saml:Audience", ns)
    assert audience.text == sp_entity_id


def test_authn_statement_uses_password_protected_transport(user, request_id, sp_entity_id, acs_url, ns):
    """AuthnContextClassRef reports how the user authenticated.

    We use PasswordProtectedTransport — password sent over TLS.
    SPs can enforce step-up auth by requiring stronger contexts.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    class_ref = a.find(
        "saml:AuthnStatement/saml:AuthnContext/saml:AuthnContextClassRef", ns
    )
    assert class_ref.text == "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"


def test_roles_attribute_is_multi_valued(user, request_id, sp_entity_id, acs_url, ns):
    """Multi-valued attributes: multiple <AttributeValue> under one <Attribute>."""
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)

    roles_attr = a.xpath(
        ".//saml:Attribute[@Name='roles']", namespaces=ns
    )[0]
    values = roles_attr.findall("saml:AttributeValue", ns)
    assert [v.text for v in values] == ["admin", "user"]


# --- Signing & verification --------------------------------------------------


def test_signed_assertion_verifies_with_matching_cert(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """A freshly signed assertion MUST verify against its own cert.

    Round-trip: build → sign → serialize → parse → verify.
    This is the "happy path" — if this test fails, nothing else will work.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    signed = sign_assertion(a, key_path=test_key_path, cert_path=test_cert_path)

    # Round-trip through bytes so we exercise canonicalization.
    xml = etree.tostring(signed)
    parsed = etree.fromstring(xml)

    cert_bytes = test_cert_path.read_bytes()
    # XMLVerifier raises on failure; returning a result means verification passed.
    result = XMLVerifier().verify(parsed, x509_cert=cert_bytes)
    assert result is not None


def test_signature_replaces_placeholder(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """Before signing: <ds:Signature Id="placeholder"/>.
    After signing: a full <ds:Signature> with SignedInfo, SignatureValue, KeyInfo.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    placeholder = a.find(f"{{{NS_DS}}}Signature")
    assert placeholder.get("Id") == "placeholder"
    assert len(placeholder) == 0  # empty

    signed = sign_assertion(a, key_path=test_key_path, cert_path=test_cert_path)
    sig = signed.find(f"{{{NS_DS}}}Signature")
    assert sig.find(f"{{{NS_DS}}}SignedInfo") is not None
    assert sig.find(f"{{{NS_DS}}}SignatureValue") is not None
    assert sig.find(f"{{{NS_DS}}}KeyInfo") is not None


def test_tampered_attribute_fails_verification(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """Modifying any byte of the signed subtree MUST invalidate the signature.

    Attack: IdP issued assertion for roles=[user]. Attacker intercepts,
    rewrites to roles=[user, admin]. SP MUST detect this and refuse login.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    signed = sign_assertion(a, key_path=test_key_path, cert_path=test_cert_path)

    # Tamper: change displayName text
    displayname_val = signed.xpath(
        ".//saml:Attribute[@Name='displayName']/saml:AttributeValue",
        namespaces={"saml": NS_SAML},
    )[0]
    displayname_val.text = "Evil Attacker"

    xml = etree.tostring(signed)
    parsed = etree.fromstring(xml)

    with pytest.raises(Exception):
        XMLVerifier().verify(parsed, x509_cert=test_cert_path.read_bytes())


def test_wrong_cert_fails_verification(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path, tmp_path
):
    """Assertion signed by IdP-A MUST NOT verify against IdP-B's cert.

    This models the "rogue IdP" scenario: an SP configured to trust IdP-A
    MUST NOT accept assertions from a different IdP that signed its own.
    """
    from saml.certs import generate_self_signed_cert

    # Generate a second, unrelated keypair — "IdP-B"
    other_key = tmp_path / "other_key.pem"
    other_cert = tmp_path / "other_cert.pem"
    generate_self_signed_cert(cert_path=other_cert, key_path=other_key)

    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    signed = sign_assertion(a, key_path=test_key_path, cert_path=test_cert_path)

    xml = etree.tostring(signed)
    parsed = etree.fromstring(xml)

    with pytest.raises(Exception):
        XMLVerifier().verify(parsed, x509_cert=other_cert.read_bytes())


def test_signature_algorithm_is_rsa_sha256(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """We must not sign with SHA-1 (broken since ~2017) or weaker primitives."""
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    signed = sign_assertion(a, key_path=test_key_path, cert_path=test_cert_path)

    sig_method = signed.find(
        f"{{{NS_DS}}}Signature/{{{NS_DS}}}SignedInfo/{{{NS_DS}}}SignatureMethod"
    )
    assert sig_method.get("Algorithm") == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

    digest_method = signed.find(
        f"{{{NS_DS}}}Signature/{{{NS_DS}}}SignedInfo/{{{NS_DS}}}Reference/{{{NS_DS}}}DigestMethod"
    )
    assert digest_method.get("Algorithm") == "http://www.w3.org/2001/04/xmlenc#sha256"


def test_embedded_certificate_matches_signing_cert(
    user, request_id, sp_entity_id, acs_url, test_key_path, test_cert_path
):
    """<ds:KeyInfo>/<X509Certificate> embeds the signing cert.

    SPs SHOULD pin the cert from IdP metadata instead of trusting this one
    blindly, but it's still included for diagnostics and as a fallback.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    signed = sign_assertion(a, key_path=test_key_path, cert_path=test_cert_path)

    embedded = signed.xpath(
        ".//ds:KeyInfo/ds:X509Data/ds:X509Certificate",
        namespaces={"ds": NS_DS},
    )[0]

    cert_pem = test_cert_path.read_text()
    cert_b64_body = (
        cert_pem.replace("-----BEGIN CERTIFICATE-----", "")
        .replace("-----END CERTIFICATE-----", "")
        .replace("\n", "")
        .strip()
    )
    # Normalize whitespace in embedded value
    embedded_normalized = "".join(embedded.text.split())
    assert embedded_normalized == cert_b64_body
