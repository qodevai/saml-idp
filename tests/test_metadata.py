"""IdP metadata generation tests.

Spec: OASIS SAML Metadata 2.0 §2.4 (IDPSSODescriptor).

Metadata is how SPs discover our entityID, supported bindings, signing
cert, and endpoints. An SP's SAML library typically ingests this document
once during configuration.
"""

from lxml import etree

from saml.metadata import build_metadata


def test_metadata_is_valid_xml(test_cert_path):
    """Metadata must parse as XML."""
    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))
    assert etree.QName(root).localname == "EntityDescriptor"


def test_metadata_entity_id_is_configured(test_cert_path):
    """entityID identifies us globally — SPs pin trust to this value."""
    from config import Config

    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))
    assert root.get("entityID") == Config.IDP_ENTITY_ID


def test_metadata_advertises_idp_role(test_cert_path, ns):
    """We publish an IDPSSODescriptor (vs SPSSODescriptor for SPs)."""
    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))

    idp = root.find("md:IDPSSODescriptor", ns)
    assert idp is not None
    # protocolSupportEnumeration advertises SAML 2.0 protocol support
    assert "urn:oasis:names:tc:SAML:2.0:protocol" in idp.get("protocolSupportEnumeration")


def test_metadata_embeds_signing_cert(test_cert_path, ns):
    """<KeyDescriptor use="signing"> MUST embed the cert as X509Certificate.

    SPs use this to verify our signed assertions.
    """
    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))

    key_desc = root.find("md:IDPSSODescriptor/md:KeyDescriptor", ns)
    assert key_desc.get("use") == "signing"

    cert_el = key_desc.find("ds:KeyInfo/ds:X509Data/ds:X509Certificate", ns)
    assert cert_el is not None
    assert cert_el.text.strip()  # non-empty


def test_metadata_publishes_both_sso_bindings(test_cert_path, ns):
    """We advertise HTTP-Redirect AND HTTP-POST so SPs can pick either.

    Redirect is used when the AuthnRequest is small (typical). POST is
    used for large or signed AuthnRequests that don't fit in a URL.
    """
    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))

    sso_endpoints = root.findall(
        "md:IDPSSODescriptor/md:SingleSignOnService", ns
    )
    bindings = [ep.get("Binding") for ep in sso_endpoints]
    assert "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" in bindings
    assert "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" in bindings


def test_metadata_publishes_slo_endpoint(test_cert_path, ns):
    """SingleLogoutService lets SPs terminate sessions via SLO."""
    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))

    slo = root.find("md:IDPSSODescriptor/md:SingleLogoutService", ns)
    assert slo is not None
    assert slo.get("Location")


def test_metadata_declares_nameid_format(test_cert_path, ns):
    """NameIDFormat tells SPs what to expect as Subject/NameID."""
    xml = build_metadata(cert_path=test_cert_path)
    root = etree.fromstring(xml.encode("utf-8"))

    fmt = root.find("md:IDPSSODescriptor/md:NameIDFormat", ns)
    assert fmt.text == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
