"""SAML IdP metadata generation.

Metadata (SAML Metadata §2) describes a SAML entity's endpoints, supported
bindings, signing certificates, and NameID formats. It's how SPs and IdPs
discover each other without out-of-band configuration: you give the SP a
URL like /metadata and it knows everything it needs to trust you.

Production flows use long-lived, signed metadata served over HTTPS from a
well-known URL. Federation registries (eduGAIN, InCommon, etc.) aggregate
signed metadata for many entities.
"""

from lxml import etree

from config import Config

from .constants import NS_DS, NS_MD, NS_SAMLP, NSMAP_METADATA


def build_metadata(cert_path=None) -> str:
    """Build IdP metadata XML."""
    cert_path = cert_path or Config.CERT_FILE
    cert_pem = cert_path.read_text()
    # Metadata embeds the certificate as raw base64 DER without the PEM
    # headers. This is XML Digital Signature convention (XMLDSig §4.4.4),
    # not SAML-specific.
    cert_b64 = (
        cert_pem.replace("-----BEGIN CERTIFICATE-----", "")
        .replace("-----END CERTIFICATE-----", "")
        .replace("\n", "")
        .strip()
    )

    MD = "{%s}" % NS_MD
    DS = "{%s}" % NS_DS

    # EntityDescriptor is the top-level metadata element. entityID is a
    # globally unique identifier — conventionally a URL, but any URI works.
    entity = etree.Element(
        MD + "EntityDescriptor",
        nsmap=NSMAP_METADATA,
        attrib={"entityID": Config.IDP_ENTITY_ID},
    )

    # IDPSSODescriptor (SAML Metadata §2.4.3) describes an IdP. The SP-side
    # counterpart is SPSSODescriptor. A single entity could publish both
    # (unusual but legal for "proxy" IdPs).
    # WantAuthnRequestsSigned tracks the config flag: advertising "true"
    # here tells SPs we will reject unsigned AuthnRequests, which helps
    # them configure their own signing correctly.
    want_signed = "true" if Config.REQUIRE_SIGNED_AUTHN_REQUESTS else "false"
    idp_sso = etree.SubElement(
        entity,
        MD + "IDPSSODescriptor",
        attrib={
            "WantAuthnRequestsSigned": want_signed,
            "protocolSupportEnumeration": NS_SAMLP,
        },
    )

    # KeyDescriptor (SAML Metadata §2.4.1.1) — our signing cert. use="signing"
    # means "we use this to sign outgoing messages". use="encryption" would
    # be for keys the SP should use to encrypt messages to us.
    key_desc = etree.SubElement(
        idp_sso, MD + "KeyDescriptor", attrib={"use": "signing"}
    )
    key_info = etree.SubElement(key_desc, DS + "KeyInfo")
    x509_data = etree.SubElement(key_info, DS + "X509Data")
    x509_cert = etree.SubElement(x509_data, DS + "X509Certificate")
    x509_cert.text = cert_b64

    # NameIDFormat (SAML Metadata §2.4.1.2) — which NameID formats we issue.
    # Declaring them here lets SPs know what to expect without having to
    # parse a sample assertion.
    name_id_format = etree.SubElement(idp_sso, MD + "NameIDFormat")
    name_id_format.text = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

    # SingleSignOnService endpoints (SAML Metadata §2.4.3) — SPs send
    # AuthnRequests here. We advertise both bindings; the SP picks one.
    # HTTP-Redirect is typical for IdP-initiated flow and smaller requests.
    etree.SubElement(
        idp_sso,
        MD + "SingleSignOnService",
        attrib={
            "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            "Location": Config.IDP_SSO_URL,
        },
    )

    # HTTP-POST is typical when the request payload is large (e.g., because
    # it's signed and includes a cert).
    etree.SubElement(
        idp_sso,
        MD + "SingleSignOnService",
        attrib={
            "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "Location": Config.IDP_SSO_URL,
        },
    )

    # SingleLogoutService — where SPs send LogoutRequests. Real SLO
    # requires coordinated state across IdP and all SPs; our minimal
    # implementation just clears our own cookie.
    etree.SubElement(
        idp_sso,
        MD + "SingleLogoutService",
        attrib={
            "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "Location": Config.IDP_SLO_URL,
        },
    )

    return etree.tostring(
        entity, pretty_print=True, xml_declaration=True, encoding="UTF-8"
    ).decode("utf-8")
