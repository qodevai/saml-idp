"""SAML Assertion building and signing.

Spec references throughout: OASIS SAML Core 2.0
https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
"""

from datetime import timedelta

from lxml import etree
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConstructionMethod,
    SignatureMethod,
    XMLSigner,
)

from config import Config

from .constants import NS_DS, NS_SAML, NSMAP_ASSERTION
from .helpers import build_element, fmt, now, random_id


def build_saml_assertion(
    user: dict,
    request_id: str,
    sp_entity_id: str,
    acs_url: str,
) -> etree._Element:
    """Build an unsigned SAML Assertion with a Signature placeholder.

    Child element order is mandated by the XML schema (SAML Core §2.3.3):
      Issuer, Signature?, Subject?, Conditions?, Advice?, Statement*
    Violating this order produces a schema-invalid assertion that most SPs
    will reject outright.
    """
    t = now()
    # NotBefore includes a small negative skew to tolerate clock drift between
    # IdP and SP. Without this, an SP whose clock is a few seconds fast will
    # reject a perfectly valid assertion. 60s is a conservative default.
    not_before = t - timedelta(seconds=Config.ASSERTION_NOT_BEFORE_SKEW_SECONDS)
    # NotOnOrAfter is the absolute expiry. Short lifetimes (5min) limit the
    # window for replay attacks. SAML Core §2.5.1.2 recommends "a short
    # interval" — production IdPs typically use 2-10 minutes.
    not_on_or_after = t + timedelta(minutes=Config.ASSERTION_NOT_ON_OR_AFTER_MINUTES)
    # SessionNotOnOrAfter is a separate, typically longer, session expiry hint
    # for the SP. The SP may choose to enforce this as its session TTL.
    session_not_on_or_after = t + timedelta(
        minutes=Config.SESSION_NOT_ON_OR_AFTER_MINUTES
    )
    # ID must be an xsd:ID — unique per IdP, starts with non-digit. A random
    # prefix of '_' + hex satisfies this and is unguessable.
    assertion_id = random_id()

    S = "{%s}" % NS_SAML
    DS = "{%s}" % NS_DS

    assertion = etree.Element(
        S + "Assertion",
        nsmap=NSMAP_ASSERTION,
        attrib={
            "Version": "2.0",
            "ID": assertion_id,
            "IssueInstant": fmt(t),
        },
    )

    # 1. Issuer (SAML Core §2.2.5) — identifies the IdP to the SP.
    issuer = etree.SubElement(assertion, S + "Issuer")
    issuer.text = Config.IDP_ENTITY_ID

    # 2. Signature placeholder (XML Signature §4.4).
    # signxml replaces this element with a real <ds:Signature> during sign().
    # The placeholder pattern is required because enveloped signatures MUST
    # appear as the SECOND child (after Issuer) per SAML Core §5.4.1 —
    # signxml would otherwise append it at the end, making the assertion
    # schema-invalid.
    etree.SubElement(assertion, DS + "Signature", attrib={"Id": "placeholder"})

    # 3. Subject (SAML Core §2.4) — identifies the authenticated principal.
    subject = etree.SubElement(assertion, S + "Subject")
    # NameID format emailAddress (SAML Core §8.3.2). Alternatives include
    # persistent (opaque pseudonyms), transient (per-session), unspecified.
    name_id = etree.SubElement(
        subject,
        S + "NameID",
        attrib={"Format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
    )
    name_id.text = user["email"]
    # SubjectConfirmation with method=bearer (SAML Core §3.3) — the SP trusts
    # any party presenting the assertion. This is the standard Web SSO profile
    # (SAML Profiles §4.1). Alternative: holder-of-key (cryptographic proof
    # of possession), rarely used because of browser constraints.
    etree.SubElement(
        subject,
        S + "SubjectConfirmation",
        attrib={"Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer"},
    ).append(
        etree.Element(
            S + "SubjectConfirmationData",
            attrib={
                # InResponseTo ties this assertion to the SP's original
                # AuthnRequest, preventing replay to a different SSO flow.
                "InResponseTo": request_id,
                # NotOnOrAfter limits the window in which the SP may accept
                # the bearer assertion.
                "NotOnOrAfter": fmt(not_on_or_after),
                # Recipient MUST match the SP's Assertion Consumer Service URL.
                # The SP checks this to prevent assertions being redirected
                # to an unintended endpoint.
                "Recipient": acs_url,
            },
        )
    )

    # 4. Conditions (SAML Core §2.5) — constraints on use of the assertion.
    conditions = etree.SubElement(
        assertion,
        S + "Conditions",
        attrib={
            "NotBefore": fmt(not_before),
            "NotOnOrAfter": fmt(not_on_or_after),
        },
    )
    # AudienceRestriction (SAML Core §2.5.1.4) — names the intended SP(s).
    # The SP MUST reject any assertion where its own entityID isn't listed,
    # preventing assertion theft between SPs that share an IdP.
    audience_restriction = etree.SubElement(conditions, S + "AudienceRestriction")
    audience = etree.SubElement(audience_restriction, S + "Audience")
    audience.text = sp_entity_id

    # 5. AuthnStatement (SAML Core §2.7.2) — asserts that the principal was
    # authenticated at a specific time via a specific method.
    etree.SubElement(
        assertion,
        S + "AuthnStatement",
        attrib={
            "AuthnInstant": fmt(t),
            "SessionNotOnOrAfter": fmt(session_not_on_or_after),
            # SessionIndex lets the IdP later target this specific SP session
            # for Single Logout. Using the assertion ID is a common pattern.
            "SessionIndex": assertion_id,
        },
    ).append(
        build_element(
            S + "AuthnContext",
            children=[
                # AuthnContextClassRef (SAML AuthnContext §3.4) — how the
                # user authenticated. PasswordProtectedTransport means
                # password sent over TLS. Other options: Password (no TLS),
                # TLSClient (client cert), MobileOneFactorContract, etc.
                build_element(
                    S + "AuthnContextClassRef",
                    text="urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                )
            ],
        )
    )

    # 6. AttributeStatement (SAML Core §2.7.3) — user attributes the SP needs.
    # Names here are informal; production systems typically use a standard
    # profile (e.g. eduPerson, SAML Attribute Profile, or a custom mapping
    # agreed with the SP during metadata exchange).
    attr_stmt = etree.SubElement(assertion, S + "AttributeStatement")
    _add_attribute(attr_stmt, "displayName", [user["display_name"]])
    # Multi-valued attribute: simply multiple <AttributeValue> under the
    # same <Attribute> element (SAML Core §2.7.3.1).
    _add_attribute(attr_stmt, "roles", user["roles"])

    return assertion


def _add_attribute(parent, name, values):
    S = "{%s}" % NS_SAML
    attr = etree.SubElement(
        parent,
        S + "Attribute",
        attrib={
            "Name": name,
            # NameFormat 'basic' means the Name is an unqualified string
            # (SAML Core §8.2.2). Alternatives: uri (Name is a URI),
            # unspecified (semantics agreed out-of-band).
            "NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
        },
    )
    for v in values:
        val = etree.SubElement(attr, S + "AttributeValue")
        val.text = v


def sign_assertion(
    assertion: etree._Element,
    key_path=None,
    cert_path=None,
) -> etree._Element:
    """Sign the Assertion element (enveloped signature replacing placeholder).

    "Enveloped" (XMLDSig §4.4.3) means the signature sits INSIDE the element
    it signs. Alternatives:
      - enveloping: signed data is inside the signature element
      - detached: signature references data by URI, elsewhere in the document
    SAML assertions always use enveloped.

    Algorithms chosen:
      RSA-SHA256 — SHA1 variants are deprecated (SHA-1 broken since ~2017).
      SHA256 digest — matches the signature algorithm.
      Exclusive C14N (XML-EXC-C14N) — required by SAML for interop.
        Canonicalization produces a byte-exact form of the XML so both
        signer and verifier hash the same bytes. "Exclusive" excludes
        ancestor namespaces that aren't actually referenced in the subtree,
        making signatures robust to XML being moved between documents.
    """
    key_path = key_path or Config.KEY_FILE
    cert_path = cert_path or Config.CERT_FILE

    # signxml accepts PEM bytes for key/cert. The X509Certificate will be
    # embedded into <ds:KeyInfo> so the SP can verify without pre-sharing
    # the cert (though SPs SHOULD pin the cert from IdP metadata rather
    # than trust the embedded one).
    key_bytes = key_path.read_bytes()
    cert_bytes = cert_path.read_bytes()

    signer = XMLSigner(
        method=SignatureConstructionMethod.enveloped,
        signature_algorithm=SignatureMethod.RSA_SHA256,
        digest_algorithm=DigestAlgorithm.SHA256,
        c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
    )

    return signer.sign(assertion, key=key_bytes, cert=cert_bytes)
