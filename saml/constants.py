"""SAML / XML namespace constants."""

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"

NSMAP_ASSERTION = {"saml": NS_SAML, "ds": NS_DS}
NSMAP_PROTOCOL = {"samlp": NS_SAMLP, "saml": NS_SAML}
NSMAP_METADATA = {"md": NS_MD, "ds": NS_DS}
