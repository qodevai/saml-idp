"""SAML AuthnRequest parsing.

AuthnRequest (SAML Core §3.4.1) is what an SP sends to initiate SSO.
Two bindings carry it (SAML Bindings §3.4 and §3.5):

  HTTP-Redirect (§3.4):
    ?SAMLRequest=<base64(deflate(xml))>&RelayState=...&SigAlg=...&Signature=...
    The deflate is used to fit long XML into URL length limits.
    "Raw" deflate (no zlib header/footer) — hence wbits=-15 in decompression.

  HTTP-POST (§3.5):
    <form>
      <input name="SAMLRequest" value="<base64(xml)>">
      <input name="RelayState" value="...">
    </form>
    No compression needed — form bodies have generous size limits.

Both result in the same underlying <samlp:AuthnRequest> XML document.
"""

import base64
import zlib

from lxml import etree

from .constants import NS_SAML, NS_SAMLP


def parse_authn_request(saml_request_b64: str, binding: str = "redirect") -> dict:
    """Parse a SAMLRequest and return {id, acs_url, issuer}.

    binding: 'redirect' (deflate+base64) or 'post' (base64 only)
    """
    # Base64 padding (the trailing '=') is often stripped during URL encoding
    # because '=' has reserved meaning in query strings. Re-pad defensively:
    # any valid base64 string has a length that is a multiple of 4 bytes.
    padded = saml_request_b64 + "=" * (-len(saml_request_b64) % 4)
    raw = base64.b64decode(padded)
    if binding == "redirect":
        # wbits=-15 tells zlib: raw DEFLATE stream, no zlib wrapper.
        # SAML Bindings §3.4.4.1 specifies DEFLATE (RFC 1951), not zlib
        # (RFC 1950) or gzip (RFC 1952) — a distinction that trips up
        # many first implementations.
        raw = zlib.decompress(raw, -15)

    root = etree.fromstring(raw)
    ns = {"samlp": NS_SAMLP, "saml": NS_SAML}

    # ID: we echo this back as InResponseTo so the SP can correlate.
    request_id = root.get("ID", "")
    # AssertionConsumerServiceURL: where to POST the Response. A real IdP
    # MUST validate this against the SP metadata's registered ACS endpoints
    # — otherwise an attacker could redirect assertions. We trust it here
    # for simplicity.
    acs_url = root.get("AssertionConsumerServiceURL", "")
    # Issuer: the SP's entityID. Used to look up the SP's registered
    # Audience and (in production) validate AuthnRequest signatures.
    issuer_el = root.find("saml:Issuer", ns)
    issuer = issuer_el.text if issuer_el is not None else ""

    return {"id": request_id, "acs_url": acs_url, "issuer": issuer}
