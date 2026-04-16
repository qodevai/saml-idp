"""AuthnRequest parser tests — both HTTP bindings.

Spec: OASIS SAML Bindings 2.0 §3.4 (HTTP-Redirect), §3.5 (HTTP-POST).

HTTP-Redirect wire format:   base64(deflate(xml))
HTTP-POST wire format:       base64(xml)

The deflate is "raw" (RFC 1951), not zlib (RFC 1950) or gzip (RFC 1952).
This distinction trips up many first implementations — hence wbits=-15
in the parser.
"""

import base64
import zlib

import pytest

from saml.parser import parse_authn_request


AUTHN_REQUEST_XML = """<?xml version="1.0"?>
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_abc123"
    Version="2.0"
    IssueInstant="2024-01-01T00:00:00Z"
    Destination="http://localhost:5001/sso"
    AssertionConsumerServiceURL="https://sp.example.com/acs">
  <saml:Issuer>http://sp.example.com</saml:Issuer>
</samlp:AuthnRequest>"""


def test_parse_post_binding():
    """HTTP-POST: base64 only, no compression."""
    encoded = base64.b64encode(AUTHN_REQUEST_XML.encode("utf-8")).decode("ascii")
    result = parse_authn_request(encoded, binding="post")

    assert result["id"] == "_abc123"
    assert result["acs_url"] == "https://sp.example.com/acs"
    assert result["issuer"] == "http://sp.example.com"


def test_parse_redirect_binding():
    """HTTP-Redirect: raw deflate + base64.

    Raw DEFLATE means no zlib header/footer. The Python equivalent is
    zlib.compressobj with wbits=-15 to encode, zlib.decompress(data, -15)
    to decode.
    """
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = compressor.compress(AUTHN_REQUEST_XML.encode("utf-8")) + compressor.flush()
    encoded = base64.b64encode(deflated).decode("ascii")

    result = parse_authn_request(encoded, binding="redirect")

    assert result["id"] == "_abc123"
    assert result["acs_url"] == "https://sp.example.com/acs"
    assert result["issuer"] == "http://sp.example.com"


def test_parser_repads_stripped_base64():
    """Base64 padding is often stripped in URLs.

    URL-encoders may drop trailing '=' characters because '=' is reserved
    in query strings. The parser must re-pad before decoding.
    """
    # Craft XML whose byte length leaves non-zero base64 padding. Input bytes
    # must not be a multiple of 3 — the sample XML happens to be, so we add
    # a single character to a comment to change the length.
    xml = AUTHN_REQUEST_XML.replace("<saml:Issuer>", "<!--x--><saml:Issuer>")
    encoded = base64.b64encode(xml.encode("utf-8")).decode("ascii")
    assert encoded.endswith("=")  # sanity-check that padding exists to strip

    stripped = encoded.rstrip("=")
    assert len(stripped) < len(encoded), "expected stripped padding"

    # Must still parse correctly
    result = parse_authn_request(stripped, binding="post")
    assert result["id"] == "_abc123"


def test_parser_raises_on_garbage_input():
    """Invalid base64 or malformed XML should not silently succeed."""
    with pytest.raises(Exception):
        parse_authn_request("this is not base64!", binding="post")


def test_parser_handles_missing_optional_issuer():
    """Issuer is technically optional in AuthnRequest; parser returns empty string."""
    xml_no_issuer = """<?xml version="1.0"?>
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    ID="_noissuer"
    Version="2.0"
    IssueInstant="2024-01-01T00:00:00Z"
    AssertionConsumerServiceURL="https://sp.example.com/acs"/>"""
    encoded = base64.b64encode(xml_no_issuer.encode("utf-8")).decode("ascii")
    result = parse_authn_request(encoded, binding="post")

    assert result["id"] == "_noissuer"
    assert result["issuer"] == ""
