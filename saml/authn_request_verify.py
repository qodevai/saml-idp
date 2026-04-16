"""AuthnRequest signature verification.

SAML has TWO very different mechanisms for signing AuthnRequests, one per
binding. Getting either wrong silently disables the check, which is why
these routines are deliberately verbose.

Binding        | Signature covers...              | Spec
---------------|----------------------------------|---------------------------
HTTP-Redirect  | URL query string octets          | SAML Bindings §3.4.4.1
HTTP-POST      | enveloped <ds:Signature> in XML  | SAML Bindings §3.5.6

Why the split? In HTTP-Redirect, the payload is deflate+base64 compressed.
Compression isn't deterministic — different deflaters produce different
bytes for the same XML — so signing the XML would break interop. The
signature instead covers the URL query string (which IS deterministic)
and the SP's cert is used as the trust anchor.

In HTTP-POST, payload size isn't a concern, so the request carries the
XML unmodified and the signature is embedded as in the Response flow.
"""

from __future__ import annotations

import base64
import urllib.parse
from typing import Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import load_pem_x509_certificate
from lxml import etree
from signxml import XMLVerifier

from .constants import NS_SAMLP


# SigAlg URIs to cryptography hash classes — we only support RSA-SHA256 and
# RSA-SHA1 (legacy, still common in older SP implementations — but the IdP
# MAY choose to reject SHA1).
_SIG_ALG_HASHES = {
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": hashes.SHA256,
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1": hashes.SHA1,
}


class SignatureVerificationError(Exception):
    """Raised when an AuthnRequest signature fails verification."""


def verify_redirect_signature(
    raw_query_string: str,
    cert_pem: bytes,
    allowed_alg_uris: Iterable[str] = ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",),
) -> None:
    """Verify the signature on an HTTP-Redirect AuthnRequest.

    The SP constructs the URL like:
      ?SAMLRequest=<pct-enc>&RelayState=<pct-enc>&SigAlg=<pct-enc>&Signature=<pct-enc>

    The SIGNED OCTETS are everything before '&Signature=' (i.e. the first
    3 or 4 parameters, in their URL-encoded form). The signature value is
    raw base64-encoded bytes (NOT percent-decoded until base64 decode).

    Arguments:
      raw_query_string: the query string as received, without leading '?'.
      cert_pem: the SP's signing cert in PEM bytes.
      allowed_alg_uris: allow-list of SigAlg URIs. Default excludes SHA-1.

    Raises SignatureVerificationError on any failure.
    """
    # 1. Split on '&Signature=' to recover signed-data prefix.
    #    The SP put Signature last per §3.4.4.1.
    marker = "&Signature="
    if marker not in raw_query_string:
        raise SignatureVerificationError(
            "no Signature parameter in query string — request is unsigned"
        )
    signed_octets, _, signature_part = raw_query_string.partition(marker)

    # 2. Extract SigAlg from the signed prefix (the signed-octets literally
    #    contain it — this is self-referential by design and prevents an
    #    attacker from downgrading the algorithm post-signing).
    params = dict(urllib.parse.parse_qsl(signed_octets, keep_blank_values=True))
    sig_alg = params.get("SigAlg")
    if not sig_alg:
        raise SignatureVerificationError("missing SigAlg parameter")
    if sig_alg not in allowed_alg_uris:
        raise SignatureVerificationError(
            f"SigAlg {sig_alg} not in allow-list {list(allowed_alg_uris)}"
        )

    # 3. Decode the signature value. The raw_query_string separator '&' and
    #    reserved chars are safe here; we just need to split off the
    #    Signature value before any subsequent '&' and URL-decode it.
    signature_b64 = signature_part.split("&", 1)[0]
    signature_b64_decoded = urllib.parse.unquote(signature_b64)
    signature = base64.b64decode(signature_b64_decoded)

    # 4. Load cert, extract public key.
    cert = load_pem_x509_certificate(cert_pem)
    public_key = cert.public_key()

    hash_alg = _SIG_ALG_HASHES[sig_alg]()

    # 5. Verify. Note signed_octets is an ASCII string — the SP signed the
    #    UTF-8/ASCII byte representation of the query string AS TRANSMITTED
    #    (before the server URL-decodes it).
    try:
        public_key.verify(
            signature,
            signed_octets.encode("ascii"),
            padding.PKCS1v15(),
            hash_alg,
        )
    except InvalidSignature as e:
        raise SignatureVerificationError(
            "signature does not match (wrong key, tampered query, or wrong algorithm)"
        ) from e


def verify_post_signature(xml_bytes: bytes, cert_pem: bytes) -> None:
    """Verify the enveloped signature on an HTTP-POST AuthnRequest.

    The AuthnRequest XML carries a <ds:Signature> as a child element.
    Same verification model as the Response Assertion flow.

    Raises SignatureVerificationError on any failure.
    """
    try:
        doc = etree.fromstring(xml_bytes)
    except etree.XMLSyntaxError as e:
        raise SignatureVerificationError(f"malformed XML: {e}") from e

    if etree.QName(doc).namespace != NS_SAMLP:
        raise SignatureVerificationError(
            f"not a samlp element: {etree.QName(doc)}"
        )

    try:
        XMLVerifier().verify(doc, x509_cert=cert_pem)
    except Exception as e:
        raise SignatureVerificationError(
            f"XML signature verification failed: {e}"
        ) from e


# --- Helpers for constructing test fixtures (used by tests) ------------------


def sign_redirect_query(
    saml_request_b64: str,
    relay_state: str | None,
    private_key_pem: bytes,
    sig_alg: str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
) -> str:
    """Build a signed URL query string in HTTP-Redirect form.

    Used by tests to produce valid signed inputs for verify_redirect_signature.
    Output is the query string (no leading '?').
    """
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    params = [("SAMLRequest", saml_request_b64)]
    if relay_state is not None:
        params.append(("RelayState", relay_state))
    params.append(("SigAlg", sig_alg))
    signed_octets = urllib.parse.urlencode(params)

    hash_alg = _SIG_ALG_HASHES[sig_alg]()
    signature = key.sign(
        signed_octets.encode("ascii"),
        padding.PKCS1v15(),
        hash_alg,
    )
    sig_b64 = base64.b64encode(signature).decode("ascii")
    return signed_octets + "&Signature=" + urllib.parse.quote(sig_b64, safe="")
