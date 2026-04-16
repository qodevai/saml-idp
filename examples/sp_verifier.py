#!/usr/bin/env python3
"""Minimal SP-side SAML Response verifier — educational.

The IdP produces a signed SAML Response. A Service Provider must, at
minimum, perform these checks before honoring the assertion:

  1. Signature verification against the IdP's signing cert.
  2. Destination matches this SP's ACS URL.
  3. InResponseTo matches a live, pending AuthnRequest.
  4. Assertion's AudienceRestriction names this SP.
  5. Conditions.NotBefore <= now < Conditions.NotOnOrAfter (with skew).
  6. SubjectConfirmationData.NotOnOrAfter is in the future.
  7. Top-level Status is Success.

This script performs all of them and prints what it checked, making each
step visible. It is NOT a production verifier: there's no XML Schema
validation, no XSW (XML Signature Wrapping) defense, no replay cache,
no NameID policy enforcement. Those are large topics in themselves.

Usage:
  python examples/sp_verifier.py SAML_RESPONSE_B64 \\
      --cert certs/idp_cert.pem \\
      --expected-audience http://sp.example.com \\
      --expected-acs https://sp.example.com/acs \\
      --expected-request-id _demo001

Run against a live IdP:
  # 1. Start the IdP:  make run
  # 2. Capture a SAMLResponse from a manual flow (or use the companion
  #    docs/transcript.md pipeline).
  # 3. Feed the base64 response here.
"""

import argparse
import base64
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lxml import etree
from signxml import XMLVerifier


NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
NS = {"saml": NS_SAML, "samlp": NS_SAMLP, "ds": NS_DS}


# Color codes for pretty output — skipped if not a TTY.
if sys.stdout.isatty():
    OK, FAIL, INFO, RESET = "\033[92m", "\033[91m", "\033[94m", "\033[0m"
else:
    OK = FAIL = INFO = RESET = ""


class VerificationError(Exception):
    """Raised when any SP-side check fails. Message describes which one."""


def _parse_iso(s: str) -> datetime:
    """Parse SAML ISO8601 ('YYYY-MM-DDTHH:MM:SSZ') as UTC datetime."""
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _step(n: int, desc: str) -> None:
    print(f"{INFO}[{n}]{RESET} {desc}")


def _ok(msg: str) -> None:
    print(f"  {OK}✓{RESET} {msg}")


def _fail(msg: str) -> None:
    print(f"  {FAIL}✗{RESET} {msg}")


def verify_status(response: etree._Element) -> None:
    """Step 1: Response/Status/StatusCode must be Success."""
    _step(1, "Check top-level Status")
    code = response.find("samlp:Status/samlp:StatusCode", NS)
    if code is None:
        raise VerificationError("no StatusCode found")
    value = code.get("Value", "")
    if value != "urn:oasis:names:tc:SAML:2.0:status:Success":
        raise VerificationError(f"Status is not Success: {value}")
    _ok(f"Status = {value}")


def verify_destination(response: etree._Element, expected_acs: str) -> None:
    """Step 2: Response/@Destination must match this SP's ACS URL.

    Prevents assertions meant for another SP from being accepted, and
    defends against open-redirector forwarding attacks.
    """
    _step(2, "Check Destination matches our ACS")
    dest = response.get("Destination")
    if dest != expected_acs:
        raise VerificationError(f"Destination {dest!r} != expected {expected_acs!r}")
    _ok(f"Destination = {dest}")


def verify_in_response_to(response: etree._Element, expected_request_id: str) -> None:
    """Step 3: InResponseTo must match an AuthnRequest this SP issued.

    In a real SP, you'd consult a pending-request store. Here we pass in
    the expected value. The Assertion's SubjectConfirmationData also
    carries InResponseTo — both must match.
    """
    _step(3, "Check InResponseTo correlates with our AuthnRequest")
    irt = response.get("InResponseTo")
    if irt != expected_request_id:
        raise VerificationError(
            f"Response InResponseTo {irt!r} != expected {expected_request_id!r}"
        )
    _ok(f"Response.InResponseTo = {irt}")

    scd = response.find(
        "saml:Assertion/saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData",
        NS,
    )
    scd_irt = scd.get("InResponseTo") if scd is not None else None
    if scd_irt != expected_request_id:
        raise VerificationError(
            f"SubjectConfirmationData.InResponseTo {scd_irt!r} != expected {expected_request_id!r}"
        )
    _ok(f"SubjectConfirmationData.InResponseTo = {scd_irt}")


def verify_signature(response: etree._Element, cert_bytes: bytes) -> etree._Element:
    """Step 4: verify the XML signature on the Assertion.

    Our IdP signs the Assertion (not the Response wrapper). We verify
    the Assertion subtree against the pinned IdP cert. signxml's
    XMLVerifier raises on any failure — wrong key, tampered bytes,
    altered algorithm, or schema violation.

    Returns the verified Assertion element.
    """
    _step(4, "Verify XML signature on Assertion")
    assertion = response.find("saml:Assertion", NS)
    if assertion is None:
        raise VerificationError("no Assertion found in Response")

    try:
        verified = XMLVerifier().verify(assertion, x509_cert=cert_bytes).signed_xml
    except Exception as e:
        raise VerificationError(f"signature verification failed: {e}") from e

    _ok("Signature valid (RSA-SHA256, Exclusive C14N)")
    return verified


def verify_audience(assertion: etree._Element, expected_audience: str) -> None:
    """Step 5: AudienceRestriction must name this SP.

    Stops the "wrong audience" replay attack: SP-A's assertion replayed
    to SP-B must fail.
    """
    _step(5, "Check AudienceRestriction")
    audiences = [
        el.text
        for el in assertion.findall(
            "saml:Conditions/saml:AudienceRestriction/saml:Audience", NS
        )
    ]
    if expected_audience not in audiences:
        raise VerificationError(
            f"our audience {expected_audience!r} not in {audiences!r}"
        )
    _ok(f"Audience = {expected_audience}")


def verify_conditions_window(assertion: etree._Element, skew: timedelta) -> None:
    """Step 6: now must fall in [NotBefore, NotOnOrAfter).

    Allow `skew` of clock drift. SAML Core §2.5.1.2.
    """
    _step(6, "Check Conditions validity window")
    conditions = assertion.find("saml:Conditions", NS)
    nb = _parse_iso(conditions.get("NotBefore"))
    noa = _parse_iso(conditions.get("NotOnOrAfter"))
    now = datetime.now(timezone.utc)

    if now + skew < nb:
        raise VerificationError(f"assertion not yet valid: now={now}, NotBefore={nb}")
    if now >= noa + skew:
        raise VerificationError(f"assertion expired: now={now}, NotOnOrAfter={noa}")
    _ok(f"NotBefore={nb.isoformat()} <= now={now.isoformat()} < NotOnOrAfter={noa.isoformat()}")


def verify_subject_confirmation(assertion: etree._Element, skew: timedelta) -> None:
    """Step 7: SubjectConfirmationData.NotOnOrAfter must be in the future."""
    _step(7, "Check SubjectConfirmationData expiry")
    scd = assertion.find(
        "saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", NS
    )
    noa = _parse_iso(scd.get("NotOnOrAfter"))
    now = datetime.now(timezone.utc)
    if now >= noa + skew:
        raise VerificationError(
            f"SubjectConfirmation expired: now={now}, NotOnOrAfter={noa}"
        )
    _ok(f"SubjectConfirmationData.NotOnOrAfter = {noa.isoformat()}")


def print_subject(assertion: etree._Element) -> None:
    """Print extracted identity and attributes — for humans."""
    name_id = assertion.find("saml:Subject/saml:NameID", NS)
    print(f"\n{OK}Login accepted.{RESET}")
    print(f"  NameID: {name_id.text} (format: {name_id.get('Format')})")

    for attr in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
        name = attr.get("Name")
        values = [v.text for v in attr.findall("saml:AttributeValue", NS)]
        if len(values) == 1:
            print(f"  {name}: {values[0]}")
        else:
            print(f"  {name}: {values}")


def verify(
    saml_response_b64: str,
    cert_path: Path,
    expected_audience: str,
    expected_acs: str,
    expected_request_id: str,
    skew_seconds: int = 60,
) -> None:
    """Run all SP-side checks in order. Raises VerificationError on failure."""
    cert_bytes = cert_path.read_bytes()
    skew = timedelta(seconds=skew_seconds)

    xml_bytes = base64.b64decode(saml_response_b64)
    response = etree.fromstring(xml_bytes)

    verify_status(response)
    verify_destination(response, expected_acs)
    verify_in_response_to(response, expected_request_id)
    # Signature check returns the verified element — use that for subsequent
    # checks so we're inspecting trusted bytes.
    verified_assertion = verify_signature(response, cert_bytes)
    verify_audience(verified_assertion, expected_audience)
    verify_conditions_window(verified_assertion, skew)
    verify_subject_confirmation(verified_assertion, skew)

    print_subject(verified_assertion)


def main():
    parser = argparse.ArgumentParser(
        description="Minimal SP-side SAML Response verifier (educational).",
    )
    parser.add_argument("saml_response", help="Base64-encoded SAMLResponse")
    parser.add_argument("--cert", type=Path, required=True, help="Path to IdP signing cert (PEM)")
    parser.add_argument("--expected-audience", required=True, help="This SP's entityID")
    parser.add_argument("--expected-acs", required=True, help="This SP's ACS URL")
    parser.add_argument("--expected-request-id", required=True, help="The AuthnRequest ID we sent")
    parser.add_argument(
        "--skew-seconds", type=int, default=60,
        help="Clock skew tolerance in seconds (default: 60)",
    )
    args = parser.parse_args()

    try:
        verify(
            args.saml_response,
            args.cert,
            args.expected_audience,
            args.expected_acs,
            args.expected_request_id,
            args.skew_seconds,
        )
    except VerificationError as e:
        _fail(f"VERIFICATION FAILED: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
