"""Assertion validity windows — NotBefore / NotOnOrAfter enforcement.

SAML Core §2.5.1.2: an assertion is usable only during
[NotBefore, NotOnOrAfter). These tests exercise the IdP's emitted
timestamps so we can demonstrate replay-window semantics to the SP.

The IdP's job: emit correct bounds.
The SP's job: REJECT assertions outside them.

In a real deployment, the SP enforces; the IdP cannot. We test that our
bounds are emitted correctly, and sketch the SP-side check.
"""

from datetime import datetime, timezone

from saml.assertion import build_saml_assertion


def _parse_iso(s: str) -> datetime:
    """Parse a SAML ISO8601 timestamp ('...Z')."""
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def test_not_on_or_after_is_in_the_future(user, request_id, sp_entity_id, acs_url, ns):
    """A freshly issued assertion's NotOnOrAfter must be in the future."""
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    conditions = a.find("saml:Conditions", ns)
    not_on_or_after = _parse_iso(conditions.get("NotOnOrAfter"))
    assert not_on_or_after > datetime.now(timezone.utc)


def test_window_is_short(user, request_id, sp_entity_id, acs_url, ns):
    """Total validity window is on the order of minutes, not hours.

    Short windows limit replay opportunities if an assertion leaks.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    conditions = a.find("saml:Conditions", ns)
    nb = _parse_iso(conditions.get("NotBefore"))
    noa = _parse_iso(conditions.get("NotOnOrAfter"))

    # Window = NotOnOrAfter - NotBefore should be under an hour.
    assert (noa - nb).total_seconds() < 3600


def test_sp_side_check_would_reject_expired_timestamp(user, request_id, sp_entity_id, acs_url, ns):
    """Demonstration: how an SP checks validity.

    We fabricate a 'receive time' after NotOnOrAfter and show the SP would
    reject. This is pedagogy — the real check lives at examples/sp_verifier.py.
    """
    from datetime import timedelta

    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    conditions = a.find("saml:Conditions", ns)
    noa = _parse_iso(conditions.get("NotOnOrAfter"))

    # Pretend the SP received this assertion one minute after expiry
    received_at = noa + timedelta(minutes=1)

    # The SP's rule from SAML Core §2.5.1.2:
    def sp_accepts(received: datetime, conditions_el) -> bool:
        nb = _parse_iso(conditions_el.get("NotBefore"))
        noa = _parse_iso(conditions_el.get("NotOnOrAfter"))
        return nb <= received < noa

    assert sp_accepts(received_at, conditions) is False
    # And a well-timed receipt works:
    on_time = noa - timedelta(seconds=30)
    assert sp_accepts(on_time, conditions) is True


def test_sp_side_audience_check(user, request_id, sp_entity_id, acs_url, ns):
    """Audience check: SP rejects if its own entityID isn't listed.

    Models the "wrong audience" attack — assertion intended for SP-A
    stolen and replayed against SP-B.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    audiences = [
        el.text
        for el in a.findall(
            "saml:Conditions/saml:AudienceRestriction/saml:Audience", ns
        )
    ]

    # SP-A sees its own entityID and accepts:
    assert sp_entity_id in audiences
    # SP-B would check its entityID, see it's absent, and reject:
    assert "http://other-sp.example.com" not in audiences


def test_sp_side_in_response_to_check(user, request_id, sp_entity_id, acs_url, ns):
    """InResponseTo must match an AuthnRequest the SP issued.

    Unsolicited assertions (no InResponseTo) are technically legal per
    SAML Profiles §4.1.4.2 but SPs SHOULD refuse them unless they're
    explicitly configured for IdP-initiated flow.
    """
    a = build_saml_assertion(user, request_id, sp_entity_id, acs_url)
    scd = a.find("saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", ns)
    assert scd.get("InResponseTo") == request_id

    # SP side: "I issued request_id and it's still pending" → accept.
    # If the SP's pending request was something else, reject:
    stale_pending = "_some_other_request_id"
    assert scd.get("InResponseTo") != stale_pending
