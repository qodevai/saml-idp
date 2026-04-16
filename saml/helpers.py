"""Shared helpers for SAML XML building."""

import uuid
from datetime import datetime, timezone

from lxml import etree


def now() -> datetime:
    return datetime.now(timezone.utc)


def fmt(dt: datetime) -> str:
    """Format datetime as SAML-compliant ISO8601 with trailing Z."""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def random_id() -> str:
    """Generate a random SAML ID (must start with non-digit per xsd:ID)."""
    return "_" + uuid.uuid4().hex


def build_element(tag, text=None, children=None, attrib=None):
    """Build an lxml element with optional text, children, and attributes."""
    el = etree.Element(tag, attrib=attrib or {})
    if text:
        el.text = text
    for child in children or []:
        el.append(child)
    return el
