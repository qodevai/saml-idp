"""Service Provider registry — trust anchor for AuthnRequest validation.

In a production federation, SPs enroll out-of-band: the SP gives the IdP
its metadata (including its public signing cert), which the IdP stores
as the trust anchor for that SP. Subsequently, the IdP validates signed
AuthnRequests against this pinned cert — blocking forged requests from
impostors who claim to be that SP.

For this prototype we keep the registry as a JSON file. Production IdPs
typically ingest SP metadata XML and refresh periodically.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from config import Config


@dataclass
class ServiceProvider:
    entity_id: str
    cert_path: Path

    def cert_bytes(self) -> bytes:
        return self.cert_path.read_bytes()


def load_registry(path: Path | None = None) -> dict[str, ServiceProvider]:
    """Return a dict mapping entityID → ServiceProvider.

    Missing or malformed registry is treated as empty. A production IdP
    would fail hard here — we'd rather boot and reject requests than
    silently disable the check.
    """
    path = path or Config.SP_REGISTRY_JSON
    if not path.exists():
        return {}

    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}

    out: dict[str, ServiceProvider] = {}
    for entry in data.get("service_providers", []):
        entity_id = entry.get("entity_id")
        cert_path_str = entry.get("cert_path")
        if not entity_id or not cert_path_str:
            continue
        cert_path = Path(cert_path_str)
        if not cert_path.is_absolute():
            cert_path = path.parent / cert_path
        out[entity_id] = ServiceProvider(
            entity_id=entity_id, cert_path=cert_path
        )
    return out


def get_sp(entity_id: str, path: Path | None = None) -> ServiceProvider | None:
    return load_registry(path).get(entity_id)
