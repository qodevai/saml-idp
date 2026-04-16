"""Webhook dispatch for user lifecycle events."""

import json
from datetime import datetime, timezone
from pathlib import Path

import requests

from config import Config


def load_webhooks() -> list[dict]:
    """Load webhook configurations from webhooks.json."""
    path = Config.WEBHOOKS_JSON
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def dispatch_event(event_type: str, user_data: dict) -> None:
    """Fire HTTP POST to all webhooks subscribed to this event type.

    Best-effort: 5s timeout, log failures, no retries.
    """
    webhooks = load_webhooks()
    payload = {
        "event": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user": user_data,
    }

    for hook in webhooks:
        if event_type not in hook.get("events", []):
            continue
        url = hook["url"]
        try:
            resp = requests.post(url, json=payload, timeout=5)
            print(f"Webhook {event_type} → {url}: {resp.status_code}")
        except requests.RequestException as e:
            print(f"Webhook {event_type} → {url}: FAILED ({e})")
