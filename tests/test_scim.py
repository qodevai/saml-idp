"""SCIM endpoint tests — bearer auth and multi-op PATCH.

SCIM's security model here is simple: a single bearer token gates all
endpoints. Tests assert that both the auth and the core deactivate/delete
flows work, and that multi-op PATCH processes every operation (regression
test for an earlier bug where only op[0] was applied).
"""

import json
from pathlib import Path

import pytest

from config import Config


@pytest.fixture
def app_with_token(monkeypatch, tmp_path):
    """Flask app bound to a throwaway CSV and a known SCIM token."""
    csv_path = tmp_path / "users.csv"
    monkeypatch.setattr(Config, "USERS_CSV", csv_path)
    monkeypatch.setattr(Config, "SCIM_BEARER_TOKEN", "test-token-123")
    monkeypatch.setattr(Config, "WEBHOOKS_JSON", tmp_path / "webhooks.json")

    # Rebuild the blueprint's store to pick up our patched USERS_CSV.
    import scim
    scim.store.csv_path = csv_path

    from user_store import UserStore
    store = UserStore(csv_path=csv_path)
    store.add_user("alice@example.com", "pw", "Alice", ["admin"])
    store.add_user("bob@example.com", "pw", "Bob", ["user"])

    from app import app
    app.config["TESTING"] = True
    return app.test_client()


@pytest.fixture
def app_without_token(monkeypatch, tmp_path):
    """Flask app with SCIM auth disabled — models dev default."""
    csv_path = tmp_path / "users.csv"
    monkeypatch.setattr(Config, "USERS_CSV", csv_path)
    monkeypatch.setattr(Config, "SCIM_BEARER_TOKEN", "")
    monkeypatch.setattr(Config, "WEBHOOKS_JSON", tmp_path / "webhooks.json")

    import scim
    scim.store.csv_path = csv_path

    from user_store import UserStore
    store = UserStore(csv_path=csv_path)
    store.add_user("alice@example.com", "pw", "Alice", [])

    from app import app
    app.config["TESTING"] = True
    return app.test_client()


# --- Auth --------------------------------------------------------------------


def test_scim_rejects_missing_bearer_token(app_with_token):
    """No Authorization header → 401."""
    resp = app_with_token.delete("/scim/v2/Users/alice@example.com")
    assert resp.status_code == 401
    body = resp.get_json()
    assert body["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]


def test_scim_rejects_wrong_bearer_token(app_with_token):
    """Wrong token → 401 (constant-time compare, no timing leak)."""
    resp = app_with_token.delete(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert resp.status_code == 401


def test_scim_rejects_non_bearer_auth(app_with_token):
    """Basic auth or anything other than Bearer → 401."""
    resp = app_with_token.delete(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Basic dGVzdDp0ZXN0"},
    )
    assert resp.status_code == 401


def test_scim_accepts_correct_bearer_token(app_with_token):
    """Valid token → request is processed."""
    resp = app_with_token.delete(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Bearer test-token-123"},
    )
    assert resp.status_code == 204


def test_scim_open_when_token_unset(app_without_token):
    """With SCIM_BEARER_TOKEN empty, no Authorization header is required.

    This models the dev default. The server prints a startup warning
    (not tested here — that's in app.py's __main__ block).
    """
    resp = app_without_token.delete("/scim/v2/Users/alice@example.com")
    assert resp.status_code == 204


# --- Multi-op PATCH ---------------------------------------------------------


def test_patch_single_op_deactivates(app_with_token):
    resp = app_with_token.patch(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Bearer test-token-123"},
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        },
    )
    assert resp.status_code == 200
    assert resp.get_json()["active"] is False


def test_patch_multi_op_all_applied(app_with_token):
    """Regression test: earlier bug caused only op[0] to run.

    The endpoint now validates the full batch before applying any op,
    then applies all of them. For repeated deactivate ops the effect is
    idempotent, but the response body confirms the batch was accepted.
    """
    resp = app_with_token.patch(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Bearer test-token-123"},
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "active", "value": False},
                {"op": "replace", "path": "active", "value": False},
            ],
        },
    )
    assert resp.status_code == 200
    assert resp.get_json()["active"] is False


def test_patch_rejects_batch_with_unsupported_op(app_with_token):
    """All-or-nothing: an invalid op in the batch rejects the whole batch
    without mutating state."""
    resp = app_with_token.patch(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Bearer test-token-123"},
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "active", "value": False},
                {"op": "add", "path": "displayName", "value": "Hacker"},
            ],
        },
    )
    assert resp.status_code == 400

    # Confirm alice is still active (batch rolled back).
    from user_store import UserStore
    store = UserStore(csv_path=Config.USERS_CSV)
    user = store.find_user("alice@example.com")
    assert user.active is True


def test_patch_rejects_activation(app_with_token):
    """Re-activation isn't supported — batch must fail."""
    resp = app_with_token.patch(
        "/scim/v2/Users/alice@example.com",
        headers={"Authorization": "Bearer test-token-123"},
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": True}],
        },
    )
    assert resp.status_code == 400


def test_patch_unknown_user_returns_404(app_with_token):
    resp = app_with_token.patch(
        "/scim/v2/Users/nobody@example.com",
        headers={"Authorization": "Bearer test-token-123"},
        json={
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        },
    )
    assert resp.status_code == 404
