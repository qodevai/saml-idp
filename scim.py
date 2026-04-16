"""SCIM 2.0 deprovisioning endpoints — Flask Blueprint."""

import hmac

from flask import Blueprint, jsonify, request

from config import Config
from user_store import UserStore
from webhooks import dispatch_event

scim_bp = Blueprint("scim", __name__, url_prefix="/scim/v2")
store = UserStore()

SCIM_SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
SCIM_SCHEMA_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


def scim_error(status: int, detail: str):
    return (
        jsonify({"schemas": [SCIM_SCHEMA_ERROR], "detail": detail, "status": status}),
        status,
    )


@scim_bp.before_request
def require_bearer_token():
    """Enforce bearer-token auth when SCIM_BEARER_TOKEN is configured.

    If the env var is unset, SCIM is open — intended only for local dev.
    app.py prints a startup warning in that case. Using hmac.compare_digest
    gives constant-time comparison so a timing side-channel can't reveal
    the token one byte at a time.
    """
    expected = Config.SCIM_BEARER_TOKEN
    if not expected:
        return None  # auth disabled

    header = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if not header.startswith(prefix):
        return scim_error(401, "Missing or malformed Authorization header")

    provided = header[len(prefix):]
    if not hmac.compare_digest(provided, expected):
        return scim_error(401, "Invalid bearer token")

    return None


def user_to_scim(user) -> dict:
    return {
        "schemas": [SCIM_SCHEMA_USER],
        "id": user.email,
        "userName": user.email,
        "displayName": user.display_name,
        "active": user.active,
        "emails": [{"value": user.email, "primary": True}],
    }


@scim_bp.route("/Users/<email>", methods=["DELETE"])
def delete_user(email: str):
    """Delete a user from the IdP."""
    user = store.find_user(email)
    if user is None:
        return scim_error(404, f"User not found: {email}")

    user_data = user.to_dict()
    deleted = store.delete_user(email)
    if not deleted:
        return scim_error(500, "Failed to delete user")

    dispatch_event("user.deleted", user_data)
    return "", 204


@scim_bp.route("/Users/<email>", methods=["PATCH"])
def patch_user(email: str):
    """SCIM PATCH — supports 'replace' operation on 'active' attribute.

    All Operations in a batch are validated before any are applied, so a
    partially invalid batch is rejected atomically (SCIM §3.5.2 leaves
    atomicity up to the implementation; all-or-nothing is the safer
    default for a prototype).
    """
    user = store.find_user(email)
    if user is None:
        return scim_error(404, f"User not found: {email}")

    body = request.get_json(silent=True)
    if not body:
        return scim_error(400, "Request body is required")

    schemas = body.get("schemas", [])
    if SCIM_SCHEMA_PATCH not in schemas:
        return scim_error(400, f"Missing required schema: {SCIM_SCHEMA_PATCH}")

    operations = body.get("Operations", [])
    if not operations:
        return scim_error(400, "No operations provided")

    # Validate all ops first — reject the whole batch if any is unsupported.
    for op in operations:
        op_type = op.get("op", "").lower()
        path = op.get("path", "")
        value = op.get("value")

        if op_type != "replace" or path != "active":
            return scim_error(400, f"Unsupported operation: {op_type} {path}")
        # active=true not implemented for this prototype.
        if value not in (False, "false"):
            return scim_error(400, "Only deactivation (active=false) is supported")

    # All ops valid — apply. For a single deactivation target, the ops are
    # idempotent so running them in order is fine.
    result = user
    for _ in operations:
        applied = store.deactivate_user(email)
        if applied is None:
            return scim_error(500, "Failed to deactivate user")
        result = applied

    dispatch_event("user.deactivated", result.to_dict())
    return jsonify(user_to_scim(result))
