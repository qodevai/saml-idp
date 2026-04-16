"""User store tests — bcrypt auth, deactivation, duplicates.

The user store isn't SAML-specific, but its security properties are
critical: a timing-leak in password check would compromise every login,
and a deactivation bug would let ex-employees keep accessing SPs after
offboarding.
"""

import pytest

from user_store import User, UserStore


@pytest.fixture
def store(tmp_path):
    """Fresh UserStore backed by a throwaway CSV."""
    return UserStore(csv_path=tmp_path / "users.csv")


def test_add_and_find_user(store):
    store.add_user("alice@example.com", "pw1234", "Alice", ["admin"])
    user = store.find_user("alice@example.com")
    assert user is not None
    assert user.display_name == "Alice"
    assert user.roles == ["admin"]
    assert user.active is True


def test_find_user_is_case_insensitive(store):
    """Email addresses are case-insensitive per RFC 5321 local-part norms.

    Treating 'Alice@...' and 'alice@...' as distinct would let attackers
    register shadow accounts indistinguishable from legitimate users.
    """
    store.add_user("Alice@example.com", "pw", "Alice", [])
    assert store.find_user("alice@example.com") is not None
    assert store.find_user("ALICE@EXAMPLE.COM") is not None


def test_add_duplicate_user_raises(store):
    store.add_user("alice@example.com", "pw", "Alice", [])
    with pytest.raises(ValueError):
        store.add_user("alice@example.com", "pw2", "Alice", [])


def test_validate_correct_credentials(store):
    store.add_user("alice@example.com", "correctpass", "Alice", [])
    user = store.validate_credentials("alice@example.com", "correctpass")
    assert user is not None


def test_validate_wrong_password_returns_none(store):
    """Wrong password MUST yield None — not raise, not return user."""
    store.add_user("alice@example.com", "correctpass", "Alice", [])
    assert store.validate_credentials("alice@example.com", "wrongpass") is None


def test_validate_unknown_user_returns_none(store):
    """Unknown email yields None — same shape as wrong password.

    Returning the same result for both cases prevents username enumeration.
    """
    assert store.validate_credentials("nobody@example.com", "any") is None


def test_deactivated_user_cannot_login(store):
    """Deactivation MUST block login even with correct password.

    This is the security-critical invariant behind SCIM deprovisioning:
    an HR system flips active=false and the user is immediately locked out
    on their next SAML SSO attempt.
    """
    store.add_user("alice@example.com", "correctpass", "Alice", [])
    store.deactivate_user("alice@example.com")

    assert store.validate_credentials("alice@example.com", "correctpass") is None


def test_password_is_stored_as_bcrypt_hash(store):
    """Plaintext passwords MUST NEVER appear on disk.

    bcrypt hashes start with $2b$ (version) — a plaintext password check
    catches the most basic persistence bug.
    """
    store.add_user("alice@example.com", "mypassword", "Alice", [])
    users = store._read_users()

    hash_ = users[0].password_hash
    assert hash_.startswith("$2b$"), f"expected bcrypt hash, got {hash_!r}"
    assert "mypassword" not in hash_


def test_delete_user_removes_row(store):
    store.add_user("alice@example.com", "pw", "Alice", [])
    store.add_user("bob@example.com", "pw", "Bob", [])

    assert store.delete_user("alice@example.com") is True
    assert store.find_user("alice@example.com") is None
    assert store.find_user("bob@example.com") is not None


def test_delete_unknown_user_returns_false(store):
    """Deleting a non-existent user is a no-op (idempotent), returns False."""
    assert store.delete_user("nobody@example.com") is False


def test_roles_round_trip_through_csv(store):
    """Multi-valued roles serialize as comma-separated and round-trip cleanly."""
    store.add_user("alice@example.com", "pw", "Alice", ["admin", "user", "ops"])
    user = store.find_user("alice@example.com")
    assert user.roles == ["admin", "user", "ops"]
