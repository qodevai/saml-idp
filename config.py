import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent


class Config:
    # Paths
    BASE_DIR = BASE_DIR
    CERT_DIR = BASE_DIR / "certs"
    KEY_FILE = CERT_DIR / "idp_key.pem"
    CERT_FILE = CERT_DIR / "idp_cert.pem"
    USERS_CSV = BASE_DIR / "users.csv"
    WEBHOOKS_JSON = BASE_DIR / "webhooks.json"
    SP_REGISTRY_JSON = BASE_DIR / "sp_registry.json"

    # IdP identity
    IDP_ENTITY_ID = os.getenv("IDP_ENTITY_ID", "http://localhost:5001/metadata")
    IDP_SSO_URL = os.getenv("IDP_SSO_URL", "http://localhost:5001/sso")
    IDP_SLO_URL = os.getenv("IDP_SLO_URL", "http://localhost:5001/slo")

    # JWT session
    JWT_SECRET = os.getenv("JWT_SECRET", "")
    JWT_ALGORITHM = "HS256"
    JWT_EXPIRY_MINUTES = int(os.getenv("JWT_EXPIRY_MINUTES", "30"))

    # SAML timing
    ASSERTION_NOT_ON_OR_AFTER_MINUTES = int(
        os.getenv("ASSERTION_NOT_ON_OR_AFTER_MINUTES", "5")
    )
    SESSION_NOT_ON_OR_AFTER_MINUTES = int(
        os.getenv("SESSION_NOT_ON_OR_AFTER_MINUTES", "15")
    )
    ASSERTION_NOT_BEFORE_SKEW_SECONDS = int(
        os.getenv("ASSERTION_NOT_BEFORE_SKEW_SECONDS", "60")
    )

    # Signed AuthnRequest enforcement. When true, only SPs listed in
    # sp_registry.json may initiate SSO, and their requests MUST be signed
    # with the matching cert. Default off for interop with samltest.id and
    # educational curl flows — flip on for production.
    REQUIRE_SIGNED_AUTHN_REQUESTS = os.getenv(
        "REQUIRE_SIGNED_AUTHN_REQUESTS", "false"
    ).lower() in ("true", "1", "yes")

    # SCIM bearer-token auth. When set, SCIM endpoints require
    # `Authorization: Bearer <token>`. When empty, SCIM is unauthenticated
    # (intended only for local dev) and the server prints a warning on boot.
    SCIM_BEARER_TOKEN = os.getenv("SCIM_BEARER_TOKEN", "")

    # Cookie
    FLASK_DEBUG = os.getenv("FLASK_DEBUG", "false").lower() in ("true", "1", "yes")

    # COOKIE_SECURE controls whether the session cookie is marked Secure
    # (browsers will only send it over HTTPS). Setting it True on an
    # http:// URL silently breaks login — the browser drops the cookie
    # every round-trip.
    # Auto-detect: Secure only when IDP_SSO_URL advertises HTTPS. Explicit
    # COOKIE_SECURE=true|false env overrides.
    _cookie_secure_env = os.getenv("COOKIE_SECURE")
    if _cookie_secure_env is not None:
        COOKIE_SECURE = _cookie_secure_env.lower() in ("true", "1", "yes")
    else:
        COOKIE_SECURE = IDP_SSO_URL.lower().startswith("https://")
    COOKIE_HTTPONLY = True
    COOKIE_SAMESITE = "Lax"

    @classmethod
    def validate(cls):
        errors = []
        if not cls.JWT_SECRET:
            errors.append("JWT_SECRET is not set")
        if not cls.CERT_DIR.is_dir():
            errors.append(f"CERT_DIR does not exist: {cls.CERT_DIR}")
        if errors:
            raise RuntimeError(
                "Configuration errors:\n" + "\n".join(f"  - {e}" for e in errors)
            )
