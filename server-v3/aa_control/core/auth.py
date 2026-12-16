from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Literal

AccessLevel = Literal["device", "full"]

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_SET = frozenset(CROCKFORD_ALPHABET)
_WHITESPACE_OR_DASH_RE = re.compile(r"[\s-]+")


def generate_device_user_code() -> str:
    """Generate an 8-character Crockford Base32 user code formatted as ``XXXX-XXXX``."""
    chars = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(8))
    return f"{chars[:4]}-{chars[4:]}"


def normalize_device_user_code(raw: str) -> str | None:
    """Normalize an 8-character Crockford Base32 user code to ``XXXX-XXXX`` (O->0, I/L->1)."""
    cleaned = _WHITESPACE_OR_DASH_RE.sub("", raw.upper()).replace("O", "0").replace("I", "1").replace("L", "1")
    if len(cleaned) != 8 or any(ch not in _CROCKFORD_SET for ch in cleaned):
        return None
    return f"{cleaned[:4]}-{cleaned[4:]}"


# ---------------------------------------------------------------------------
# Password hashing (PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------

PASSWORD_ALGORITHM = "pbkdf2_sha256"

#: Work factor for every *new* password hash. OWASP's 2023 guidance for PBKDF2-HMAC-SHA256 is
#: 600 000 iterations; the previous 120 000 default made offline cracking far cheaper.
DEFAULT_PASSWORD_ITERATIONS = 600_000

#: Work factor of the legacy 3-field record format ``pbkdf2_sha256$<salt>$<digest>`` that v2
#: deployments used and that this server still has to verify after an in-place upgrade.
LEGACY_PASSWORD_ITERATIONS = 120_000

#: Bounds accepted for ``AA_CONTROL_PASSWORD_ITERATIONS``. The lower bound is deliberately below
#: the recommended target so an existing deployment that raised the value (but stayed under 600k)
#: keeps verifying its stored hashes; anything under 100k is treated as a misconfiguration.
MIN_PASSWORD_ITERATIONS = 100_000
MAX_PASSWORD_ITERATIONS = 4_000_000


@dataclass(frozen=True)
class PasswordHash:
    """Parsed PBKDF2 record: ``pbkdf2_sha256$<iterations>$<salt>$<digest>`` (v3) or the 3-field v2 form."""

    iterations: int
    salt: str
    digest: str
    legacy: bool


def hash_password(password: str, *, salt: str | None = None, iterations: int | None = None) -> str:
    """Hash a password as ``pbkdf2_sha256$<iterations>$<salt>$<digest>``.

    The iteration count is part of the record, so raising ``AA_CONTROL_PASSWORD_ITERATIONS`` never
    invalidates existing passwords: old records keep verifying with their own work factor until the
    next successful login rehashes them (see :func:`password_hash_needs_rehash`).
    """
    effective = int(iterations) if iterations is not None else DEFAULT_PASSWORD_ITERATIONS
    if effective <= 0:
        raise ValueError("password hash iterations must be positive")
    salt = salt or secrets.token_urlsafe(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), effective)
    return f"{PASSWORD_ALGORITHM}${effective}${salt}${_b64_bytes(digest)}"


def parse_password_hash(stored: str) -> PasswordHash | None:
    """Split a stored record into algorithm parameters, tolerating both the v2 and v3 layouts."""
    parts = stored.split("$")
    if len(parts) == 3 and parts[0] == PASSWORD_ALGORITHM:
        # Legacy v2/v3 record: no iteration count, always produced with LEGACY_PASSWORD_ITERATIONS.
        if not parts[1] or not parts[2]:
            return None
        return PasswordHash(
            iterations=LEGACY_PASSWORD_ITERATIONS,
            salt=parts[1],
            digest=parts[2],
            legacy=True,
        )
    if len(parts) == 4 and parts[0] == PASSWORD_ALGORITHM:
        try:
            iterations = int(parts[1])
        except ValueError:
            return None
        if iterations <= 0 or not parts[2] or not parts[3]:
            return None
        return PasswordHash(iterations=iterations, salt=parts[2], digest=parts[3], legacy=False)
    return None


def password_salt(stored: str) -> str | None:
    parsed = parse_password_hash(stored)
    return parsed.salt if parsed is not None else None


def password_hash_needs_rehash(stored: str, *, target_iterations: int) -> bool:
    """True when a successfully verified record should be rewritten at the current work factor."""
    parsed = parse_password_hash(stored)
    if parsed is None:
        # Unknown algorithm: never silently replace something we cannot verify.
        return False
    return parsed.legacy or parsed.iterations < int(target_iterations)


def verify_password(password: str, stored: str, *, iterations: int | None = None) -> bool:
    """Verify ``password`` against a stored record of either layout.

    ``iterations`` is only a *fallback candidate* for the legacy 3-field layout, whose work factor
    was not recorded. A deployment that historically used a non-default value keeps working because
    both the configured value and :data:`LEGACY_PASSWORD_ITERATIONS` are tried.
    """
    parsed = parse_password_hash(stored)
    if parsed is None:
        return False
    if not parsed.legacy:
        candidates = (parsed.iterations,)
    else:
        preferred = int(iterations) if iterations is not None else LEGACY_PASSWORD_ITERATIONS
        candidates = (
            (preferred,)
            if preferred == LEGACY_PASSWORD_ITERATIONS
            else (preferred, LEGACY_PASSWORD_ITERATIONS)
        )
    encoded = password.encode("utf-8")
    salt = parsed.salt.encode("utf-8")
    for candidate in candidates:
        if candidate <= 0:
            continue
        actual = _b64_bytes(hashlib.pbkdf2_hmac("sha256", encoded, salt, candidate))
        if hmac.compare_digest(actual, parsed.digest):
            return True
    return False


def hash_secret_digest(raw_secret: str) -> str:
    """SHA-256 hex digest used for stored refresh tokens, device secrets, preview tickets, and MCP tokens."""
    return hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()


def verify_secret_digest(raw_secret: str, expected_hex: str) -> bool:
    return hmac.compare_digest(hash_secret_digest(raw_secret), expected_hex)


def generate_opaque_token(prefix: str, nbytes: int = 32) -> str:
    return f"{prefix}{secrets.token_urlsafe(nbytes)}"


def create_access_token(
    *,
    secret_key: str,
    user_id: str,
    expires_in: int,
    token_type: str = "user",
    access_level: AccessLevel = "full",
    extra: dict[str, Any] | None = None,
    jti: str | None = None,
    token_version: int = 0,
) -> str:
    """Mint a self-signed HS256 access token.

    ``jti`` names this single token so a logout can deny exactly it (Redis deny-list), and ``ver``
    carries the user's ``token_version`` so a global sign-out (or an admin disabling the account)
    invalidates every token issued before the counter was bumped. Tokens minted before these claims
    existed have neither: they are treated as version 0 and cannot be revoked individually, which
    is exactly their remaining (bounded) lifetime.
    """
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": user_id,
        "typ": token_type,
        "lvl": access_level,
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in,
        "jti": jti or secrets.token_urlsafe(16),
        "ver": int(token_version),
    }
    if extra:
        payload.update(extra)
    signing_input = f"{_b64_json(header)}.{_b64_json(payload)}"
    sig = _b64_bytes(hmac.new(secret_key.encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest())
    return f"{signing_input}.{sig}"


def access_token_remaining_ttl(payload: dict[str, Any], *, now: float | None = None) -> int:
    """Seconds left before ``payload`` expires (never negative); 0 means already expired."""
    try:
        expires_at = int(payload.get("exp") or 0)
    except (TypeError, ValueError):
        return 0
    remaining = expires_at - int(now if now is not None else time.time())
    return remaining if remaining > 0 else 0


def access_token_version(payload: dict[str, Any]) -> int:
    """Read the ``ver`` claim, treating a pre-upgrade token without one as version 0."""
    raw = payload.get("ver", 0)
    if isinstance(raw, bool) or not isinstance(raw, int):
        try:
            return int(raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 0
    return raw


def verify_access_token(
    *,
    secret_key: str,
    token: str,
    expected_type: str = "user",
) -> dict[str, Any] | None:
    try:
        header_b64, payload_b64, sig = token.split(".", 2)
        header = json.loads(_b64_decode(header_b64).decode("utf-8"))
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            return None
        expected = _b64_bytes(
            hmac.new(secret_key.encode("utf-8"), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected, sig):
            return None
        data = json.loads(_b64_decode(payload_b64).decode("utf-8"))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("typ") != expected_type:
        return None
    if int(data.get("exp") or 0) < int(time.time()):
        return None
    if not isinstance(data.get("sub"), str) or not data["sub"]:
        return None
    return data


def is_self_signed_jwt_header(token: str) -> bool:
    """Quickly inspect whether a JWT declares ``alg == HS256`` (server-v3 self-signed token)."""
    try:
        header_b64, _, _ = token.split(".", 2)
        header = json.loads(_b64_decode(header_b64).decode("utf-8"))
        return isinstance(header, dict) and header.get("alg") == "HS256"
    except (ValueError, json.JSONDecodeError):
        return False


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed = _b64_bytes(digest)
    return hmac.compare_digest(computed, code_challenge)


@dataclass(frozen=True)
class ClientPrincipal:
    user_id: str
    client_id: str

    def format(self) -> str:
        return f"user:{self.user_id}/client:{self.client_id}"


@dataclass(frozen=True)
class DevicePrincipal:
    device_id: str

    def format(self) -> str:
        return f"device:{self.device_id}"


def format_client_principal(user_id: str, client_id: str) -> str:
    return f"user:{user_id}/client:{client_id}"


def format_device_principal(device_id: str) -> str:
    return f"device:{device_id}"


def parse_client_principal(principal: str | None) -> ClientPrincipal | None:
    if not principal or not principal.startswith("user:"):
        return None
    parts = principal.split("/client:", 1)
    if len(parts) != 2:
        return None
    user_id = parts[0].removeprefix("user:")
    client_id = parts[1]
    if not user_id or not client_id:
        return None
    return ClientPrincipal(user_id=user_id, client_id=client_id)


def parse_device_principal(principal: str | None) -> DevicePrincipal | None:
    if not principal or not principal.startswith("device:"):
        return None
    device_id = principal.removeprefix("device:")
    if not device_id or "/" in device_id:
        return None
    return DevicePrincipal(device_id=device_id)


def _b64_json(value: dict[str, Any]) -> str:
    return _b64_bytes(json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def _b64_bytes(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)
