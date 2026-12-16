"""Regression tests for the second server-v3 security round (M2, M14, M20, M16).

Every test here pins a structural defect that previously had no regression coverage:

* **M2** — a logged-out access token kept working until ``AA_CONTROL_ACCESS_TOKEN_TTL`` expired,
  and there was no way to sign out every device at once.
* **M14** — stored password hashes did not record their PBKDF2 iteration count, so raising
  ``AA_CONTROL_PASSWORD_ITERATIONS`` locked every existing user out.
* **M20** — ``AA_CONTROL_ROUTER_URL`` accepted a cleartext ``ws://`` URL for any host.
* **M16** — the server image had no ``USER`` (covered by ``test_dockerfile_non_root.py``).
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from aa_control.core.auth import (
    DEFAULT_PASSWORD_ITERATIONS,
    LEGACY_PASSWORD_ITERATIONS,
    hash_password,
    parse_password_hash,
    password_hash_needs_rehash,
    verify_password,
)
from aa_control.core.config import (
    ControlSettings,
    validate_password_iterations,
    validate_router_url,
)
from aa_control.infra.db import schema
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

_PASSWORD = "super-secret-123"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


async def _register(client: httpx.AsyncClient, email: str) -> dict[str, Any]:
    response = await client.post(
        "/auth/register",
        json={
            "email": email,
            "password": _PASSWORD,
            "display_name": email.split("@")[0],
            "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _login(client: httpx.AsyncClient, email: str) -> dict[str, Any]:
    response = await client.post("/auth/login", json={"email": email, "password": _PASSWORD})
    assert response.status_code == 200, response.text
    return response.json()


def _bearer(tokens: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _jwt_payload(token: str) -> dict[str, Any]:
    _header, payload, _sig = token.split(".", 2)
    padded = payload + "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


async def _stored_hash(db_engine: AsyncEngine, user_id: str) -> str:
    async with db_engine.connect() as conn:
        row = (
            await conn.execute(select(schema.users.c.password_hash).where(schema.users.c.id == user_id))
        ).first()
    assert row is not None
    return str(row[0])


async def _set_stored_hash(db_engine: AsyncEngine, user_id: str, value: str) -> None:
    async with db_engine.begin() as conn:
        await conn.execute(schema.users.update().where(schema.users.c.id == user_id).values(password_hash=value))


async def _user_token_version(db_engine: AsyncEngine, user_id: str) -> int:
    async with db_engine.connect() as conn:
        row = (
            await conn.execute(select(schema.users.c.token_version).where(schema.users.c.id == user_id))
        ).first()
    assert row is not None
    return int(row[0])


def _legacy_hash(password: str, *, iterations: int = LEGACY_PASSWORD_ITERATIONS) -> str:
    """Build a v2/v3 3-field record (``pbkdf2_sha256$<salt>$<digest>``) by hand."""
    salt = "legacy-salt-value"
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    encoded = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"pbkdf2_sha256${salt}${encoded}"


# ===========================================================================
# M2 — access tokens must be revocable
# ===========================================================================


async def test_logout_denies_the_presented_access_token_immediately(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    """Before the fix: the access token kept answering 200 until its `exp`."""
    session = await _register(http_client, "logout@example.test")
    other = await _login(http_client, "logout@example.test")
    hdr, other_hdr = _bearer(session), _bearer(other)

    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 200

    logout = await http_client.post(
        "/auth/logout",
        json={"refresh_token": session["refresh_token"]},
        headers=hdr,
    )
    assert logout.status_code == 200
    assert logout.json() == {"ok": True}

    revoked = await http_client.get("/auth/me", headers=hdr)
    assert revoked.status_code == 401
    assert revoked.json()["code"] == "unauthenticated"

    # A *different* session of the same account is untouched by a single-session logout.
    assert (await http_client.get("/auth/me", headers=other_hdr)).status_code == 200
    assert (await http_client.post("/auth/refresh", json={"refresh_token": other["refresh_token"]})).status_code == 200


async def test_logout_also_blocks_the_token_on_every_access_token_endpoint(
    http_client: httpx.AsyncClient,
) -> None:
    """All consumers of an access token share one verification function, so all must reject it."""
    session = await _register(http_client, "logout-all-paths@example.test")
    hdr = _bearer(session)
    assert (
        await http_client.post(
            "/auth/router-token", json={"client_id": "cli-1", "platform": "web"}, headers=hdr
        )
    ).status_code == 200

    assert (
        await http_client.post(
            "/auth/logout", json={"refresh_token": session["refresh_token"]}, headers=hdr
        )
    ).status_code == 200

    # `/auth/router-token` and `/auth/me` both authenticate through the same dependency.
    assert (
        await http_client.post(
            "/auth/router-token", json={"client_id": "cli-1", "platform": "web"}, headers=hdr
        )
    ).status_code == 401
    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 401


async def test_logout_without_an_authorization_header_still_works(
    http_client: httpx.AsyncClient,
) -> None:
    """Older clients only send the refresh token; that path must keep working unchanged."""
    session = await _register(http_client, "logout-legacy-client@example.test")

    response = await http_client.post("/auth/logout", json={"refresh_token": session["refresh_token"]})
    assert response.status_code == 200
    assert (await http_client.post("/auth/refresh", json={"refresh_token": session["refresh_token"]})).status_code == 401


async def test_logout_ignores_a_garbage_or_foreign_authorization_header(
    http_client: httpx.AsyncClient,
) -> None:
    """A malformed header must not turn logout into a 401 (the refresh token still gets revoked)."""
    session = await _register(http_client, "logout-garbage@example.test")
    for header in ({"Authorization": "Bearer not-a-jwt"}, {"Authorization": "Basic abc"}, {"Authorization": ""}):
        response = await http_client.post(
            "/auth/logout",
            json={"refresh_token": session["refresh_token"]},
            headers=header,
        )
        assert response.status_code == 200, response.text


async def test_logout_all_invalidates_every_access_and_refresh_token(
    http_client: httpx.AsyncClient,
) -> None:
    sessions = [_register(http_client, "logoutall@example.test")]
    first = await sessions[0]
    second = await _login(http_client, "logoutall@example.test")
    third = await _login(http_client, "logoutall@example.test")

    response = await http_client.post("/auth/logout-all", headers=_bearer(first))
    assert response.status_code == 200
    assert response.json() == {"ok": True}

    for tokens in (first, second, third):
        assert (await http_client.get("/auth/me", headers=_bearer(tokens))).status_code == 401
        assert (
            await http_client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
        ).status_code == 401

    # The account still works: a fresh login is issued at the new token version.
    fresh = await _login(http_client, "logoutall@example.test")
    assert (await http_client.get("/auth/me", headers=_bearer(fresh))).status_code == 200


async def test_logout_all_bumps_the_persisted_token_version(
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    tokens = await _register(http_client, "logoutall-version@example.test")
    user_id = tokens["user"]["id"]
    before = await _user_token_version(db_engine, user_id)
    assert _jwt_payload(tokens["access_token"])["ver"] == before

    assert (await http_client.post("/auth/logout-all", headers=_bearer(tokens))).status_code == 200
    after = await _user_token_version(db_engine, user_id)
    assert after == before + 1


async def test_access_token_carries_a_jti_and_the_current_token_version(
    http_client: httpx.AsyncClient,
) -> None:
    tokens = await _register(http_client, "jti-claims@example.test")
    claims = _jwt_payload(tokens["access_token"])
    assert isinstance(claims.get("jti"), str) and len(claims["jti"]) >= 16
    assert claims.get("ver") == 0
    # Two tokens for the same account never share a jti.
    second = await _login(http_client, "jti-claims@example.test")
    assert _jwt_payload(second["access_token"])["jti"] != claims["jti"]


async def test_blacklist_hit_does_not_create_side_effects_for_other_tokens(
    http_client: httpx.AsyncClient,
    redis_client: Any,
) -> None:
    """A normal request must not write anything; a logout writes exactly one deny key."""
    session = await _register(http_client, "no-side-effects@example.test")
    bystander = await _login(http_client, "no-side-effects@example.test")
    hdr = _bearer(session)

    before = set(await redis_client.keys("*"))
    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 200
    assert (await http_client.get("/auth/me", headers=_bearer(bystander))).status_code == 200
    assert set(await redis_client.keys("*")) == before, "token validation must not write to Redis"

    assert (
        await http_client.post(
            "/auth/logout", json={"refresh_token": session["refresh_token"]}, headers=hdr
        )
    ).status_code == 200

    jti = _jwt_payload(session["access_token"])["jti"]
    deny_keys = [
        key.decode("utf-8") if isinstance(key, bytes) else str(key)
        for key in await redis_client.keys("*")
        if jti in (key.decode("utf-8") if isinstance(key, bytes) else str(key))
    ]
    assert deny_keys == [f"aa:v3:jwt:deny:{jti}"]
    # The deny entry is bounded by the token's own remaining lifetime (default TTL 3600 s).
    ttl = await redis_client.ttl(deny_keys[0])
    assert 0 < int(ttl) <= 3600

    # The bystander token still authenticates (the deny-list is per-jti, not per-user).
    assert (await http_client.get("/auth/me", headers=_bearer(bystander))).status_code == 200


async def test_token_version_mismatch_rejects_a_token_without_any_redis_entry(
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    redis_client: Any,
) -> None:
    """Global revocation is DB-backed, so it must work with an empty deny-list."""
    tokens = await _register(http_client, "version-mismatch@example.test")
    user_id = tokens["user"]["id"]
    assert not await redis_client.keys("aa:v3:jwt:deny:*")

    async with db_engine.begin() as conn:
        await conn.execute(
            schema.users.update()
            .where(schema.users.c.id == user_id)
            .values(token_version=schema.users.c.token_version + 1)
        )

    assert (await http_client.get("/auth/me", headers=_bearer(tokens))).status_code == 401
    assert not await redis_client.keys("aa:v3:jwt:deny:*")


async def test_admin_disable_and_password_reset_invalidate_existing_access_tokens(
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    admin = await _register(http_client, "admin-r2@example.test")
    member = await _register(http_client, "member-r2@example.test")
    admin_hdr = _bearer(admin)
    member_hdr = _bearer(member)
    member_id = member["user"]["id"]
    assert (await http_client.get("/auth/me", headers=member_hdr)).status_code == 200

    # Disabling the account kills the already-issued access token (via the version bump).
    disabled = await http_client.patch(
        f"/admin/users/{member_id}", json={"disabled": True}, headers=admin_hdr
    )
    assert disabled.status_code == 200
    assert await _user_token_version(db_engine, member_id) == 1
    assert (await http_client.get("/auth/me", headers=member_hdr)).status_code == 401

    # Re-enabling does not resurrect the old token: the version only moves forward.
    assert (
        await http_client.patch(f"/admin/users/{member_id}", json={"disabled": False}, headers=admin_hdr)
    ).status_code == 200
    assert (await http_client.get("/auth/me", headers=member_hdr)).status_code == 401

    fresh = await _login(http_client, "member-r2@example.test")
    fresh_hdr = _bearer(fresh)
    assert (await http_client.get("/auth/me", headers=fresh_hdr)).status_code == 200

    # A password reset also invalidates the tokens issued to the old password.
    reset = await http_client.patch(
        f"/admin/users/{member_id}", json={"password": "brand-new-password-456"}, headers=admin_hdr
    )
    assert reset.status_code == 200
    assert (await http_client.get("/auth/me", headers=fresh_hdr)).status_code == 401


async def test_redis_outage_degrades_the_denylist_instead_of_failing_every_request(
    app: Any,
    http_client: httpx.AsyncClient,
    redis_client: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Redis is on the hot path for every request; losing it must not become a total outage."""
    tokens = await _register(http_client, "redis-outage@example.test")
    hdr = _bearer(tokens)

    async def _failing_exists(*_args: Any, **_kwargs: Any) -> Any:
        raise ConnectionError("redis is down")

    monkeypatch.setattr(redis_client, "exists", _failing_exists)

    # 1. Requests keep being authenticated (degraded to the DB-backed version check).
    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 200
    degraded_at = app.state.auth_service._redis.denylist_degraded_at
    assert degraded_at is not None, "the degradation must be recorded (and logged as a warning)"

    # 2. A second failure inside the throttle window keeps the timestamp (no log flooding).
    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 200
    assert app.state.auth_service._redis.denylist_degraded_at == degraded_at

    # 3. Single-session logout cannot be recorded while Redis is down — documented degradation.
    assert (
        await http_client.post(
            "/auth/logout", json={"refresh_token": tokens["refresh_token"]}, headers=hdr
        )
    ).status_code == 200
    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 200

    # 4. Global sign-out still works: it is a DB write, not a Redis one.
    assert (await http_client.post("/auth/logout-all", headers=hdr)).status_code == 200
    assert (await http_client.get("/auth/me", headers=hdr)).status_code == 401


# ===========================================================================
# M14 — upgradable password KDF
# ===========================================================================


def test_legacy_three_field_hash_still_verifies() -> None:
    """Existing deployments store `pbkdf2_sha256$<salt>$<digest>`; they must keep logging in."""
    legacy = _legacy_hash(_PASSWORD)
    assert legacy.count("$") == 2
    assert verify_password(_PASSWORD, legacy)
    assert not verify_password("wrong-password", legacy)

    parsed = parse_password_hash(legacy)
    assert parsed is not None and parsed.legacy
    assert parsed.iterations == LEGACY_PASSWORD_ITERATIONS


def test_legacy_hash_verifies_when_the_configured_iterations_changed() -> None:
    """A deployment that raised the factor before the upgrade must not be locked out either.

    The 3-field record lost its work factor, so verification tries the configured value first and
    falls back to the historical 120 000 default.
    """
    legacy = _legacy_hash(_PASSWORD, iterations=LEGACY_PASSWORD_ITERATIONS)
    assert verify_password(_PASSWORD, legacy, iterations=DEFAULT_PASSWORD_ITERATIONS)
    assert verify_password(_PASSWORD, legacy, iterations=LEGACY_PASSWORD_ITERATIONS)


def test_four_field_hash_records_its_own_iteration_count() -> None:
    stored = hash_password(_PASSWORD, iterations=200_000)
    parts = stored.split("$")
    assert parts[0] == "pbkdf2_sha256" and parts[1] == "200000"
    assert verify_password(_PASSWORD, stored)
    # The record's own count wins: a different configured value does not break verification.
    assert verify_password(_PASSWORD, stored, iterations=DEFAULT_PASSWORD_ITERATIONS)
    assert not verify_password("wrong-password", stored)


def test_two_hashes_with_different_iterations_both_verify() -> None:
    """Before the fix both records shared one work factor and interfered with each other."""
    low = hash_password(_PASSWORD, iterations=LEGACY_PASSWORD_ITERATIONS)
    high = hash_password(_PASSWORD, iterations=300_000)
    assert low.split("$")[1] == "120000"
    assert high.split("$")[1] == "300000"
    assert verify_password(_PASSWORD, low)
    assert verify_password(_PASSWORD, high)
    assert not verify_password("other-password", low)
    assert not verify_password("other-password", high)


@pytest.mark.parametrize(
    "stored",
    ["", "not-a-hash", "bcrypt$1$2", "pbkdf2_sha256$0$salt$digest", "pbkdf2_sha256$nan$salt$digest", "pbkdf2_sha256$$"],
)
def test_malformed_password_records_never_verify(stored: str) -> None:
    assert verify_password(_PASSWORD, stored) is False
    assert parse_password_hash(stored) is None


def test_password_hash_needs_rehash_only_for_legacy_or_weaker_records() -> None:
    legacy = _legacy_hash(_PASSWORD)
    weak = hash_password(_PASSWORD, iterations=LEGACY_PASSWORD_ITERATIONS)
    strong = hash_password(_PASSWORD, iterations=DEFAULT_PASSWORD_ITERATIONS)

    assert password_hash_needs_rehash(legacy, target_iterations=DEFAULT_PASSWORD_ITERATIONS) is True
    assert password_hash_needs_rehash(weak, target_iterations=DEFAULT_PASSWORD_ITERATIONS) is True
    assert password_hash_needs_rehash(strong, target_iterations=DEFAULT_PASSWORD_ITERATIONS) is False
    # An unknown algorithm is never rewritten behind the user's back.
    assert password_hash_needs_rehash("bcrypt$whatever", target_iterations=DEFAULT_PASSWORD_ITERATIONS) is False


async def test_login_transparently_upgrades_a_legacy_hash(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    tokens = await _register(http_client, "rehash@example.test")
    user_id = tokens["user"]["id"]
    await _set_stored_hash(db_engine, user_id, _legacy_hash(_PASSWORD))

    response = await http_client.post("/auth/login", json={"email": "rehash@example.test", "password": _PASSWORD})
    assert response.status_code == 200

    upgraded = await _stored_hash(db_engine, user_id)
    parsed = parse_password_hash(upgraded)
    assert parsed is not None and not parsed.legacy
    assert parsed.iterations == app.state.settings.password_iterations
    assert verify_password(_PASSWORD, upgraded)

    # The upgraded record keeps working and is not rewritten again.
    again = await http_client.post("/auth/login", json={"email": "rehash@example.test", "password": _PASSWORD})
    assert again.status_code == 200
    assert await _stored_hash(db_engine, user_id) == upgraded


async def test_login_upgrades_a_hash_below_the_current_work_factor(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    tokens = await _register(http_client, "rehash-weak@example.test")
    user_id = tokens["user"]["id"]
    await _set_stored_hash(db_engine, user_id, hash_password(_PASSWORD, iterations=200))
    parsed_before = parse_password_hash(await _stored_hash(db_engine, user_id))
    assert parsed_before is not None and parsed_before.iterations == 200

    assert (
        await http_client.post("/auth/login", json={"email": "rehash-weak@example.test", "password": _PASSWORD})
    ).status_code == 200
    parsed_after = parse_password_hash(await _stored_hash(db_engine, user_id))
    assert parsed_after is not None
    assert parsed_after.iterations == app.state.settings.password_iterations


async def test_login_does_not_touch_the_hash_when_it_is_already_at_target(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _register(http_client, "no-rehash@example.test")
    repo = app.state.auth_service._repo
    writes: list[Any] = []
    original = repo.update_user_password_hash

    async def _spy(*args: Any, **kwargs: Any) -> Any:
        writes.append((args, kwargs))
        return await original(*args, **kwargs)

    monkeypatch.setattr(repo, "update_user_password_hash", _spy)

    assert (
        await http_client.post("/auth/login", json={"email": "no-rehash@example.test", "password": _PASSWORD})
    ).status_code == 200
    assert writes == []


async def test_a_failed_rehash_never_blocks_a_successful_login(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tokens = await _register(http_client, "rehash-failure@example.test")
    await _set_stored_hash(db_engine, tokens["user"]["id"], _legacy_hash(_PASSWORD))

    repo = app.state.auth_service._repo

    async def _broken(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("database hiccup")

    monkeypatch.setattr(repo, "update_user_password_hash", _broken)

    response = await http_client.post(
        "/auth/login", json={"email": "rehash-failure@example.test", "password": _PASSWORD}
    )
    assert response.status_code == 200


def test_from_env_rejects_absurdly_small_password_iterations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_PASSWORD_ITERATIONS", "1000")
    with pytest.raises(ValueError, match="AA_CONTROL_PASSWORD_ITERATIONS"):
        ControlSettings.from_env()


def test_from_env_rejects_an_absurdly_large_password_iterations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_PASSWORD_ITERATIONS", "50000000")
    with pytest.raises(ValueError, match="AA_CONTROL_PASSWORD_ITERATIONS"):
        ControlSettings.from_env()


def test_from_env_defaults_new_hashes_to_the_owasp_baseline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.delenv("AA_CONTROL_PASSWORD_ITERATIONS", raising=False)
    monkeypatch.delenv("AGENT_SERVER_PASSWORD_ITERATIONS", raising=False)
    settings = ControlSettings.from_env()
    assert settings.password_iterations == DEFAULT_PASSWORD_ITERATIONS == 600_000


def test_from_env_accepts_a_low_but_not_absurd_password_iterations(monkeypatch: pytest.MonkeyPatch) -> None:
    """Existing deployments may sit between the hard floor and the recommendation; keep booting."""
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_PASSWORD_ITERATIONS", "150000")
    settings = ControlSettings.from_env()
    assert settings.password_iterations == 150_000


def test_validate_password_iterations_bounds() -> None:
    assert validate_password_iterations(100_000) == 100_000
    assert validate_password_iterations(600_000) == 600_000
    with pytest.raises(ValueError):
        validate_password_iterations(99_999)
    with pytest.raises(ValueError):
        validate_password_iterations(4_000_001)


# ===========================================================================
# M20 — cleartext Router URLs are only acceptable on local/private hosts
# ===========================================================================


@pytest.mark.parametrize(
    "url",
    [
        # The official docker/v3/compose.yml default (single-label service name on the project net).
        "ws://router:8765",
        "ws://meshcall-router:8765",
        "ws://127.0.0.1:8765",
        "ws://127.0.0.1",
        "ws://localhost:8765",
        "ws://[::1]:8765",
        "ws://10.1.2.3:8765",
        "ws://172.16.5.4:8765",
        "ws://192.168.1.20:8765",
        "ws://169.254.10.10:8765",
        "http://router:8765",
        # Private-use name spaces (RFC 6762 / Kubernetes / ICANN "internal").
        "ws://router.local:8765",
        "ws://mesh.svc:8765",
        # TLS is accepted for any host.
        "wss://router:8765",
        "wss://public.example.com/mesh",
        "https://public.example.com/mesh",
    ],
)
def test_router_url_validation_accepts_local_private_and_tls_targets(url: str) -> None:
    assert validate_router_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "ws://public.example.com",
        "ws://router.example.com:8765",
        "ws://notlocal.example.com",
        "ws://local.example.com",
        "ws://8.8.8.8:8765",
        "http://api.example.com/mesh",
    ],
)
def test_router_url_validation_rejects_public_cleartext_targets(url: str) -> None:
    with pytest.raises(ValueError, match="cleartext"):
        validate_router_url(url)


@pytest.mark.parametrize("url", ["", "  ", "ftp://router:8765", "router:8765"])
def test_router_url_validation_rejects_unsupported_values(url: str) -> None:
    with pytest.raises(ValueError):
        validate_router_url(url)


def test_from_env_accepts_the_official_compose_router_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """`AA_CONTROL_ROUTER_URL=ws://router:8765` is the shipped Compose default; it must boot."""
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_ROUTER_URL", "ws://router:8765")
    monkeypatch.delenv("AA_CONTROL_ROUTERS_JSON", raising=False)
    settings = ControlSettings.from_env()
    assert len(settings.routers) == 1
    assert settings.routers[0].url == "ws://router:8765"
    assert settings.routers[0].bootstrap_urls == ("ws://router:8765",)


def test_from_env_rejects_a_public_cleartext_router_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_ROUTER_URL", "ws://public.example.com:8765")
    monkeypatch.delenv("AA_CONTROL_ROUTERS_JSON", raising=False)
    with pytest.raises(ValueError, match="cleartext ws://"):
        ControlSettings.from_env()


def test_from_env_validates_failover_router_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_ROUTER_URL", "ws://router:8765,ws://public.example.com:8765")
    monkeypatch.delenv("AA_CONTROL_ROUTERS_JSON", raising=False)
    with pytest.raises(ValueError, match="cleartext ws://"):
        ControlSettings.from_env()


def test_from_env_validates_routers_json_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv(
        "AA_CONTROL_ROUTERS_JSON",
        json.dumps(
            [
                {
                    "id": "r1",
                    "url": "ws://public.example.com:8765",
                    "username": "c",
                    "password": "p",
                }
            ]
        ),
    )
    with pytest.raises(ValueError, match="cleartext ws://"):
        ControlSettings.from_env()


def test_from_env_keeps_a_private_cluster_working(monkeypatch: pytest.MonkeyPatch) -> None:
    """A self-hosted cluster on private hosts (the cluster Compose file) must still render."""
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv(
        "AA_CONTROL_ROUTERS_JSON",
        json.dumps(
            [
                {
                    "id": "r1",
                    "url": "ws://router-1:8765",
                    "failover_urls": ["ws://10.0.0.11:8765"],
                    "public_url": "wss://aa.example.test/mesh",
                    "username": "c",
                    "password": "p",
                }
            ]
        ),
    )
    settings = ControlSettings.from_env()
    assert settings.routers[0].url == "ws://router-1:8765"
    assert settings.routers[0].bootstrap_urls == ("ws://router-1:8765", "ws://10.0.0.11:8765")
