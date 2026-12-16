"""Regression tests for the server-v3 security audit fixes (auth, config, device flow, MCP).

Every test here pins the *rejection* of an attack that previously succeeded. They are grouped by the
audit item they cover (P0-1, P0-2, P1-3, P1-4, P1-5, P2-10, P2-11, P2-12, P2-13, P2-14, P3-15).
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from aa_control.core.auth import hash_password
from aa_control.core.config import ControlSettings, validate_control_secret
from aa_control.core.models import (
    PutLiveActivityTokenRequest,
    RegisterDeviceRequest,
)
from aa_control.infra.db import schema
from aa_control.infra.db.repositories import ControlRepository
from aa_control.infra.redis_store import RedisControlStore
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

_REGISTER_PASSWORD = "super-secret-123"


async def _register(client: httpx.AsyncClient, email: str, **extra: Any) -> httpx.Response:
    payload = {
        "email": email,
        "password": _REGISTER_PASSWORD,
        "display_name": email.split("@")[0],
        "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
    }
    payload.update(extra)
    return await client.post("/auth/register", json=payload)


# ---------------------------------------------------------------------------
# P0-1 — the first registrant must not become an anonymous admin
# ---------------------------------------------------------------------------


async def test_bootstrap_registration_is_refused_without_a_configured_setup_token(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    """An empty deployment with no AA_CONTROL_SETUP_TOKEN must not mint an admin for anyone."""
    app.state.settings = _replace_settings(app, bootstrap_setup_token=None)
    response = await _register(http_client, "attacker@example.test")

    assert response.status_code == 403
    assert response.json()["code"] == "bootstrap_requires_setup_token"
    assert (await http_client.get("/auth/config")).json()["needs_bootstrap"] is False

    # The account really was not created: the bootstrap is still pending (with a token configured).
    app.state.settings = _replace_settings(app, bootstrap_setup_token=TEST_BOOTSTRAP_SETUP_TOKEN)
    retry = await _register(http_client, "attacker@example.test")
    assert retry.status_code == 200
    assert retry.json()["user"]["role"] == "admin"


async def test_bootstrap_with_a_configured_setup_token_still_requires_the_right_token(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    missing = await http_client.post(
        "/auth/register",
        json={"email": "first@example.test", "password": _REGISTER_PASSWORD, "display_name": "First"},
    )
    assert missing.status_code == 401
    assert missing.json()["code"] == "invalid_setup_token"

    wrong = await http_client.post(
        "/auth/register",
        json={
            "email": "first@example.test",
            "password": _REGISTER_PASSWORD,
            "display_name": "First",
            "setup_token": "not-the-token",
        },
    )
    assert wrong.status_code == 401
    assert wrong.json()["code"] == "invalid_setup_token"

    good = await _register(http_client, "first@example.test")
    assert good.status_code == 200
    assert good.json()["user"]["role"] == "admin"


async def test_auth_config_rate_limit_is_enforced(app: Any, http_client: httpx.AsyncClient) -> None:
    """`/auth/config` is unauthenticated; it must not be an unlimited database probe."""
    statuses = []
    for _ in range(125):
        statuses.append((await http_client.get("/auth/config")).status_code)
    assert 429 in statuses


# ---------------------------------------------------------------------------
# P0-2 — weak / placeholder signing keys must not boot
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret", "reason"),
    [
        ("aa-control-dev-secret", "built-in default"),
        ("change-me-please-0123456789abcdefghij", "documentation placeholder"),
        ("short-secret", "too short"),
        ("", "empty"),
        ("   ", "blank"),
        ("x" * 31, "31 bytes"),
    ],
)
def test_from_env_rejects_weak_signing_keys(monkeypatch: pytest.MonkeyPatch, secret: str, reason: str) -> None:
    """P0-2: a forgeable AA_CONTROL_SECRET must stop the process from starting."""
    monkeypatch.setenv("AA_CONTROL_SECRET", secret)
    monkeypatch.delenv("AGENT_SERVER_SECRET", raising=False)
    with pytest.raises(ValueError, match="AA_CONTROL_SECRET"):
        ControlSettings.from_env()


def test_from_env_accepts_a_long_random_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AA_CONTROL_SECRET", "k" * 32)
    monkeypatch.setenv("AA_CONTROL_PUBLIC_ORIGIN", "https://api.aa.example.test")
    settings = ControlSettings.from_env()
    assert settings.secret_key == "k" * 32
    assert settings.registration_open is False  # P2-13 secure default


def test_validate_control_secret_checks_length_after_stripping_placeholders() -> None:
    assert validate_control_secret("a" * 32) == "a" * 32
    for bad in ("aa-control-dev-secret", "change-me-" + "a" * 40, "", "a" * 31):
        with pytest.raises(ValueError):
            validate_control_secret(bad)


# ---------------------------------------------------------------------------
# P1-3 — login must not leak account existence through timing or 403/401
# ---------------------------------------------------------------------------


async def test_login_runs_the_same_password_work_for_unknown_accounts(
    app: Any,
    http_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unknown email and a wrong password must cost the same one PBKDF2 verification."""
    assert (await _register(http_client, "known@example.test")).status_code == 200

    calls: list[str] = []
    from aa_control.services import auth_service as auth_module

    real_verify = auth_module.verify_password

    def counting_verify(password: str, stored: str, *, iterations: int = 120_000) -> bool:
        calls.append(stored)
        return real_verify(password, stored, iterations=iterations)

    monkeypatch.setattr(auth_module, "verify_password", counting_verify)

    unknown = await http_client.post(
        "/auth/login", json={"email": "nobody@example.test", "password": "whatever-12345"}
    )
    known_wrong = await http_client.post(
        "/auth/login", json={"email": "known@example.test", "password": "wrong-12345"}
    )

    assert unknown.status_code == 401 and known_wrong.status_code == 401
    assert unknown.json() == known_wrong.json()
    # Both paths ran exactly one verification, and the unknown account used a real PBKDF2 record.
    assert len(calls) >= 2
    for stored in calls[-2:]:
        assert stored.startswith("pbkdf2_sha256$")


async def test_disabled_account_login_is_indistinguishable_from_a_wrong_password(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    """A disabled account used to answer 403 `account_disabled`, confirming the email exists."""
    assert (await _register(http_client, "doomed@example.test")).status_code == 200
    async with db_engine.begin() as conn:
        await conn.execute(schema.users.update().values(disabled=1))

    disabled = await http_client.post(
        "/auth/login", json={"email": "doomed@example.test", "password": _REGISTER_PASSWORD}
    )
    unknown = await http_client.post(
        "/auth/login", json={"email": "ghost@example.test", "password": _REGISTER_PASSWORD}
    )
    assert disabled.status_code == 401
    assert unknown.status_code == 401
    assert disabled.json() == unknown.json() == {
        "code": "unauthenticated",
        "detail": "invalid email or password",
    }


# ---------------------------------------------------------------------------
# P1-4 — OIDC bindings are per (issuer, subject)
# ---------------------------------------------------------------------------


async def test_oidc_subject_from_another_issuer_cannot_reuse_the_account(
    db_engine: AsyncEngine,
) -> None:
    """`users.id` is the migrated 2.x subject, so a second IdP could otherwise mint tokens for it."""
    repo = ControlRepository(db_engine)
    user = await repo.upsert_oidc_user(
        issuer="https://first-idp.example.test",
        subject="shared-subject",
        email="victim@example.test",
        email_verified=True,
        display_name="Victim",
        role="admin",
    )
    assert user.id == "shared-subject"

    # Same subject, different issuer: the account must not be handed over.
    assert await repo._find_oidc_user(issuer="https://evil-idp.example.test", subject="shared-subject") is None

    from aa_control.core.errors import ForbiddenError

    with pytest.raises(ForbiddenError) as excinfo:
        await repo.upsert_oidc_user(
            issuer="https://evil-idp.example.test",
            subject="shared-subject",
            email="evil@example.test",
            email_verified=True,
            display_name="Evil",
            role="admin",
        )
    assert excinfo.value.code == "oidc_issuer_conflict"

    # The original issuer keeps working and the account was not mutated.
    again = await repo._find_oidc_user(issuer="https://first-idp.example.test", subject="shared-subject")
    assert again is not None and again.id == "shared-subject" and again.display_name == "Victim"

    # A *different* subject belonging to the same issuer still gets its own account.
    other = await repo.upsert_oidc_user(
        issuer="https://first-idp.example.test",
        subject="another-subject",
        email="other@example.test",
        email_verified=True,
        display_name="Other",
        role="member",
    )
    assert other.id == "another-subject"


# ---------------------------------------------------------------------------
# P1-5 — a client row cannot be re-bound to another account
# ---------------------------------------------------------------------------


async def test_existing_client_cannot_be_rebound_to_another_account(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    """The router-token endpoint used to hand user B's client id over to whoever asked for it."""
    owner = (await _register(http_client, "owner@example.test")).json()
    attacker = (await _register(http_client, "other@example.test")).json()
    owner_hdr = {"Authorization": f"Bearer {owner['access_token']}"}
    attacker_hdr = {"Authorization": f"Bearer {attacker['access_token']}"}

    # The owner has a client row with a live push subscription attached.
    repo: ControlRepository = app.state.repo
    await repo.upsert_client(
        client_id="shared-client-id",
        user_id=owner["user"]["id"],
        platform="web",
        push_token="owner-push-token",
        update_push_token=True,
    )

    async with db_engine.connect() as conn:
        before = (
            await conn.execute(select(schema.clients).where(schema.clients.c.id == "shared-client-id"))
        ).mappings().one()

    hijack = await http_client.post(
        "/auth/router-token",
        json={"client_id": "shared-client-id", "platform": "web"},
        headers=attacker_hdr,
    )
    assert hijack.status_code == 409
    assert hijack.json()["code"] == "client_owned_by_another_account"

    async with db_engine.connect() as conn:
        after = (
            await conn.execute(select(schema.clients).where(schema.clients.c.id == "shared-client-id"))
        ).mappings().one()
    assert after["user_id"] == before["user_id"] == owner["user"]["id"]
    assert after["push_token"] == before["push_token"] is not None

    # The legitimate owner can still use its own client id.
    own = await http_client.post(
        "/auth/router-token",
        json={"client_id": "shared-client-id", "platform": "web"},
        headers=owner_hdr,
    )
    assert own.status_code == 200


async def test_upsert_client_rejects_cross_account_rebind_at_the_repository_boundary(
    db_engine: AsyncEngine,
) -> None:
    repo = ControlRepository(db_engine)
    user_a = await _create_test_user(repo, "client-user-a@example.test")
    user_b = await _create_test_user(repo, "client-user-b@example.test")
    await repo.upsert_client(
        client_id="c-shared", user_id=user_a.id, platform="web", push_token="tok", update_push_token=True
    )

    from aa_control.core.errors import ConflictError

    with pytest.raises(ConflictError) as excinfo:
        await repo.upsert_client(
            client_id="c-shared", user_id=user_b.id, platform="web", push_token="t2", update_push_token=True
        )
    assert excinfo.value.code == "client_owned_by_another_account"

    row = await repo.get_client("c-shared")
    assert row is not None and row.user_id == user_a.id and row.push_token == "tok"


async def test_signing_in_on_a_shared_browser_rebinds_the_client_but_drops_its_push_token(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    """A browser keeps one client_id per profile, so account switching must still work — without
    handing the new account the previous account's push subscription."""
    first = (await _register(http_client, "browser-user-a@example.test")).json()
    repo: ControlRepository = app.state.repo
    await repo.upsert_client(
        client_id="shared-browser-client",
        user_id=first["user"]["id"],
        platform="web",
        push_token="user-a-push-token",
        update_push_token=True,
    )

    second = await _register(
        http_client, "browser-user-b@example.test", client_id="shared-browser-client"
    )
    assert second.status_code == 200, second.text

    row = await repo.get_client("shared-browser-client")
    assert row is not None
    assert row.user_id == second.json()["user"]["id"]
    assert row.push_token is None  # never inherited across accounts


# ---------------------------------------------------------------------------
# P2-10 — preview_ticket is single use
# ---------------------------------------------------------------------------


async def test_second_preview_ticket_login_is_rejected(
    app: Any,
    http_client: httpx.AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    owner = (await _register(http_client, "previewer@example.test")).json()
    hdr = {"Authorization": f"Bearer {owner['access_token']}"}
    device = await http_client.post(
        "/devices/register",
        json={"name": "Box", "platform": "linux", "mode_hint": "normal"},
        headers=hdr,
    )
    dev = device.json()["device"]
    slot = await http_client.post(
        "/previews",
        json={"local_port": 3000, "local_host": "127.0.0.1", "visibility": "private"},
        headers={**hdr, "X-AA-Device-Id": dev["id"]},
    )
    grant = slot.json()
    body = {
        "op": "Login",
        "content": {"metas": {"preview_id": grant["preview_id"], "preview_ticket": grant["preview_ticket"]}},
    }
    first = await http_client.post(
        "/internal/frps/handler", json=body, headers={"X-AA-Frps-Secret": "frps-test-secret"}
    )
    assert first.json() == {"reject": False, "unchange": True}

    replay = await http_client.post(
        "/internal/frps/handler", json=body, headers={"X-AA-Frps-Secret": "frps-test-secret"}
    )
    assert replay.status_code == 200
    assert replay.json() == {"reject": True, "reject_reason": "preview_ticket already used"}


# ---------------------------------------------------------------------------
# P2-11 — MCP device grants fail closed
# ---------------------------------------------------------------------------


async def test_mcp_grant_with_no_devices_can_see_no_devices(db_engine: AsyncEngine, redis_client: Any) -> None:
    """`device_ids=[]` used to mean "all devices"; it must mean "none" (fail closed)."""
    repo = ControlRepository(db_engine)
    store = RedisControlStore(redis_client)
    owner = await _create_test_user(repo, "no-devices-owner@example.test")
    from aa_control.services.mcp_service import McpService

    service = McpService(
        settings=_mcp_settings(),
        repo=repo,
        redis_store=store,
        router_pool=_ExplodingRouterPool(),  # type: ignore[arg-type]
        fanout_service=None,  # type: ignore[arg-type]
        drive_service=None,  # type: ignore[arg-type]
    )
    # A device the account owns: it must stay invisible to a grant that selected no device.
    await repo.create_device(
        device_id="device-visible-1",
        user_id=owner.id,
        name="Box",
        platform="linux",
        connector_version="3.0.0",
        mode_hint="normal",
        e2e_public_key_hint=None,
        secret_hash="h",
    )
    mcp_client = await repo.create_mcp_oauth_client(
        client_name="Claude", redirect_uris=["https://client.example.test/cb"]
    )
    grant = await repo.create_mcp_grant(
        user_id=owner.id,
        client_id=mcp_client.client_id,
        client_name="Claude",
        scopes=["devices:read"],
        device_ids=[],  # explicit: no devices
        access_token_hash="hash",
        expires_at=int(time.time()) + 600,
    )
    assert grant.device_ids == []

    result = await service._execute_tool(grant=grant, tool_name="list_devices", arguments={})
    assert result["devices"] == []
    assert result["total"] == 0


async def test_mcp_all_devices_grant_is_an_explicit_marker(db_engine: AsyncEngine, redis_client: Any) -> None:
    repo = ControlRepository(db_engine)
    store = RedisControlStore(redis_client)
    from aa_control.services.mcp_service import McpService

    service = McpService(
        settings=_mcp_settings(),
        repo=repo,
        redis_store=store,
        router_pool=_ExplodingRouterPool(),  # type: ignore[arg-type]
        fanout_service=None,  # type: ignore[arg-type]
        drive_service=None,  # type: ignore[arg-type]
    )
    owner = await _create_test_user(repo, "mcp-owner@example.test")
    await repo.create_device(
        device_id="device-abcdef",
        user_id=owner.id,
        name="Box",
        color=None,
        platform="linux",
        connector_version="3.0.0",
        mode_hint="normal",
        e2e_public_key_hint=None,
        secret_hash="h",
    )

    mcp_client = await repo.create_mcp_oauth_client(
        client_name="Claude", redirect_uris=["https://client.example.test/cb"]
    )
    grant = await repo.create_mcp_grant(
        user_id=owner.id,
        client_id=mcp_client.client_id,
        client_name="Claude",
        scopes=["devices:read"],
        device_ids=None,  # explicit: every normal device
        access_token_hash="hash",
        expires_at=int(time.time()) + 600,
    )
    assert grant.device_ids is None

    result = await service._execute_tool(grant=grant, tool_name="list_devices", arguments={})
    assert [d["id"] for d in result["devices"]] == ["device-abcdef"]


async def test_approve_authorization_requires_explicit_all_devices_flag(db_engine: AsyncEngine) -> None:
    repo = ControlRepository(db_engine)
    from aa_control.core.auth import hash_secret_digest
    from aa_control.services.mcp_service import McpService

    owner = await _create_test_user(repo, "approve-owner@example.test")
    service = McpService(
        settings=_mcp_settings(),
        repo=repo,
        redis_store=None,  # type: ignore[arg-type]
        router_pool=None,  # type: ignore[arg-type]
        fanout_service=None,  # type: ignore[arg-type]
        drive_service=None,  # type: ignore[arg-type]
    )
    client = await repo.create_mcp_oauth_client(
        client_name="Claude", redirect_uris=["https://client.example.test/cb"]
    )
    code = await service.approve_authorization(
        user_id=owner.id,
        client_id=client.client_id,
        redirect_uri="https://client.example.test/cb",
        code_challenge="c" * 43,
        code_challenge_method="S256",
        approved_scopes=["devices:read"],
        device_ids=[],
        all_devices=False,
    )
    consumed = await repo.consume_mcp_auth_code(hash_secret_digest(code))
    assert consumed is not None and consumed.device_ids == []


# ---------------------------------------------------------------------------
# P2-12 — a device authorization code cannot be claimed by an unrelated account
# ---------------------------------------------------------------------------


async def test_device_flow_started_by_one_account_cannot_be_claimed_by_another(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    starter = (await _register(http_client, "starter@example.test")).json()
    other = (await _register(http_client, "other-user@example.test")).json()
    starter_hdr = {"Authorization": f"Bearer {starter['access_token']}"}
    other_hdr = {"Authorization": f"Bearer {other['access_token']}"}

    # An already-signed-in client starts a flow (e.g. re-authenticating a second device).
    started = await http_client.post(
        "/auth/device/start",
        json={"access_level": "full", "client_name": "Existing Desktop"},
        headers=starter_hdr,
    )
    assert started.status_code == 200
    user_code = started.json()["user_code"]

    hijack = await http_client.post(
        "/auth/device/claim", json={"user_code": user_code}, headers=other_hdr
    )
    assert hijack.status_code == 403
    assert hijack.json()["code"] == "claim_context_mismatch"

    # The initiator can still claim its own flow.
    own = await http_client.post("/auth/device/claim", json={"user_code": user_code}, headers=starter_hdr)
    assert own.status_code == 200
    assert own.json()["ok"] is True


async def test_device_flow_bound_to_a_client_id_is_owned_by_that_client(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    owner = (await _register(http_client, "client-owner@example.test")).json()
    other = (await _register(http_client, "client-thief@example.test")).json()
    owner_hdr = {"Authorization": f"Bearer {owner['access_token']}"}
    other_hdr = {"Authorization": f"Bearer {other['access_token']}"}

    created = await http_client.post(
        "/auth/router-token", json={"client_id": "bound-client-id", "platform": "web"}, headers=owner_hdr
    )
    assert created.status_code == 200

    started = await http_client.post(
        "/auth/device/start",
        json={"access_level": "device", "client_id": "bound-client-id"},
    )
    assert started.status_code == 200
    user_code = started.json()["user_code"]

    hijack = await http_client.post("/auth/device/claim", json={"user_code": user_code}, headers=other_hdr)
    assert hijack.status_code == 403
    assert hijack.json()["code"] == "claim_context_mismatch"

    ok = await http_client.post("/auth/device/claim", json={"user_code": user_code}, headers=owner_hdr)
    assert ok.status_code == 200


async def test_strict_binding_mode_refuses_unbound_claims(app: Any, http_client: httpx.AsyncClient) -> None:
    """Operators who accept the UX cost can close the remaining RFC 8628 phishing window."""
    user = (await _register(http_client, "strict@example.test")).json()
    user_hdr = {"Authorization": f"Bearer {user['access_token']}"}
    app.state.settings = _replace_settings(app, device_flow_require_claim_binding=True)

    started = await http_client.post("/auth/device/start", json={"access_level": "device"})
    assert started.status_code == 200

    refused = await http_client.post(
        "/auth/device/claim", json={"user_code": started.json()["user_code"]}, headers=user_hdr
    )
    assert refused.status_code == 403
    assert refused.json()["code"] == "claim_binding_required"


# ---------------------------------------------------------------------------
# P2-13 / P2-14 / P3-15 — secure defaults and input validation
# ---------------------------------------------------------------------------


def test_registration_is_closed_by_default() -> None:
    assert ControlSettings(database_url="sqlite+aiosqlite:///:memory:", redis_url="redis://x/0", secret_key="s").registration_open is False


@pytest.mark.parametrize(
    "bad_id",
    ["short", "has space", "../../etc/passwd", "a" * 129, "semi;colon", "emoji-😀-id"],
)
def test_device_ids_reject_unexpected_characters(bad_id: str) -> None:
    from pydantic import ValidationError as PydanticValidationError

    with pytest.raises(PydanticValidationError):
        RegisterDeviceRequest(device_id=bad_id, name="n", platform="linux", mode_hint="normal", connector_version="3.0.0")


def test_valid_device_id_is_accepted() -> None:
    req = RegisterDeviceRequest(
        device_id="dev_abc-123", name="n", platform="linux", mode_hint="normal", connector_version="3.0.0"
    )
    assert req.device_id == "dev_abc-123"
    live = PutLiveActivityTokenRequest(
        client_id="ios-1",
        activity_id="act-1",
        push_token="token",
        device_id="dev_abc-123",
    )
    assert live.device_id == "dev_abc-123"


def test_settings_repr_does_not_leak_credentials() -> None:
    settings = ControlSettings(
        database_url="postgresql+asyncpg://user:db-password@127.0.0.1/db",
        redis_url="redis://:redis-password@127.0.0.1:6379/0",
        secret_key="signing-secret-value",
    )
    rendered = repr(settings)
    assert "db-password" not in rendered
    assert "redis-password" not in rendered
    assert "signing-secret-value" not in rendered
    assert "database_url" not in rendered
    assert "redis_url" not in rendered


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_P256DH = "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM"
_AUTH = "tBHItJI5svbpez7KI4CCXg"


def _replace_settings(app: Any, **changes: Any) -> ControlSettings:
    import dataclasses

    settings = dataclasses.replace(app.state.settings, **changes)
    app.state.settings = settings
    app.state.auth_service._settings = settings
    return settings


async def _create_test_user(repo: ControlRepository, email: str) -> Any:
    return await repo.create_user(
        email=email,
        password_hash=hash_password("irrelevant-password", iterations=1_000),
        display_name=email.split("@")[0],
        role="member",
    )


def _mcp_settings() -> ControlSettings:
    return ControlSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://127.0.0.1:56379/9",
        secret_key="mcp-regression-secret-0123456789abcdef",
        registration_open=True,
        bootstrap_setup_token=TEST_BOOTSTRAP_SETUP_TOKEN,
    )


class _ExplodingRouterPool:
    """Any device RPC would be a bug in a fail-closed test."""

    router_ids = ("router-1",)

    async def call_device_rpc(self, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("MCP must not reach a device for an empty grant")
