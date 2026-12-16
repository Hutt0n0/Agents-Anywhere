"""Regression tests for the solo-owner deployment profile.

Product decision: this control plane serves one person managing their own devices. Therefore

* ``AA_CONTROL_DEVICE_SHARING_ENABLED`` defaults to ``false`` and every sharing endpoint answers
  ``403 sharing_disabled`` while it is off (the sharing code stays in the tree and keeps working
  when the switch is on), and
* OIDC must not JIT-provision brand-new accounts while registration is closed, although existing
  accounts keep logging in.

Every test below pins one of those two promises, including the "switch back on" direction so a
regression shows up as a broken feature rather than as a silently ignored flag.
"""

from __future__ import annotations

import dataclasses
from typing import Any

import httpx
import pytest

from aa_control.app import create_app
from aa_control.core.config import ControlSettings, OidcAuthConfig
from aa_control.core.errors import ForbiddenError
from aa_control.core.models import (
    OidcPublicConfig,
    OpenTunnelRequest,
    PresenceReport,
)
from aa_control.core.oidc import VerifiedOidcIdentity
from aa_control.core.utc import utc_now_iso
from aa_control.infra.oidc import UpstreamOidcProfile, UpstreamOidcUserStatus
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

OIDC_ISSUER = "https://account.aa.example.test"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="https://api.v3.example.test",
    )


def _build_app(settings: ControlSettings, **kwargs: Any) -> Any:
    """Build an app with the background workers off, so tests only observe request handlers."""
    return create_app(
        settings=settings,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
        **kwargs,
    )


def _replace_settings(app: Any, **changes: Any) -> ControlSettings:
    """Swap the app-wide settings (and the services that cache their own copy)."""
    settings = dataclasses.replace(app.state.settings, **changes)
    app.state.settings = settings
    for service_name in ("auth_service", "share_service", "tunnel_service", "device_service"):
        service = getattr(app.state, service_name, None)
        if service is not None and hasattr(service, "_settings"):
            service._settings = settings
    return settings


async def _register_user(client: httpx.AsyncClient, email: str, display_name: str) -> dict:
    resp = await client.post(
        "/auth/register",
        json={
            "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
            "email": email,
            "password": "password-1234",
            "display_name": display_name,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _register_device(client: httpx.AsyncClient, token: str, *, name: str) -> dict:
    resp = await client.post(
        "/devices/register",
        json={"name": name, "platform": "macos", "mode_hint": "normal"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _sharing_calls(device_id: str) -> list[tuple[str, str, dict | None]]:
    """The seven sharing endpoints, as (method, path, optional JSON body)."""
    return [
        ("GET", f"/devices/{device_id}/shares", None),
        ("POST", f"/devices/{device_id}/shares/invites", {}),
        ("DELETE", f"/devices/{device_id}/shares/invites/dsi_missing_invite", None),
        ("DELETE", f"/devices/{device_id}/shares/me", None),
        ("DELETE", f"/devices/{device_id}/shares/dsh_missing_share", None),
        ("GET", "/shares/invites/aashi_missing_token", None),
        ("POST", "/shares/invites/aashi_missing_token/accept", None),
    ]


class _StubOidcVerifier:
    """Minimal ``OidcVerifierPort`` mapping a Bearer token to an arbitrary OIDC subject."""

    issuer = OIDC_ISSUER
    client_id = "aa-v3"

    def __init__(self, tokens: dict[str, str]) -> None:
        self._tokens = tokens

    async def public_config(self) -> OidcPublicConfig:
        return OidcPublicConfig(
            issuer=self.issuer,
            client_id=self.client_id,
            scopes="openid profile email",
        )

    def _subject(self, token: str) -> str:
        subject = self._tokens.get(token)
        assert subject is not None, f"unknown stub OIDC token {token!r}"
        return subject

    async def verify_token(self, token: str) -> VerifiedOidcIdentity:
        subject = self._subject(token)
        return VerifiedOidcIdentity(
            issuer=self.issuer,
            subject=subject,
            email=f"{subject}@example.test",
            email_verified=True,
            display_name=f"User {subject}",
            role="member",
            plan="pro",
            entitlements={},
            active_context=None,
            raw_claims={"sub": subject, "azp": self.client_id},
        )

    async def fetch_userinfo(self, token: str) -> UpstreamOidcProfile | None:
        subject = self._subject(token)
        return UpstreamOidcProfile(
            subject=subject,
            display_name=f"User {subject}",
            email=f"{subject}@example.test",
            email_verified=True,
        )

    async def fetch_user_status(self, subject: str) -> UpstreamOidcUserStatus | None:
        return UpstreamOidcUserStatus(
            subject=subject,
            disabled=False,
            display_name=f"User {subject}",
            email=f"{subject}@example.test",
            email_verified=True,
        )

    async def close(self) -> None:
        return None


def _oidc_settings(settings: ControlSettings, *, registration_open: bool) -> ControlSettings:
    return dataclasses.replace(
        settings,
        auth_mode="oidc",
        oidc_auth=OidcAuthConfig(issuer=OIDC_ISSUER, client_id="aa-v3"),
        registration_open=registration_open,
    )


# ---------------------------------------------------------------------------
# the switch itself
# ---------------------------------------------------------------------------


def test_device_sharing_is_off_by_default() -> None:
    """A freshly constructed deployment has no sharing; the code path exists but is unreachable."""
    settings = ControlSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://x/0",
        secret_key="solo-owner-default-switch-secret",
    )
    assert settings.device_sharing_enabled is False


def test_device_sharing_env_switch_defaults_off_and_can_be_turned_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``AA_CONTROL_DEVICE_SHARING_ENABLED`` must default to off and still be switchable on."""
    monkeypatch.setenv("AA_CONTROL_SECRET", "solo-owner-env-secret-0123456789abcdef")
    monkeypatch.setenv("AA_CONTROL_PUBLIC_ORIGIN", "https://api.aa.example.test")
    monkeypatch.delenv("AA_CONTROL_DEVICE_SHARING_ENABLED", raising=False)
    assert ControlSettings.from_env().device_sharing_enabled is False

    monkeypatch.setenv("AA_CONTROL_DEVICE_SHARING_ENABLED", "false")
    assert ControlSettings.from_env().device_sharing_enabled is False

    monkeypatch.setenv("AA_CONTROL_DEVICE_SHARING_ENABLED", "true")
    assert ControlSettings.from_env().device_sharing_enabled is True


# ---------------------------------------------------------------------------
# task 1.1 — every sharing endpoint is refused while the switch is off
# ---------------------------------------------------------------------------


async def test_every_sharing_endpoint_returns_403_sharing_disabled_when_off(
    settings: ControlSettings,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
) -> None:
    app = _build_app(
        dataclasses.replace(settings, device_sharing_enabled=False),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
    )
    async with _client(app) as client:
        owner = await _register_user(client, "solo@example.test", "Solo Owner")
        hdr = {"Authorization": f"Bearer {owner['access_token']}"}
        reg = await _register_device(client, owner["access_token"], name="Solo Box")

        calls = _sharing_calls(reg["device"]["id"])
        assert len(calls) == 7
        for method, path, body in calls:
            resp = await client.request(method, path, json=body, headers=hdr)
            assert resp.status_code == 403, f"{method} {path} -> {resp.status_code} {resp.text}"
            payload = resp.json()
            assert payload["code"] == "sharing_disabled", f"{method} {path} -> {payload}"
            # The message is shown to a person, so it must say what happened.
            assert "sharing is disabled" in payload["detail"].lower()

        # Even an unauthenticated call gets the capability answer, not a share-shaped 404/401.
        anon = await client.get(f"/devices/{reg['device']['id']}/shares")
        assert anon.status_code == 403 and anon.json()["code"] == "sharing_disabled"


async def test_sharing_endpoints_still_work_when_explicitly_enabled(
    settings: ControlSettings,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
) -> None:
    """The feature is switched *off*, not deleted: with the flag on the original flow still runs."""
    app = _build_app(
        dataclasses.replace(settings, device_sharing_enabled=True),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
    )
    async with _client(app) as client:
        owner = await _register_user(client, "sharing-on@example.test", "Sharing Owner")
        guest = await _register_user(client, "sharing-guest@example.test", "Sharing Guest")
        owner_hdr = {"Authorization": f"Bearer {owner['access_token']}"}
        guest_hdr = {"Authorization": f"Bearer {guest['access_token']}"}
        reg = await _register_device(client, owner["access_token"], name="Shared Box")
        dev_id = reg["device"]["id"]

        listed = await client.get(f"/devices/{dev_id}/shares", headers=owner_hdr)
        assert listed.status_code == 200
        assert listed.json()["shares"] == [] and listed.json()["invites"] == []

        created = await client.post(f"/devices/{dev_id}/shares/invites", json={}, headers=owner_hdr)
        assert created.status_code == 201
        token = created.json()["token"]
        assert token.startswith("aashi_")

        preview = await client.get(f"/shares/invites/{token}", headers=guest_hdr)
        assert preview.status_code == 200 and preview.json()["device_id"] == dev_id

        accepted = await client.post(f"/shares/invites/{token}/accept", headers=guest_hdr)
        assert accepted.status_code == 200
        assert accepted.json()["share"]["share_id"].startswith("dsh_")


# ---------------------------------------------------------------------------
# task 1.2 — no collaborator tunnels while the switch is off
# ---------------------------------------------------------------------------


async def test_historical_share_row_cannot_mint_a_collaborator_tunnel_when_off(
    app: Any,
    http_client: httpx.AsyncClient,
    router_pool: Any,
) -> None:
    """A leftover ``device_shares`` row (data is kept, not deleted) must not yield a tunnel."""
    owner = await _register_user(http_client, "hist-owner@example.test", "Hist Owner")
    guest = await _register_user(http_client, "hist-guest@example.test", "Hist Guest")
    owner_hdr = {"Authorization": f"Bearer {owner['access_token']}"}
    guest_hdr = {"Authorization": f"Bearer {guest['access_token']}"}
    reg = await _register_device(http_client, owner["access_token"], name="Hist Box")
    dev_id = reg["device"]["id"]

    invite = (await http_client.post(f"/devices/{dev_id}/shares/invites", json={}, headers=owner_hdr)).json()
    accepted = await http_client.post(f"/shares/invites/{invite['token']}/accept", headers=guest_hdr)
    assert accepted.status_code == 200
    share_id = accepted.json()["share"]["share_id"]
    assert (await app.state.repo.get_share_by_id(share_id)) is not None

    # Operator flips the switch off; the historical share row is left in the database.
    _replace_settings(app, device_sharing_enabled=False)

    with pytest.raises(ForbiddenError) as refused:
        await app.state.tunnel_service.open_tunnel(
            user_id=guest["user"]["id"],
            client_id="web_guest",
            req=OpenTunnelRequest(device_id=dev_id),
        )
    assert refused.value.code == "sharing_disabled"
    assert refused.value.http_status == 403
    assert router_pool.opened_tunnels == []

    # The owner is not a collaborator: their own tunnel keeps working (device reported presence).
    await app.state.device_service.handle_presence_report(
        authenticated_device_id=dev_id,
        report=PresenceReport(
            device_id=dev_id,
            platform="macos",
            connector_version="3.0.0",
            mode_hint="normal",
            sent_at=utc_now_iso(),
        ),
    )
    owner_tunnel = await app.state.tunnel_service.open_tunnel(
        user_id=owner["user"]["id"],
        client_id="web_owner",
        req=OpenTunnelRequest(device_id=dev_id),
    )
    assert owner_tunnel.tunnel_id
    assert len(router_pool.opened_tunnels) == 1
    assert router_pool.opened_tunnels[0]["principal"] == f"user:{owner['user']['id']}/client:web_owner"
    assert router_pool.opened_tunnels[0]["service_methods"] is None


# ---------------------------------------------------------------------------
# task 1.3 — /auth/config tells the client whether to hide sharing
# ---------------------------------------------------------------------------


async def test_auth_config_reports_device_sharing_enabled(
    app: Any,
    http_client: httpx.AsyncClient,
) -> None:
    _replace_settings(app, device_sharing_enabled=False)
    off = (await http_client.get("/auth/config")).json()
    assert off["device_sharing_enabled"] is False
    # Additive field: the pre-existing keys are untouched.
    assert {"auth_mode", "needs_bootstrap", "registration_open", "oauth_enabled"} <= set(off)

    _replace_settings(app, device_sharing_enabled=True)
    on = (await http_client.get("/auth/config")).json()
    assert on["device_sharing_enabled"] is True


# ---------------------------------------------------------------------------
# task 2 — OIDC must not provision new accounts while registration is closed
# ---------------------------------------------------------------------------


async def test_oidc_new_identity_is_refused_while_existing_account_still_signs_in(
    settings: ControlSettings,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
) -> None:
    verifier = _StubOidcVerifier({"oidc-existing-jwt": "oidc_existing", "oidc-newcomer-jwt": "oidc_newcomer"})

    # An account created while registration was open (the pre-existing user of this instance).
    open_app = _build_app(
        _oidc_settings(settings, registration_open=True),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        oidc_verifier=verifier,
    )
    async with _client(open_app) as client:
        created = await client.get(
            "/auth/me", headers={"Authorization": "Bearer oidc-existing-jwt"}
        )
        assert created.status_code == 200 and created.json()["id"] == "oidc_existing"

    # Same instance after the operator closed registration.
    closed_app = _build_app(
        _oidc_settings(settings, registration_open=False),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        oidc_verifier=verifier,
    )
    async with _client(closed_app) as client:
        refused = await client.get(
            "/auth/me", headers={"Authorization": "Bearer oidc-newcomer-jwt"}
        )
        assert refused.status_code == 403
        assert refused.json()["code"] == "registration_closed"
        assert "administrator" in refused.json()["detail"].lower()

        # Hard requirement: an account that already exists is never locked out.
        existing = await client.get(
            "/auth/me", headers={"Authorization": "Bearer oidc-existing-jwt"}
        )
        assert existing.status_code == 200
        assert existing.json()["id"] == "oidc_existing"
        assert existing.json()["email"] == "oidc_existing@example.test"

    # The refused identity was not JIT-provisioned in the database.
    assert await closed_app.state.repo.get_user_by_id("oidc_newcomer") is None


async def test_oidc_new_identity_is_provisioned_when_registration_is_open(
    settings: ControlSettings,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
) -> None:
    """The gate is driven by configuration, not hard-coded: opening registration provisions again."""
    verifier = _StubOidcVerifier({"oidc-fresh-jwt": "oidc_fresh"})
    open_app = _build_app(
        _oidc_settings(settings, registration_open=True),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        oidc_verifier=verifier,
    )
    async with _client(open_app) as client:
        created = await client.get("/auth/me", headers={"Authorization": "Bearer oidc-fresh-jwt"})
        assert created.status_code == 200
        assert created.json()["id"] == "oidc_fresh"
    assert await open_app.state.repo.get_user_by_id("oidc_fresh") is not None


async def test_closed_registration_keeps_admin_user_creation_available(
    settings: ControlSettings,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
) -> None:
    """Self-service sign-up is closed, but an operator can still create an emergency account."""
    app = _build_app(
        dataclasses.replace(settings, registration_open=False, device_sharing_enabled=False),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
    )
    async with _client(app) as client:
        # First (bootstrap) admin still works with the setup token.
        admin = await _register_user(client, "ops@example.test", "Ops Admin")
        assert admin["user"]["role"] == "admin"
        admin_hdr = {"Authorization": f"Bearer {admin['access_token']}"}

        # Any further self-service registration is refused.
        closed = await client.post(
            "/auth/register",
            json={"email": "walk-in@example.test", "password": "password-1234"},
        )
        assert closed.status_code == 403 and closed.json()["code"] == "registration_closed"

        # Admin-side provisioning stays available for operations.
        provisioned = await client.post(
            "/admin/users",
            json={"email": "provisioned@example.test", "password": "password-1234", "display_name": "Provisioned"},
            headers=admin_hdr,
        )
        assert provisioned.status_code == 201, provisioned.text
        assert provisioned.json()["email"] == "provisioned@example.test"
        assert provisioned.json()["role"] == "member"
