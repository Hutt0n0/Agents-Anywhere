"""What a freshly self-hosted deployment actually serves, before anyone configures anything.

The shared test fixtures turn on multi-user registration, device sharing and port previews so the
feature suites keep working. That means the *deployment default* configuration — the one every
self-hoster starts with — had no tests at all: the "capability is switched off" answers that a real
install returns were never asserted anywhere. These tests build the app from the defaults instead.

Reported by the L4 coverage audit as the largest gap: push was configured in every push test, previews
were enabled in every preview test, so `push_not_configured` and `previews_unavailable` never ran.
"""

from __future__ import annotations

from dataclasses import replace

import httpx
import pytest

from aa_control.app import create_app
from aa_control.core.config import ControlSettings, PreviewConfig


def _deployment_default_app(settings: ControlSettings, **app_kwargs):
    """Reset every policy switch the shared fixture turns on back to its shipped default."""
    cfg = replace(
        settings,
        registration_open=False,
        device_sharing_enabled=False,
        bootstrap_setup_token=None,
        previews=PreviewConfig(),
    )
    return create_app(
        settings=cfg,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_preview_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
        **app_kwargs,
    )


@pytest.fixture
async def default_client(settings: ControlSettings, db_engine, redis_client, router_pool, push_provider):
    app = _deployment_default_app(
        settings,
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
        yield client


@pytest.fixture
async def admin_headers(settings: ControlSettings, db_engine, redis_client, router_pool, push_provider) -> dict[str, str]:
    """Create the first administrator once, against the same engine/redis the assertions use.

    A bootstrap app is needed because the deployment default has no administrator and no setup token;
    it must share the test database and Redis, otherwise it would try the real localhost services.
    """
    bootstrap_app = create_app(
        settings=replace(
            settings,
            registration_open=False,
            bootstrap_setup_token="setup-token-0123456789abcdef",
        ),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_preview_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    transport = httpx.ASGITransport(app=bootstrap_app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as boot:
        res = await boot.post(
            "/auth/register",
            json={
                "email": "owner@example.test",
                "password": "OwnerPassw0rd!123",
                "display_name": "Owner",
                "setup_token": "setup-token-0123456789abcdef",
            },
        )
        assert res.status_code == 200, res.text
        token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_deployment_defaults_are_the_closed_ones() -> None:
    """Guard the defaults themselves: flipping one back open here is what hid these answers before."""
    defaults = ControlSettings(
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="redis://localhost:6379/0",
        secret_key="x" * 40,
        public_origin="https://api.example.test",
    )

    assert defaults.registration_open is False
    assert defaults.device_sharing_enabled is False
    assert defaults.previews.enabled is False
    assert defaults.previews.public_enabled is False


async def test_auth_config_reports_the_closed_capabilities(default_client: httpx.AsyncClient) -> None:
    res = await default_client.get("/auth/config")

    assert res.status_code == 200
    body = res.json()
    assert body["registration_open"] is False
    assert body["device_sharing_enabled"] is False
    # With no setup token configured the instance cannot be bootstrapped, so it must not advertise it.
    assert body["needs_bootstrap"] is False


async def test_sharing_endpoints_answer_capability_level_for_anonymous_callers(
    default_client: httpx.AsyncClient,
) -> None:
    """A disabled capability answers the same way whether or not the caller authenticated."""
    for path, method in (
        ("/devices/dev_00000001/shares", "GET"),
        ("/shares/invites/aashi_probe", "GET"),
    ):
        res = await default_client.request(method, path)
        assert res.status_code == 403, (path, res.status_code, res.text)
        assert res.json()["code"] == "sharing_disabled"


async def test_push_registration_fails_loudly_when_nothing_is_configured(
    default_client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    """The shipped default has no APNs/JPush/VAPID credentials, so clients must learn why nothing arrives.

    `push.py` documents this as "fail loudly so clients can tell the user why nothing arrives"; before
    this test the code path had no coverage because every push test injected a provider.
    """
    res = await default_client.put(
        "/push/subscription",
        headers=admin_headers,
        json={
            "client_id": "cli_probe01",
            "subscription": {
                "endpoint": "https://fcm.googleapis.com/fcm/send/probe",
                "keys": {"p256dh": "B" + "a" * 86, "auth": "a" * 22},
            },
        },
    )
    assert res.status_code == 503, res.text
    assert res.json()["code"] == "push_not_configured"

    res = await default_client.put(
        "/push/token",
        headers=admin_headers,
        json={"platform": "ios", "push_token": "probe-token", "client_id": "cli_probe01"},
    )
    assert res.status_code == 503, res.text
    assert res.json()["code"] == "push_not_configured"


async def test_push_config_endpoint_reports_nothing_configured(default_client: httpx.AsyncClient) -> None:
    res = await default_client.get("/push/config")

    assert res.status_code == 200
    body = res.json()
    # Either the routes are disabled or the vapid key is absent — but never "everything ready".
    assert body.get("ios", {}).get("route") in (None, "disabled")
    assert body.get("android", {}).get("route") in (None, "disabled")


async def test_previews_answer_unavailable_while_the_capability_is_off(
    default_client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    """`previews_unavailable` guards the whole feature; it only runs when previews are actually off."""
    res = await default_client.post(
        "/previews",
        headers=admin_headers,
        json={"device_id": "dev_00000001", "local_port": 3000, "visibility": "private"},
    )
    assert res.status_code in (403, 503), res.text
    body = res.json()
    assert body.get("code") in ("previews_unavailable", "preview_disabled"), body


async def test_admin_settings_can_toggle_the_registration_switch(
    default_client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    """The deployment default is closed, but the switch must still work in both directions."""
    res = await default_client.get("/admin/settings", headers=admin_headers)
    assert res.status_code == 200
    assert res.json()["registration_open"] is False

    res = await default_client.patch("/admin/settings", headers=admin_headers, json={"registration_open": True})
    assert res.status_code == 200
    assert res.json()["registration_open"] is True
