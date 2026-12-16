"""Self-hosting hardening: unconfigured capabilities must fail loudly and safely.

Each test pins a behaviour that a self-hosted deployment depends on, where a blank built-in
configuration used to degrade silently into something worse: an open CORS policy, an
unauthenticated endpoint, absolute URLs taken from the request `Host`, a push registration that
reported success while nothing could ever be delivered, or a login page that could not tell the
operator the identity provider was down.
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import pytest

from aa_control.core.config import ControlSettings, OidcAuthConfig
from aa_control.infra.oidc import OidcJwksVerifier
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN


def _settings(**overrides: Any) -> ControlSettings:
    base: dict[str, Any] = {
        "database_url": "sqlite+aiosqlite:///:memory:",
        "redis_url": "redis://127.0.0.1:56379/9",
        "secret_key": "self-host-hardening-secret-key-0123",
        "registration_open": True,
        "bootstrap_setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
    }
    base.update(overrides)
    return ControlSettings(**base)


def test_empty_public_origin_is_rejected_at_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    """`AA_CONTROL_PUBLIC_ORIGIN` builds device-flow links and the MCP issuer; blank must not start."""
    # A valid signing key must be present so the public-origin check is the one that fails.
    monkeypatch.setenv("AA_CONTROL_SECRET", "self-host-hardening-secret-key-0123456789")
    monkeypatch.setenv("AA_CONTROL_PUBLIC_ORIGIN", "")
    with pytest.raises(ValueError, match="AA_CONTROL_PUBLIC_ORIGIN must not be empty"):
        ControlSettings.from_env()


def test_cors_denies_by_default_and_wildcard_drops_credentials() -> None:
    """A same-origin deployment should not advertise `Access-Control-Allow-Origin: *`."""
    assert _settings().cors_origins == ()

    from aa_control.app import create_app

    async def preflight(settings: ControlSettings) -> httpx.Response:
        scoped = create_app(
            settings=settings,
            start_push_worker=False,
            start_drive_cleanup_worker=False,
            start_preview_cleanup_worker=False,
            start_oidc_sync_worker=False,
            start_analytics_prewarm_worker=False,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scoped), base_url="https://api.aa.example.test"
        ) as client:
            return await client.options(
                "/auth/config",
                headers={
                    "Origin": "https://evil.example.test",
                    "Access-Control-Request-Method": "GET",
                },
            )

    import asyncio

    # Unconfigured: the middleware is not installed at all, so no ACAO header is produced.
    denied = asyncio.run(preflight(_settings(public_origin="https://api.aa.example.test")))
    assert denied.headers.get("access-control-allow-origin") is None

    # An explicit wildcard is still honoured, but never together with credentials.
    allowed = asyncio.run(
        preflight(_settings(public_origin="https://api.aa.example.test", cors_origins=("*",)))
    )
    assert allowed.headers.get("access-control-allow-origin") == "*"
    assert allowed.headers.get("access-control-allow-credentials") is None


def test_absolute_links_ignore_an_attacker_supplied_host_header() -> None:
    """Device-flow links must come from configuration, never from `Host`."""
    import asyncio

    from aa_control.app import create_app

    scoped = create_app(
        settings=_settings(public_origin="https://api.aa.example.test"),
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_preview_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )

    async def run() -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=scoped), base_url="https://api.aa.example.test"
        ) as client:
            return await client.post(
                "/auth/device/start",
                json={"client_id": "self-host-audit"},
                headers={"Host": "attacker.example.test"},
            )

    response = asyncio.run(run())
    assert response.status_code == 200
    body = response.json()
    assert body["verification_uri"] == "https://api.aa.example.test/claim"
    assert "attacker.example.test" not in str(body)


def test_preview_tls_ask_fails_closed_without_a_secret() -> None:
    """The sibling `/internal/previews/*` endpoints are fail-closed; tls-ask must match."""
    # Guard the contract at the source level: the handler must refuse before doing any work when the
    # deployment never configured a secret. Exercising the full route is covered by
    # tests/test_previews_and_frps.py, which configures a secret for the happy path.
    import inspect

    from aa_control.api.previews import internal_preview_tls_ask

    source = inspect.getsource(internal_preview_tls_ask)
    assert "plugin_secret_unconfigured" in source
    assert source.index("plugin_secret_unconfigured") < source.index("check_rate_limit")


def test_oidc_discovery_failure_is_reported_and_cached() -> None:
    """A dead IdP must not block `/auth/config` for the full client timeout on every request."""
    config = OidcAuthConfig(
        issuer="http://127.0.0.1:1",
        client_id="aa-web",
        scopes="openid profile email",
    )
    verifier = OidcJwksVerifier(config=config)

    import asyncio

    async def run() -> list[Any]:
        results = []
        for _ in range(3):
            started = time.monotonic()
            public = await verifier.public_config()
            results.append((time.monotonic() - started, public))
        await verifier.close()
        return results

    timings = asyncio.run(run())
    first, *rest = timings

    # The failure is surfaced instead of advertising a login that cannot work.
    for _, public in timings:
        assert public.discovery_ok is False
        assert public.authorization_endpoint is None

    # Repeated calls are served from the negative cache rather than re-probing the dead IdP.
    for elapsed, _ in rest:
        assert elapsed < 0.5, f"discovery failure was not cached (took {elapsed:.2f}s)"
    assert first[0] < 10.0, "discovery still used the full client timeout"
