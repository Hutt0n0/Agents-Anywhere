"""Authorization coverage for every server-v3 surface that is NOT the ordinary user HTTP API.

This file audits, with real in-process ASGI requests (and direct MeshCall service calls for the
control-plane RPC surface), the seven "edge" entry points:

1. ``/internal/*``  + ``/__aa/auth``  — gateway/plugin endpoints shared with Caddy & frps
2. ``aa.v3.Control`` MeshCall methods — including per-caller device filtering
3. ``POST /mcp`` + the OAuth decision endpoints
4. The preview gateway credential chain (auth-code -> cookie -> ``__aa/auth``)
5. Device / tunnel credentials (``/devices/router-token`` and tunnel admission)
6. SSE streams (``/assistant/events``, ``/drive/transfers/events``) and ``/push/*`` binding
7. Cloud Drive presigned URLs (authz layer only; deeper S3 coverage lives in test_drive_presign_s3.py)

The goal is not to re-prove the happy paths (other suites do that) but to prove that every one of
these surfaces is *fail-closed* without a valid credential and that no caller can reach another
account's objects through them.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import httpx
import pytest
from meshcall import (
    PermissionDeniedError as MeshPermissionDeniedError,
)
from meshcall import (
    RpcContext,
)
from meshcall import (
    UnauthenticatedError as MeshUnauthenticatedError,
)

from aa_control.app import create_app
from aa_control.core.errors import ForbiddenError
from aa_control.core.models import PresenceReport, PushEventType
from aa_control.core.utc import utc_now_iso
from aa_control.rpc.control_service import ControlRpcService
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

REDIRECT_URI = "https://mcp-client.example.test/callback"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _register(client: httpx.AsyncClient, email: str) -> dict[str, Any]:
    res = await client.post(
        "/auth/register",
        json={
            "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
            "email": email,
            "password": "password-1234",
            "display_name": email.split("@")[0],
        },
    )
    assert res.status_code == 200, res.text
    return res.json()


def _hdr(reg: dict[str, Any]) -> dict[str, str]:
    return {"Authorization": f"Bearer {reg['access_token']}"}


async def _register_device(
    client: httpx.AsyncClient,
    token: str,
    *,
    name: str,
    mode_hint: str = "normal",
) -> dict[str, Any]:
    res = await client.post(
        "/devices/register",
        json={"name": name, "platform": "macos", "mode_hint": mode_hint},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    # Keep the one-time device credential next to the record: the router-token tests need both.
    return {**body["device"], "device_secret": body["device_secret"]}


async def _device_tier_token(client: httpx.AsyncClient, user_hdr: dict[str, str]) -> str:
    """Run the RFC 8628 device flow and return a `device`-tier access token."""
    started = (await client.post("/auth/device/start", json={"access_level": "device"})).json()
    claimed = await client.post(
        "/auth/device/claim", json={"user_code": started["user_code"]}, headers=user_hdr
    )
    assert claimed.status_code == 200, claimed.text
    polled = await client.post("/auth/device/poll", json={"device_code": started["device_code"]})
    assert polled.status_code == 200, polled.text
    assert polled.json()["access_level"] == "device"
    return polled.json()["access_token"]


def _pkce_pair(seed: str) -> tuple[str, str]:
    verifier = f"authz-{seed}-" + "v" * 40
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return verifier, challenge


async def _new_mcp_client(client: httpx.AsyncClient, name: str) -> str:
    res = await client.post(
        "/oauth/register",
        json={"client_name": name, "redirect_uris": [REDIRECT_URI]},
    )
    assert res.status_code == 201, res.text
    return res.json()["client_id"]


async def _approve_and_mint(
    client: httpx.AsyncClient,
    *,
    user_hdr: dict[str, str],
    client_id: str,
    scopes: list[str],
    device_ids: list[str],
    all_devices: bool = False,
    seed: str = "s",
) -> dict[str, Any]:
    verifier, challenge = _pkce_pair(seed)
    approved = await client.post(
        "/oauth/authorize",
        json={
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": scopes,
            "device_ids": device_ids,
            "all_devices": all_devices,
        },
        headers=user_hdr,
    )
    assert approved.status_code == 200, approved.text
    code = approved.json()["code"]
    token = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    )
    assert token.status_code == 200, token.text
    return token.json()


async def _mcp_call(
    client: httpx.AsyncClient,
    token: str,
    *,
    method: str,
    params: dict[str, Any] | None = None,
    req_id: int = 1,
) -> dict[str, Any]:
    res = await client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 200, res.text
    return res.json()


async def _presence_online(app: Any, device_id: str, *, mode_hint: str = "normal") -> None:
    await app.state.device_service.handle_presence_report(
        authenticated_device_id=device_id,
        report=PresenceReport(
            device_id=device_id,
            platform="macos",
            connector_version="3.0.0",
            mode_hint=mode_hint,
            sent_at=utc_now_iso(),
        ),
    )


def _ctx(service: str, method: str, principal: str | None) -> RpcContext:
    return RpcContext(
        call_id=f"call-{method}",
        service=service,
        method=method,
        metadata={},
        logger=Mock(),
        token_principal=principal,
    )


class _Exploding:
    """Any business-service access before the principal guard would fail loudly instead of silently."""

    def __getattr__(self, name: str) -> Any:  # pragma: no cover - only hit on a broken guard
        raise AssertionError(f"control-plane method reached the business layer ({name}) before authenticating")


# ---------------------------------------------------------------------------
# 1. /internal/* and /__aa/auth — shared-secret gateway endpoints
# ---------------------------------------------------------------------------

FRPS_SECRET = "frps-test-secret"
TLS_SECRET = "tls-ask-test-secret"

#: (name, method, path, auth style, "correct secret" request kwargs, success statuses)
INTERNAL_ENDPOINTS: tuple[tuple[str, str, str, str, dict[str, Any], set[int]], ...] = (
    (
        "previews/check",
        "GET",
        "/internal/previews/check",
        "header",
        {"headers": {"X-Forwarded-Host": "p-unknown.aa-preview.test"}},
        {404},
    ),
    (
        "previews/verify-code",
        "POST",
        "/internal/previews/verify-code",
        "header",
        {"json": {"code": "aaprc_does-not-exist-0123456789", "subdomain": "p-unknown"}},
        {401},
    ),
    (
        "previews/tls-ask",
        "GET",
        "/internal/previews/tls-ask?domain=p-unknown.aa-preview.test",
        "header",
        {},
        {404},
    ),
    (
        "frps/handler",
        "POST",
        "/internal/frps/handler",
        "header",
        {"json": {"op": "Login", "content": {}}},
        {200},
    ),
    (
        "frps/handler/{secret}",
        "POST",
        "/internal/frps/handler",
        "path",
        {"json": {"op": "Login", "content": {}}},
        {200},
    ),
    (
        "__aa/auth",
        "GET",
        "/__aa/auth?code=aaprc_doesnotexist",
        "header",
        {"headers": {"X-Forwarded-Host": "p-unknown.aa-preview.test"}},
        {302, 401},
    ),
)


def _apply_secret(
    name: str, endpoint: tuple[str, str, str, str, dict[str, Any], set[int]], secret: str | None
) -> tuple[str, dict[str, Any]]:
    label, method, path, style, kwargs, _ok = endpoint
    kwargs = {k: (dict(v) if isinstance(v, dict) else v) for k, v in kwargs.items()}
    headers = dict(kwargs.pop("headers", {}) or {})
    if style == "path":
        path = f"{path}/{secret}" if secret is not None else path
        if secret is None:
            # No secret configured: hit the header variant so the caller still presents nothing.
            pass
    elif secret is not None:
        headers["X-AA-Frps-Secret"] = secret
    kwargs["headers"] = headers
    return path, kwargs


@pytest.mark.parametrize("endpoint", INTERNAL_ENDPOINTS, ids=[e[0] for e in INTERNAL_ENDPOINTS])
async def test_internal_endpoints_reject_missing_and_wrong_secret(
    http_client: httpx.AsyncClient, endpoint: tuple[str, str, str, str, dict[str, Any], set[int]]
) -> None:
    """Every /internal/* + /__aa/auth entry point is guarded by a shared secret (no anonymous path)."""
    _label, method, _path, style, _kwargs, ok_statuses = endpoint

    # (a) No credential at all.
    path, kwargs = _apply_secret(_label, endpoint, None)
    resp = await http_client.request(method, path, **kwargs)
    assert resp.status_code == 403, f"{_label} accepted an unauthenticated call: {resp.status_code} {resp.text}"
    assert resp.json()["code"] in {"invalid_plugin_secret", "plugin_secret_unconfigured"}

    # (b) Wrong credential.
    path, kwargs = _apply_secret(_label, endpoint, "definitely-not-the-secret")
    resp = await http_client.request(method, path, **kwargs)
    assert resp.status_code == 403, f"{_label} accepted a wrong secret: {resp.status_code} {resp.text}"
    assert resp.json()["code"] == "invalid_plugin_secret"

    # (c) Correct credential: the guard lets the request through to the (negative) business logic.
    correct = TLS_SECRET if "tls-ask" in _label else FRPS_SECRET
    if style == "path":
        path, kwargs = _apply_secret(_label, endpoint, correct)
    elif "tls-ask" in _label:
        path = f"/internal/previews/tls-ask?domain=p-unknown.aa-preview.test&secret={correct}"
        kwargs = {}
    else:
        path, kwargs = _apply_secret(_label, endpoint, correct)
    resp = await http_client.request(method, path, **kwargs)
    assert resp.status_code in ok_statuses, f"{_label} correct secret -> {resp.status_code} {resp.text}"


async def test_internal_endpoints_fail_closed_when_secrets_are_unconfigured(
    settings: Any, db_engine: Any, redis_client: Any, router_pool: Any, push_provider: Any
) -> None:
    """An operator who enables previews but forgets the shared secrets must get refusals, not an open door.

    The older behaviour for `/internal/previews/tls-ask` skipped the check when no secret was set,
    which left an unauthenticated certificate-issuance and preview-enumeration oracle. This test
    drives the real routes with real requests (not source inspection) for every endpoint.
    """
    assert settings.previews is not None
    unconfigured = dataclasses.replace(
        settings.previews,
        frp_plugin_secret=None,
        tls_ask_secret=None,
    )
    scoped = create_app(
        settings=dataclasses.replace(
            settings,
            previews=unconfigured,
            web_origin="https://v3.example.test",
        ),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    transport = httpx.ASGITransport(app=scoped)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
        probes: list[tuple[str, str, dict[str, Any]]] = [
            ("GET", "/internal/previews/check", {"headers": {"X-Forwarded-Host": "p-x.aa-preview.test"}}),
            (
                "POST",
                "/internal/previews/verify-code",
                {"json": {"code": "aaprc_whatever_0123456789", "subdomain": "p-x"}},
            ),
            ("GET", "/internal/previews/tls-ask?domain=p-x.aa-preview.test", {}),
            # Even a caller who supplies *some* secret must be refused, because none is configured.
            ("GET", "/internal/previews/tls-ask?domain=p-x.aa-preview.test&secret=guess", {}),
            ("POST", "/internal/frps/handler", {"json": {"op": "Login", "content": {}}}),
            (
                "POST",
                "/internal/frps/handler/guess",
                {"json": {"op": "Login", "content": {}}},
            ),
            (
                "GET",
                "/__aa/auth?code=aaprc_whatever_0123456789",
                {"headers": {"X-Forwarded-Host": "p-x.aa-preview.test"}},
            ),
        ]
        for method, path, kwargs in probes:
            resp = await client.request(method, path, **kwargs)
            assert resp.status_code == 403, f"{method} {path} was not fail-closed: {resp.status_code} {resp.text}"
            assert resp.json()["code"] == "plugin_secret_unconfigured", resp.text


def test_caddy_blocks_internal_paths_before_the_control_plane_proxy() -> None:
    """`/internal/*` must never be publicly routable, and the block must precede the proxy route.

    Report-only guard for `docker/v3/Caddyfile*`: the control plane is proxied under
    `/api/control/*` (prefix stripped), so a public `/api/control/internal/previews/check` would
    reach `/internal/previews/check` unless the more specific handler answers 404 first. Caddy
    evaluates `handle` blocks top-down inside a site block, so ordering is the security control.
    """
    repo_root = Path(__file__).resolve().parents[2]
    for name in ("Caddyfile", "Caddyfile.cluster", "Caddyfile.preview-wildcard"):
        content = (repo_root / "docker" / "v3" / name).read_text(encoding="utf-8")

        bare = content.find("handle /internal/*")
        assert bare != -1, f"{name}: no explicit block for /internal/*"
        prefixed = content.find("handle /api/control/internal/*")
        assert prefixed != -1, f"{name}: no explicit block for /api/control/internal/*"
        proxy = content.find("handle_path /api/control/*")
        assert proxy != -1, f"{name}: control-plane proxy route missing"

        # Both denial handlers must be registered before the catch-all control proxy.
        assert bare < proxy, f"{name}: /internal/* denial is declared after the control proxy"
        assert prefixed < proxy, f"{name}: /api/control/internal/* denial is declared after the control proxy"
        assert "respond 404" in content[bare : bare + 60], f"{name}: /internal/* does not answer 404"
        assert "respond 404" in content[prefixed : prefixed + 60], (
            f"{name}: /api/control/internal/* does not answer 404"
        )
        # The proxy must not be able to resurrect the path via a rewrite.
        for line in content.splitlines():
            if "rewrite" in line and "internal" in line:
                raise AssertionError(f"{name}: unexpected rewrite of an internal path: {line}")

        # The preview gateway is the only place a frps secret may be injected, and it is injected
        # server-side (`header_up`), never accepted from the client.
        assert "header_up X-AA-Frps-Secret" in content, f"{name}: preview host does not inject the gateway secret"
        assert "AA_PREVIEW_FRP_PLUGIN_SECRET" in content, f"{name}: gateway secret source is not the env var"


# ---------------------------------------------------------------------------
# 2. aa.v3.Control — every method must authenticate its caller before business logic
# ---------------------------------------------------------------------------

CLIENT_METHODS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("list_devices", {}),
    ("get_device", {"device_id": "dev_x"}),
    ("rename_device", {"device_id": "dev_x", "name": "n"}),
    ("set_device_color", {"device_id": "dev_x", "color": "blue"}),
    ("delete_device", {"device_id": "dev_x"}),
    ("watch_devices", {}),
    ("open_tunnel", {"device_id": "dev_x"}),
    ("revoke_tunnel", {"device_id": "dev_x", "tunnel_id": "tun_x"}),
    (
        "pairing_start",
        {
            "device_id": "dev_x",
            "pairing_id": "pid",
            "c_pub": "A" * 43,
            "client_label": "label",
            "commit": "B" * 43,
        },
    ),
    ("pairing_reveal", {"device_id": "dev_x", "pairing_id": "pid", "nonce_c": "C" * 43}),
    ("pairing_status", {"device_id": "dev_x", "pairing_id": "pid"}),
    ("list_sessions", {}),
    ("list_sessions_once", {}),
    ("ping_device", {"device_id": "dev_x"}),
    ("check_device_update", {"device_id": "dev_x"}),
    ("register_client_push_token", {"client_id": "cli_x", "platform": "web"}),
)

DEVICE_METHODS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("presence", {"items": None}),  # replaced with an empty async iterator below
    ("notify_push", {"device_id": "dev_x", "event_type": "activity"}),
)

ALL_METHODS = CLIENT_METHODS + DEVICE_METHODS
#: `watch_devices` / `list_sessions` are the two `async def ... yield` methods, so their guards only run
#: once the generator is advanced. `presence` is a plain coroutine whose *argument* streams.
STREAM_METHODS = frozenset({"watch_devices", "list_sessions"})
DEVICE_METHOD_NAMES = frozenset(name for name, _ in DEVICE_METHODS)


async def _invoke(
    service: ControlRpcService,
    method: str,
    kwargs: dict[str, Any],
    ctx: RpcContext,
) -> None:
    """Call one MeshCall method, normalizing streams to their first item so guards actually run."""
    call_kwargs = dict(kwargs)
    if method == "presence":

        async def _empty() -> Any:
            if False:  # pragma: no cover
                yield None

        call_kwargs["items"] = _empty()
    result = getattr(service, method)(ctx=ctx, **call_kwargs)
    if method in STREAM_METHODS:
        await anext(result)
    else:
        await result


@pytest.mark.parametrize("method, kwargs", ALL_METHODS, ids=[m for m, _ in ALL_METHODS])
async def test_every_control_method_rejects_a_missing_credential(method: str, kwargs: dict[str, Any]) -> None:
    """No MeshCall token principal -> UnauthenticatedError, before any business service is touched."""
    service = ControlRpcService(
        device_service=_Exploding(),
        tunnel_service=_Exploding(),
        fanout_service=_Exploding(),
        push_service=_Exploding(),
    )
    with pytest.raises(MeshUnauthenticatedError):
        await _invoke(service, method, kwargs, _ctx("aa.v3.Control", method, None))


@pytest.mark.parametrize("method, kwargs", ALL_METHODS, ids=[m for m, _ in ALL_METHODS])
async def test_every_control_method_rejects_the_opposite_principal_kind(
    method: str, kwargs: dict[str, Any]
) -> None:
    """A device token may not call client methods and a client token may not call device methods."""
    service = ControlRpcService(
        device_service=_Exploding(),
        tunnel_service=_Exploding(),
        fanout_service=_Exploding(),
        push_service=_Exploding(),
    )
    wrong = (
        "device:dev_attacker"
        if method not in DEVICE_METHOD_NAMES
        else "user:usr_attacker/client:cli_attacker"
    )
    with pytest.raises(MeshUnauthenticatedError):
        await _invoke(service, method, kwargs, _ctx("aa.v3.Control", method, wrong))


async def test_control_methods_cannot_be_reached_with_a_malformed_principal() -> None:
    """Only the two exact principal shapes are accepted; near-misses must not parse."""
    service = ControlRpcService(
        device_service=_Exploding(),
        tunnel_service=_Exploding(),
        fanout_service=_Exploding(),
        push_service=_Exploding(),
    )
    malformed = (
        "",
        "user:",
        "user:usr_only",
        "user:/client:cli",
        "user:usr_1/client:",
        "User:usr_1/client:cli_1",
        "device:",
        "device:dev/extra",
        "share:share_1/user:usr_1/client:cli_1",
    )
    for principal in malformed:
        with pytest.raises(MeshUnauthenticatedError):
            await service.list_devices(ctx=_ctx("aa.v3.Control", "list_devices", principal))
        with pytest.raises(MeshUnauthenticatedError):
            await service.notify_push(
                device_id="dev_x",
                event_type="activity",
                ctx=_ctx("aa.v3.Control", "notify_push", principal),
            )


async def test_control_plane_presence_and_push_are_bound_to_the_authenticated_device(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """`presence`/`notify_push` re-check the device id against the credential and the database."""
    owner = await _register(http_client, "presence-owner@example.test")
    other = await _register(http_client, "presence-other@example.test")
    owner_hdr = _hdr(owner)
    dev_owner = await _register_device(http_client, owner["access_token"], name="Owner Mac")
    dev_other = await _register_device(http_client, other["access_token"], name="Other Mac")
    rpc: ControlRpcService = app.state.control_rpc
    device_service = app.state.device_service

    # A device may only report its own presence.
    with pytest.raises(ForbiddenError):
        await device_service.handle_presence_report(
            authenticated_device_id=dev_owner["id"],
            report=PresenceReport(
                device_id=dev_other["id"],
                platform="macos",
                connector_version="3.0.0",
                mode_hint="normal",
                sent_at=utc_now_iso(),
            ),
        )
    # ... and only push for itself. (`notify_push` translates the domain error to a MeshCall one.)
    with pytest.raises(Exception) as push_excinfo:
        await rpc.notify_push(
            device_id=dev_other["id"],
            event_type="activity",
            ctx=_ctx("aa.v3.Control", "notify_push", f"device:{dev_owner['id']}"),
        )
    assert type(push_excinfo.value).__name__ == "PermissionDeniedError"
    # Deleting the device revokes the credential immediately for both directions.
    assert (await http_client.delete(f"/devices/{dev_owner['id']}", headers=owner_hdr)).status_code == 200
    with pytest.raises(Exception) as excinfo:
        await device_service.handle_presence_report(
            authenticated_device_id=dev_owner["id"],
            report=PresenceReport(
                device_id=dev_owner["id"],
                platform="macos",
                connector_version="3.0.0",
                mode_hint="normal",
                sent_at=utc_now_iso(),
            ),
        )
    assert excinfo.value.__class__.__name__ == "UnauthenticatedError"


async def test_control_plane_filters_every_device_scoped_method_by_caller(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """A user's MeshCall principal can never reach another account's device through aa.v3.Control."""
    alice = await _register(http_client, "ctl-alice@example.test")
    bob = await _register(http_client, "ctl-bob@example.test")
    alice_dev = await _register_device(http_client, alice["access_token"], name="Alice Mac")
    bob_dev = await _register_device(http_client, bob["access_token"], name="Bob Mac")
    await _presence_online(app, alice_dev["id"])
    await _presence_online(app, bob_dev["id"])

    rpc: ControlRpcService = app.state.control_rpc
    bob_ctx = _ctx("aa.v3.Control", "x", f"user:{bob['user']['id']}/client:cli_bob")

    # list_devices only ever returns Bob's own devices (never Alice's).
    listed = await rpc.list_devices(ctx=_ctx("aa.v3.Control", "list_devices", f"user:{bob['user']['id']}/client:cli_bob"))
    assert [d.id for d in listed.devices] == [bob_dev["id"]]

    # Every single-device method refuses Alice's device with a permission error.
    for method, kwargs in (
        ("get_device", {"device_id": alice_dev["id"]}),
        ("rename_device", {"device_id": alice_dev["id"], "name": "pwn"}),
        ("set_device_color", {"device_id": alice_dev["id"], "color": "red"}),
        ("delete_device", {"device_id": alice_dev["id"]}),
        ("open_tunnel", {"device_id": alice_dev["id"]}),
        ("revoke_tunnel", {"device_id": alice_dev["id"], "tunnel_id": "tun_x"}),
        ("ping_device", {"device_id": alice_dev["id"]}),
        ("check_device_update", {"device_id": alice_dev["id"]}),
        (
            "pairing_start",
            {
                "device_id": alice_dev["id"],
                "pairing_id": "pid",
                "c_pub": "A" * 43,
                "client_label": "label",
                "commit": "B" * 43,
            },
        ),
        ("pairing_reveal", {"device_id": alice_dev["id"], "pairing_id": "pid", "nonce_c": "C" * 43}),
        ("pairing_status", {"device_id": alice_dev["id"], "pairing_id": "pid"}),
    ):
        with pytest.raises((MeshPermissionDeniedError, Exception)) as excinfo:
            await _invoke(
                rpc,
                method,
                kwargs,
                _ctx("aa.v3.Control", method, f"user:{bob['user']['id']}/client:cli_bob"),
            )
        name = type(excinfo.value).__name__
        assert name in {
            "PermissionDeniedError",
            "InvalidArgumentError",
            "NotFoundError",
        }, f"{method} leaked on a foreign device: {name}: {excinfo.value}"

    # Explicitly requesting Alice's device in a fan-out returns nothing for it.
    fanout = await rpc.list_sessions_once(
        ctx=bob_ctx,
        device_ids=[alice_dev["id"]],
    )
    assert [r.device_id for r in fanout.results] == []

    # A client token cannot register a push token for a different client identity.
    with pytest.raises(Exception) as excinfo:
        await rpc.register_client_push_token(
            client_id="cli_someone_else",
            platform="web",
            ctx=_ctx("aa.v3.Control", "register_client_push_token", f"user:{bob['user']['id']}/client:cli_bob"),
        )
    assert type(excinfo.value).__name__ == "PermissionDeniedError"


async def test_collaborator_principal_cannot_use_owner_only_control_methods(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """A collaborator shares the owner's device through a tunnel, not through owner-only RPCs."""
    owner = await _register(http_client, "share-owner@example.test")
    guest = await _register(http_client, "share-guest@example.test")
    owner_hdr, guest_hdr = _hdr(owner), _hdr(guest)
    device = await _register_device(http_client, owner["access_token"], name="Shared Mac")
    await _presence_online(app, device["id"])

    invite = (await http_client.post(f"/devices/{device['id']}/shares/invites", json={}, headers=owner_hdr)).json()
    accepted = await http_client.post(f"/shares/invites/{invite['token']}/accept", headers=guest_hdr)
    assert accepted.status_code == 200, accepted.text

    rpc: ControlRpcService = app.state.control_rpc
    guest_ctx = f"user:{guest['user']['id']}/client:cli_guest"

    # The collaborator sees the device (marked as shared) ...
    listed = await rpc.list_devices(ctx=_ctx("aa.v3.Control", "list_devices", guest_ctx))
    shared = [d for d in listed.devices if d.id == device["id"]]
    assert shared and shared[0].ownership == "shared"

    # ... but cannot rename / recolor / delete it.
    for method, kwargs in (
        ("rename_device", {"device_id": device["id"], "name": "pwn"}),
        ("set_device_color", {"device_id": device["id"], "color": "red"}),
        ("delete_device", {"device_id": device["id"]}),
        ("check_device_update", {"device_id": device["id"]}),
    ):
        with pytest.raises(MeshPermissionDeniedError):
            await _invoke(rpc, method, kwargs, _ctx("aa.v3.Control", method, guest_ctx))

    # A collaborator tunnel is admitted but restricted to the collaborator method allowlist.
    opened = await rpc.open_tunnel(
        device_id=device["id"], ctx=_ctx("aa.v3.Control", "open_tunnel", guest_ctx)
    )
    assert opened.tunnel_id
    recorded = app.state.router_pool.opened_tunnels[-1]
    assert recorded["principal"].startswith("share:")
    assert recorded["service_methods"] is not None
    assert "aa.v3.Logs" not in recorded["service_methods"]
    assert "aa.v3.DeviceAdmin" not in recorded["service_methods"]


# ---------------------------------------------------------------------------
# 3. MCP + OAuth decision endpoints
# ---------------------------------------------------------------------------


async def test_mcp_endpoint_requires_a_grant_token(http_client: httpx.AsyncClient) -> None:
    """`POST /mcp` answers 401 with RFC 9728 resource metadata, never processes an anonymous request."""
    anonymous = await http_client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert anonymous.status_code == 401
    assert "resource_metadata=" in anonymous.headers["www-authenticate"]

    bogus = await http_client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        headers={"Authorization": "Bearer aamcp_not_a_real_token"},
    )
    assert bogus.status_code == 401
    assert bogus.json()["error"] == "invalid_token"

    # A plain user access token is not an MCP token either.
    alice = await _register(http_client, "mcp-plain@example.test")
    wrong_kind = await http_client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        headers=_hdr(alice),
    )
    assert wrong_kind.status_code == 401


async def test_oauth_decision_endpoints_require_a_first_party_full_user_session(
    http_client: httpx.AsyncClient,
) -> None:
    """Neither an anonymous caller nor a device-tier/MCP token can approve an OAuth consent."""
    alice = await _register(http_client, "oauth-alice@example.test")
    client_id = await _new_mcp_client(http_client, "Decision Probe")
    _verifier, challenge = _pkce_pair("decision")

    body = {
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "scopes": ["devices:read"],
        "device_ids": [],
    }

    anonymous = await http_client.post("/oauth/authorize", json=body)
    assert anonymous.status_code == 401, anonymous.text

    device_tier = await _device_tier_token(http_client, _hdr(alice))
    low = await http_client.post("/oauth/authorize", json=body, headers={"Authorization": f"Bearer {device_tier}"})
    assert low.status_code == 403
    assert low.json()["code"] == "full_access_required"

    # The browser-facing GET consent preview has the same floor.
    get_anon = await http_client.get(
        f"/oauth/authorize?client_id={client_id}&redirect_uri={REDIRECT_URI}&scope=devices:read"
    )
    assert get_anon.status_code == 302  # redirected to the web consent page, no approval happens
    get_low = await http_client.get(
        f"/oauth/authorize?client_id={client_id}&redirect_uri={REDIRECT_URI}&scope=devices:read",
        headers={"Authorization": f"Bearer {device_tier}"},
    )
    assert get_low.status_code == 403

    # And a real MCP token cannot re-approve more grants.
    minted = await _approve_and_mint(
        http_client,
        user_hdr=_hdr(alice),
        client_id=client_id,
        scopes=["devices:read"],
        device_ids=[],
        seed="first",
    )
    mcp_res = await http_client.post(
        "/oauth/authorize",
        json={**body, "device_ids": []},
        headers={"Authorization": f"Bearer {minted['access_token']}"},
    )
    assert mcp_res.status_code == 403
    assert mcp_res.json()["code"] == "oauth_app_forbidden"


async def test_oauth_approval_cannot_grant_another_accounts_device(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """Approving a consent binds the grant to the approver; foreign device ids are refused outright."""
    alice = await _register(http_client, "grant-alice@example.test")
    bob = await _register(http_client, "grant-bob@example.test")
    alice_dev = await _register_device(http_client, alice["access_token"], name="Alice Mac")
    bob_dev = await _register_device(http_client, bob["access_token"], name="Bob Mac")
    await _presence_online(app, alice_dev["id"])
    await _presence_online(app, bob_dev["id"])

    client_id = await _new_mcp_client(http_client, "Cross User Probe")
    _verifier, challenge = _pkce_pair("cross")

    stolen = await http_client.post(
        "/oauth/authorize",
        json={
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": ["devices:read"],
            "device_ids": [alice_dev["id"]],
        },
        headers=_hdr(bob),
    )
    assert stolen.status_code == 404, stolen.text
    assert "not found" in stolen.text

    # Bob's own grant only ever covers Bob's device, even when he asks for Alice's in tools/call.
    grant = await _approve_and_mint(
        http_client,
        user_hdr=_hdr(bob),
        client_id=client_id,
        scopes=["devices:read", "sessions:read"],
        device_ids=[bob_dev["id"]],
        seed="bob",
    )
    token = grant["access_token"]
    listed = await _mcp_call(http_client, token, method="tools/call", params={"name": "list_devices", "arguments": {}})
    ids = [d["id"] for d in listed["result"]["structuredContent"]["devices"]]
    assert ids == [bob_dev["id"]]

    escape = await _mcp_call(
        http_client,
        token,
        method="tools/call",
        params={"name": "list_agents", "arguments": {"device_id": alice_dev["id"]}},
    )
    assert escape["error"]["code"] == -32003
    assert "outside this MCP grant scope" in escape["error"]["message"]


async def test_mcp_tool_catalog_and_token_surface_are_scope_limited(http_client: httpx.AsyncClient) -> None:
    """`tools/list` reflects granted scopes only, and an MCP token is rejected on every user surface."""
    alice = await _register(http_client, "mcp-scope@example.test")
    client_id = await _new_mcp_client(http_client, "Scope Probe")
    read_only = await _approve_and_mint(
        http_client,
        user_hdr=_hdr(alice),
        client_id=client_id,
        scopes=["devices:read"],
        device_ids=[],
        seed="readonly",
    )
    token = read_only["access_token"]

    listed = await _mcp_call(http_client, token, method="tools/list")
    names = {t["name"] for t in listed["result"]["tools"]}
    assert names, "expected at least one tool for devices:read"
    from aa_control.services.mcp_service import MCP_TOOLS_CATALOG

    expected = {t["name"] for t in MCP_TOOLS_CATALOG if t["required_scope"] == "devices:read"}
    assert names == expected, f"devices:read catalog mismatch: extra={names - expected} missing={expected - names}"
    # Tools that need a scope the grant does not hold must not be advertised at all.
    for other in MCP_TOOLS_CATALOG:
        if other["required_scope"] != "devices:read":
            assert other["name"] not in names, f"tool {other['name']} leaked into a devices:read catalog"

    # A write-scoped tool is refused even when called directly (scope is re-checked per call).
    write = await _mcp_call(
        http_client,
        token,
        method="tools/call",
        params={"name": "run_shell", "arguments": {"device_id": "dev_x", "command": "id"}},
    )
    assert write.get("error", {}).get("code") == -32003

    # An empty device list grants no device at all (previously it meant "all devices").
    no_devices = await _mcp_call(http_client, token, method="tools/call", params={"name": "list_devices", "arguments": {}})
    assert no_devices["result"]["structuredContent"]["devices"] == []

    mcp_hdr = {"Authorization": f"Bearer {token}"}
    for method, path in (
        ("GET", "/previews"),
        ("GET", "/drive/quota"),
        ("GET", "/assistant/conversations"),
        ("GET", "/auth/me"),
        ("GET", "/devices/whatever"),
    ):
        resp = await http_client.request(method, path, headers=mcp_hdr)
        assert resp.status_code == 403, f"MCP token accepted on {method} {path}: {resp.status_code}"
        assert resp.json()["code"] == "oauth_app_forbidden"


async def test_oauth_token_exchange_rejects_wrong_client_redirect_and_pkce(
    http_client: httpx.AsyncClient,
) -> None:
    """The authorization code is single-use and bound to its client, redirect URI and PKCE verifier."""
    alice = await _register(http_client, "oauth-code@example.test")
    client_id = await _new_mcp_client(http_client, "Code Probe")
    other_client = await _new_mcp_client(http_client, "Other Code Probe")
    verifier, challenge = _pkce_pair("code")

    async def _fresh_code() -> str:
        approved = await http_client.post(
            "/oauth/authorize",
            json={
                "client_id": client_id,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scopes": ["devices:read"],
                "device_ids": [],
            },
            headers=_hdr(alice),
        )
        assert approved.status_code == 200, approved.text
        return approved.json()["code"]

    def _form(code: str, **over: str) -> dict[str, str]:
        base = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        }
        base.update(over)
        return base

    # Wrong client, wrong redirect, wrong verifier, wrong grant: each attempt burns its own code
    # (an exchange attempt consumes the code even when the binding check then fails, so a stolen
    # code cannot be brute-forced against a guessed verifier).
    for over in (
        {"client_id": other_client},
        {"redirect_uri": "https://evil.example.test/cb"},
        {"code_verifier": "x" * 50},
        {"grant_type": "client_credentials"},
    ):
        resp = await http_client.post("/oauth/token", data=_form(await _fresh_code(), **over))
        assert resp.status_code in {400, 401, 422}, f"{over} -> {resp.status_code} {resp.text}"

    # A code is single-use: the exchange that succeeds cannot be replayed.
    code = await _fresh_code()
    ok = await http_client.post("/oauth/token", data=_form(code))
    assert ok.status_code == 200, ok.text
    replay = await http_client.post("/oauth/token", data=_form(code))
    assert replay.status_code == 401

    # A redirect URI that the client never registered cannot even be approved.
    bad_redirect = await http_client.post(
        "/oauth/authorize",
        json={
            "client_id": other_client,
            "redirect_uri": "https://evil.example.test/cb",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": ["devices:read"],
            "device_ids": [],
        },
        headers=_hdr(alice),
    )
    assert bad_redirect.status_code in {400, 404, 422}


# ---------------------------------------------------------------------------
# 4. Preview gateway credential chain
# ---------------------------------------------------------------------------


async def _create_private_preview(app: Any, http_client: httpx.AsyncClient, reg: dict[str, Any]) -> dict[str, Any]:
    device = await _register_device(http_client, reg["access_token"], name="Preview Mac")
    created = await http_client.post(
        "/previews",
        json={"local_port": 3000, "local_host": "127.0.0.1", "visibility": "private"},
        headers={**_hdr(reg), "X-AA-Device-Id": device["id"]},
    )
    assert created.status_code == 201, created.text
    return created.json()


async def test_private_preview_needs_a_valid_single_use_credential(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """No cookie / a foreign cookie -> 401; the one-time code is consumed exactly once."""
    alice = await _register(http_client, "pv-alice@example.test")
    bob = await _register(http_client, "pv-bob@example.test")
    grant = await _create_private_preview(app, http_client, alice)
    host = f"{grant['subdomain']}.aa-preview.test"
    gw = {"X-AA-Frps-Secret": FRPS_SECRET}

    # Anonymous gateway probe: private preview demands authentication.
    assert (await http_client.get("/internal/previews/check", headers={**gw, "X-Forwarded-Host": host})).status_code == 401

    # Cross-user: Bob cannot mint an auth-code for Alice's preview.
    cross = await http_client.post(
        f"/previews/{grant['preview_id']}/auth-code", json={"next_path": "/"}, headers=_hdr(bob)
    )
    assert cross.status_code == 403, cross.text
    assert cross.json()["code"] != ""

    # Device-tier sessions cannot mint gateway credentials at all.
    dev_tier = await _device_tier_token(http_client, _hdr(alice))
    low = await http_client.post(
        f"/previews/{grant['preview_id']}/auth-code",
        json={"next_path": "/"},
        headers={"Authorization": f"Bearer {dev_tier}"},
    )
    assert low.status_code == 403

    # Alice's own code works exactly once through the gateway exchange.
    code = (
        await http_client.post(
            f"/previews/{grant['preview_id']}/auth-code", json={"next_path": "/"}, headers=_hdr(alice)
        )
    ).json()["code"]
    verified = await http_client.post(
        "/internal/previews/verify-code",
        json={"code": code, "subdomain": grant["subdomain"]},
        headers=gw,
    )
    assert verified.status_code == 200, verified.text
    cookie = verified.json()["cookie_value"]
    ok = await http_client.get(
        "/internal/previews/check",
        headers={
            **gw,
            "X-Forwarded-Host": host,
            "Cookie": f"__Host-aa_preview={cookie}",
        },
    )
    assert ok.status_code == 200
    assert ok.headers["X-AA-Preview-Id"] == grant["preview_id"]

    replay = await http_client.post(
        "/internal/previews/verify-code",
        json={"code": code, "subdomain": grant["subdomain"]},
        headers=gw,
    )
    assert replay.status_code == 401, "preview auth code was accepted twice"

    # A cookie minted for this preview does not unlock a *different* private preview.
    second = await _create_private_preview(app, http_client, alice)
    other_host = f"{second['subdomain']}.aa-preview.test"
    crossed = await http_client.get(
        "/internal/previews/check",
        headers={
            **gw,
            "X-Forwarded-Host": other_host,
            "Cookie": f"__Host-aa_preview={cookie}",
        },
    )
    assert crossed.status_code == 401

    # Forging/garbling the cookie is refused.
    forged = await http_client.get(
        "/internal/previews/check",
        headers={
            **gw,
            "X-Forwarded-Host": host,
            "Cookie": f"__Host-aa_preview={cookie}tampered",
        },
    )
    assert forged.status_code == 401


async def test_preview_auth_code_is_bound_to_its_subdomain(app: Any, http_client: httpx.AsyncClient) -> None:
    """A code issued for preview A cannot be redeemed against preview B's subdomain."""
    alice = await _register(http_client, "pv-bind@example.test")
    first = await _create_private_preview(app, http_client, alice)
    second = await _create_private_preview(app, http_client, alice)
    code = (
        await http_client.post(
            f"/previews/{first['preview_id']}/auth-code", json={"next_path": "/"}, headers=_hdr(alice)
        )
    ).json()["code"]
    resp = await http_client.post(
        "/internal/previews/verify-code",
        json={"code": code, "subdomain": second["subdomain"]},
        headers={"X-AA-Frps-Secret": FRPS_SECRET},
    )
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# 5. Device and tunnel credentials
# ---------------------------------------------------------------------------


async def test_device_router_token_requires_the_matching_live_secret(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """`/devices/router-token` is a bearer-credential exchange: wrong secret, wrong device, deleted device."""
    alice = await _register(http_client, "rt-alice@example.test")
    bob = await _register(http_client, "rt-bob@example.test")
    alice_dev = await _register_device(http_client, alice["access_token"], name="Alice Mac")
    bob_dev = await _register_device(http_client, bob["access_token"], name="Bob Mac")
    alice_secret = alice_dev["device_secret"]

    bad_secret = await http_client.post(
        "/devices/router-token",
        json={"device_id": alice_dev["id"], "device_secret": "wrong-but-long-enough"},
    )
    assert bad_secret.status_code == 401

    # Mixing one account's device id with another account's secret is refused.
    mixed = await http_client.post(
        "/devices/router-token",
        json={"device_id": alice_dev["id"], "device_secret": bob_dev["device_secret"]},
    )
    assert mixed.status_code == 401

    unknown = await http_client.post(
        "/devices/router-token", json={"device_id": "dev_does_not_exist", "device_secret": alice_secret}
    )
    assert unknown.status_code == 401

    ok = await http_client.post(
        "/devices/router-token", json={"device_id": alice_dev["id"], "device_secret": alice_secret}
    )
    assert ok.status_code == 200
    assert ok.json()["principal"] == f"device:{alice_dev['id']}"

    # Deleting the device revokes the credential server-side immediately.
    assert (await http_client.delete(f"/devices/{alice_dev['id']}", headers=_hdr(alice))).status_code == 200
    revoked = await http_client.post(
        "/devices/router-token", json={"device_id": alice_dev["id"], "device_secret": alice_secret}
    )
    assert revoked.status_code == 401

    # A deleted device can no longer report presence through the control plane.
    rpc: ControlRpcService = app.state.control_rpc
    with pytest.raises(Exception) as excinfo:
        await rpc.notify_push(
            device_id=alice_dev["id"],
            event_type="activity",
            ctx=_ctx("aa.v3.Control", "notify_push", f"device:{alice_dev['id']}"),
        )
    assert type(excinfo.value).__name__ in {"NotFoundError", "InvalidArgumentError"}


async def test_client_router_token_is_issued_for_the_authenticated_user_only(
    http_client: httpx.AsyncClient,
) -> None:
    """The client principal is derived from the session, so a caller cannot name another account."""
    alice = await _register(http_client, "cl-alice@example.test")
    bob = await _register(http_client, "cl-bob@example.test")

    forged = await http_client.post(
        "/auth/router-token",
        json={"client_id": "cli_forged", "platform": "web", "user_id": alice["user"]["id"]},
        headers=_hdr(bob),
    )
    assert forged.status_code == 200
    assert forged.json()["principal"] == f"user:{bob['user']['id']}/client:cli_forged"
    assert alice["user"]["id"] not in forged.json()["principal"]

    anonymous = await http_client.post("/auth/router-token", json={"client_id": "cli_x", "platform": "web"})
    assert anonymous.status_code == 401


async def test_tunnel_admission_refuses_foreign_devices_and_offline_devices(
    app: Any, http_client: httpx.AsyncClient
) -> None:
    """A user's tunnel credential is only minted for devices they own or collaborate on, while online."""
    alice = await _register(http_client, "tn-alice@example.test")
    bob = await _register(http_client, "tn-bob@example.test")
    alice_dev = await _register_device(http_client, alice["access_token"], name="Alice Mac")

    rpc: ControlRpcService = app.state.control_rpc
    bob_ctx = f"user:{bob['user']['id']}/client:cli_bob"

    # Offline device: refused (no credential).
    with pytest.raises(Exception) as offline:
        await rpc.open_tunnel(device_id=alice_dev["id"], ctx=_ctx("aa.v3.Control", "open_tunnel", bob_ctx))
    assert type(offline.value).__name__ in {
        "PermissionDeniedError",
        "InvalidArgumentError",
        "MeshCallError",
    }

    await _presence_online(app, alice_dev["id"])
    with pytest.raises(Exception) as foreign:
        await rpc.open_tunnel(device_id=alice_dev["id"], ctx=_ctx("aa.v3.Control", "open_tunnel", bob_ctx))
    assert type(foreign.value).__name__ in {"PermissionDeniedError", "InvalidArgumentError"}

    # The owner's own tunnel is minted with the user principal (not a share principal).
    owner_ctx = f"user:{alice['user']['id']}/client:cli_alice"
    opened = await rpc.open_tunnel(device_id=alice_dev["id"], ctx=_ctx("aa.v3.Control", "open_tunnel", owner_ctx))
    assert opened.credential
    recorded = app.state.router_pool.opened_tunnels[-1]
    assert recorded["principal"] == owner_ctx
    assert recorded["service_methods"] is None


# ---------------------------------------------------------------------------
# 6. SSE streams and push registration
# ---------------------------------------------------------------------------


async def test_sse_streams_require_a_user_session(app: Any, http_client: httpx.AsyncClient) -> None:
    """Long-lived streams are authenticated before the response starts, and are rejected for MCP tokens."""
    for path in ("/assistant/events", "/drive/transfers/events"):
        anon = await http_client.get(path)
        assert anon.status_code == 401, f"{path} allowed an anonymous SSE stream"

    alice = await _register(http_client, "sse-alice@example.test")
    client_id = await _new_mcp_client(http_client, "SSE Probe")
    grant = await _approve_and_mint(
        http_client,
        user_hdr=_hdr(alice),
        client_id=client_id,
        scopes=["devices:read"],
        device_ids=[],
        seed="sse",
    )
    mcp_hdr = {"Authorization": f"Bearer {grant['access_token']}"}
    for path in ("/assistant/events", "/drive/transfers/events"):
        blocked = await http_client.get(path, headers=mcp_hdr)
        assert blocked.status_code == 403, f"{path} accepted an MCP token"


async def test_sse_channels_are_isolated_per_user(app: Any) -> None:
    """Pub/Sub channels are keyed by user id, so one account cannot observe another's stream."""
    store = app.state.redis_store
    from aa_control.core.models import AssistantStreamEvent

    alice_sub = store.open_assistant_events("usr_alice")
    bob_sub = store.open_assistant_events("usr_bob")
    async with alice_sub as alice_events, bob_sub as bob_events:
        await store.publish_assistant_event(
            "usr_alice", AssistantStreamEvent(event="assistant", payload={"owner": "alice"})
        )
        got = await alice_events.next_event(timeout=2.0)
        assert got is not None and got.payload["owner"] == "alice"
        # Bob's subscription must stay silent for Alice's event.
        assert await bob_events.next_event(timeout=0.2) is None


async def test_push_endpoints_require_a_user_session(http_client: httpx.AsyncClient) -> None:
    """Every `/push/*` registration endpoint is authenticated before it touches a token."""
    for method, path, kwargs in (
        ("PUT", "/push/subscription", {"json": {"client_id": "c", "subscription": {}}}),
        ("DELETE", "/push/subscription", {"params": {"client_id": "c"}}),
        ("PUT", "/push/token", {"json": {"client_id": "c", "platform": "ios", "push_token": "t"}}),
        ("DELETE", "/push/token", {"params": {"client_id": "c"}}),
        ("PUT", "/push/live-activity", {"json": {}}),
        ("DELETE", "/push/live-activity", {"params": {"activity_id": "a"}}),
    ):
        resp = await http_client.request(method, path, **kwargs)
        assert resp.status_code == 401, f"{method} {path} allowed an anonymous call: {resp.status_code}"


async def test_push_registration_is_bound_to_the_calling_account(
    settings: Any, db_engine: Any, redis_client: Any, router_pool: Any
) -> None:
    """Push credentials cannot be attached to, or detached from, another account's client id.

    Web Push needs a configured VAPID key pair, so this builds a dedicated app (the shared test
    settings leave push delivery off). The ownership guard itself lives in `PushService`, which is
    the only thing standing between two accounts and each other's notification channels.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from aa_control.core.config import PushConfig, WebPushConfig
    from aa_control.core.push import b64url_encode
    from aa_control.infra.push import PlatformPushProvider, WebPushSender

    private_key = ec.generate_private_key(ec.SECP256R1())
    raw_private = b64url_encode(private_key.private_numbers().private_value.to_bytes(32, "big"))
    ua_key = ec.generate_private_key(ec.SECP256R1())
    ua_public = b64url_encode(
        ua_key.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
    )
    web_push_cfg = WebPushConfig(
        vapid_private_key=raw_private,
        vapid_subject="mailto:push@example.test",
    )
    sender = WebPushSender(
        web_push_cfg,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda _r: httpx.Response(201))),
    )
    scoped = create_app(
        settings=dataclasses.replace(settings, push=PushConfig(web_push=web_push_cfg)),
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=PlatformPushProvider(web_push=sender),
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    transport = httpx.ASGITransport(app=scoped)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
        alice = await _register(client, "push-alice@example.test")
        bob = await _register(client, "push-bob@example.test")
        alice_hdr, bob_hdr = _hdr(alice), _hdr(bob)
        assert (await client.get("/push/config")).json()["web_push_enabled"] is True

        web_sub = {
            "client_id": "web-alice",
            "label": "Alice Browser",
            "subscription": {
                "endpoint": "https://push.example.test/endpoint/alice",
                "keys": {"p256dh": ua_public, "auth": b64url_encode(b"A" * 16)},
            },
        }
        created = await client.put("/push/subscription", json=web_sub, headers=alice_hdr)
        assert created.status_code == 200, created.text

        # Bob cannot bind, unbind, or repoint Alice's client id.
        assert (await client.put("/push/subscription", json=web_sub, headers=bob_hdr)).status_code == 403
        assert (
            await client.delete("/push/subscription", params={"client_id": "web-alice"}, headers=bob_hdr)
        ).status_code == 403
        hijack = await client.put(
            "/push/subscription",
            json={**web_sub, "client_id": "web-bob", "subscription": {**web_sub["subscription"]}},
            headers=bob_hdr,
        )
        assert hijack.status_code == 200  # Bob may register his own client id ...
        # ... but Alice's registration is untouched by that write.
        assert (
            await client.delete("/push/subscription", params={"client_id": "web-alice"}, headers=alice_hdr)
        ).status_code == 200

        # Live Activity tokens are namespaced by user: Bob deleting Alice's activity id is a no-op.
        device = await _register_device(client, alice["access_token"], name="Alice iPhone")
        live = await client.put(
            "/push/live-activity",
            json={
                "client_id": "cli-a",
                "activity_id": "act-shared",
                "push_token": "a" * 64,
                "device_id": device["id"],
            },
            headers=alice_hdr,
        )
        assert live.status_code == 200, live.text
        removed = await client.delete(
            "/push/live-activity", params={"activity_id": "act-shared"}, headers=bob_hdr
        )
        assert removed.status_code == 200
        assert removed.json()["removed"] is False

        # A live-activity token cannot be registered against somebody else's device either.
        foreign = await client.put(
            "/push/live-activity",
            json={
                "client_id": "cli-b",
                "activity_id": "act-b",
                "push_token": "b" * 64,
                "device_id": device["id"],
            },
            headers=bob_hdr,
        )
        assert foreign.status_code == 404
    await sender.close()

# ---------------------------------------------------------------------------
# 7. Cloud Drive presigned URL authorization (authz layer only)
# ---------------------------------------------------------------------------


async def test_drive_presign_paths_are_owner_only(http_client: httpx.AsyncClient) -> None:
    """Presigned download/upload URLs are issued only to the owning session.

    Cross-user isolation for a *real* SigV4 round trip is already proven end-to-end by
    `tests/test_drive_presign_s3.py::test_real_presigner_round_trip_and_cross_user_isolation`
    (intruder -> 403 `permission_denied`, no signature in the body, zero storage calls), so this
    only pins the authorization dependency: an anonymous caller never reaches a presigner.
    """
    for method, path in (
        ("GET", "/drive/files/drv_whatever/download-url"),
        ("POST", "/drive/uploads"),
        ("POST", "/drive/uploads/drv_whatever/progress"),
        ("GET", "/drive/transfers"),
        ("DELETE", "/drive/transfers"),
        ("GET", "/drive/quota"),
    ):
        resp = await http_client.request(method, path, json={})
        assert resp.status_code == 401, f"{method} {path} allowed an anonymous call: {resp.status_code}"

    # A *user* bearer is required; an MCP grant token is not a drive credential (see the MCP test).
    mcp_like = await http_client.get(
        "/drive/files/drv_whatever/download-url",
        headers={"Authorization": "Bearer aamcp_forged_token"},
    )
    assert mcp_like.status_code == 403
    assert mcp_like.json()["code"] == "oauth_app_forbidden"


# ---------------------------------------------------------------------------
# Static contract guard: the MeshCall surface is exactly the audited method set
# ---------------------------------------------------------------------------

#: Every route that intentionally runs without a user/drive authentication dependency. Anything not
#: listed here must carry one of :data:`AUTH_GUARDS`; a new unguarded route fails the test below so
#: it cannot slip past the audit. Entries marked "in-handler" are guarded by a credential checked
#: inside the handler instead of a FastAPI dependency (shared gateway secret / MCP bearer / device
#: secret), which is why they show up as dependency-free.
ANONYMOUS_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        # Liveness / landing / static help.
        ("GET", "/"),
        ("GET", "/healthz"),
        ("GET", "/readyz"),
        ("GET", "/help"),
        ("GET", "/help/{rest:path}"),
        # Credential-in-payload sign-in surfaces.
        ("GET", "/auth/config"),
        ("POST", "/auth/register"),
        ("POST", "/auth/login"),
        ("POST", "/auth/refresh"),
        ("POST", "/auth/logout"),
        ("POST", "/auth/oauth/callback"),
        ("GET", "/auth/oauth/start"),
        ("POST", "/auth/device/poll"),  # device_code is the bearer credential
        ("POST", "/auth/mobile-login/request"),
        ("POST", "/auth/mobile-login/exchange"),
        # Device credential exchange (device_id + device_secret in the body).
        ("POST", "/devices/router-token"),
        # Public marketing/notice feed (no per-user data without a valid bearer).
        ("GET", "/announcement"),
        # OAuth 2.1 discovery + dynamic client registration (public by RFC).
        ("GET", "/.well-known/oauth-authorization-server"),
        ("GET", "/.well-known/oauth-protected-resource"),
        ("POST", "/oauth/register"),
        ("POST", "/oauth/token"),
        ("GET", "/oauth/authorize"),  # consent preview; the approve route needs a full session
        # MCP transport: the bearer grant is validated in-handler (answers 401/403, never data).
        ("POST", "/mcp"),
        # Public push configuration (VAPID public key is public by definition).
        ("GET", "/push/config"),
        ("GET", "/push/vapid-public-key"),
        # Gateway endpoints shared with Caddy/frps: guarded in-handler by a shared secret that is
        # fail-closed when unconfigured (see the /internal/* matrix above).
        ("GET", "/__aa/auth"),
        ("GET", "/internal/previews/check"),
        ("GET", "/internal/previews/tls-ask"),
        ("POST", "/internal/previews/verify-code"),
        ("POST", "/internal/frps/handler"),
        ("POST", "/internal/frps/handler/{plugin_secret}"),
    }
)

#: Dependency names that authenticate a caller (see `aa_control/api/deps.py`).
AUTH_GUARDS: frozenset[str] = frozenset(
    {
        "current_user_session",
        "current_user",
        "require_full_user_session",
        "require_full_user",
        "optional_full_user_session",
        "current_own_session_user",
        "require_admin_user",
        "current_drive_caller",
    }
)


def _flatten_routes(routes: Any) -> list[Any]:
    """Expand FastAPI `include_router` wrappers into concrete `APIRoute` objects."""
    from fastapi.routing import APIRoute

    out: list[Any] = []
    for route in routes:
        if isinstance(route, APIRoute):
            out.append(route)
        else:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                out.extend(_flatten_routes(inner.routes))
    return out


def _guard_names(dependant: Any) -> set[str]:
    names: set[str] = set()
    for dep in dependant.dependencies:
        name = getattr(dep.call, "__name__", "")
        if name in AUTH_GUARDS:
            names.add(name)
        names |= _guard_names(dep)
    return names


def _app_routes() -> list[tuple[str, str, set[str]]]:
    from aa_control.app import create_app
    from aa_control.core.config import ControlSettings

    app = create_app(
        settings=ControlSettings(
            database_url="sqlite+aiosqlite:///:memory:",
            redis_url="redis://localhost:6379/0",
            secret_key="k" * 40,
            public_origin="https://api.example.test",
            web_origin="https://example.test",
        ),
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_preview_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    out: list[tuple[str, str, set[str]]] = []
    for route in _flatten_routes(app.routes):
        guards = _guard_names(route.dependant)
        for method in route.methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            out.append((method, route.path, guards))
    return out


def test_every_unauthenticated_route_is_explicitly_allowlisted() -> None:
    """No endpoint may be reachable without a credential unless the audit listed it on purpose.

    This is the structural counterpart to the per-surface tests in this file: it fails when a new
    route is added without an authentication dependency and without an explicit allowlist entry, so
    a future "internal" or "gateway" endpoint cannot be exposed by omission.
    """
    uncovered = sorted(
        (method, path)
        for method, path, guards in _app_routes()
        if not guards and (method, path) not in ANONYMOUS_ROUTES
    )
    assert not uncovered, (
        "these routes have no authentication dependency and are not on the audited allowlist: "
        f"{uncovered}"
    )


def test_anonymous_allowlist_has_no_stale_entries() -> None:
    """Keep the allowlist honest: every entry must still exist and still be unauthenticated."""
    actual = {(method, path) for method, path, guards in _app_routes() if not guards}
    stale = sorted(ANONYMOUS_ROUTES - actual)
    assert not stale, f"allowlisted routes no longer exist or gained a guard: {stale}"


def test_caddy_keeps_readiness_probes_off_the_public_root() -> None:
    """`/readyz` reveals per-backend health and must not be reachable on the public root path."""
    repo_root = Path(__file__).resolve().parents[2]
    for name in ("Caddyfile", "Caddyfile.cluster", "Caddyfile.preview-wildcard"):
        content = (repo_root / "docker" / "v3" / name).read_text(encoding="utf-8")
        index = content.find("handle /readyz")
        assert index != -1, f"{name}: /readyz is not blocked on the public domain"
        assert "respond 404" in content[index : index + 60], f"{name}: /readyz does not answer 404"
        # KNOWN GAP (reported, not fixed here): the same payload is still reachable at
        # `/api/control/readyz`, because `handle_path /api/control/*` strips the prefix and forwards
        # the root `/readyz` to the control plane. Fixing it needs a Caddyfile change.



def test_generated_control_contract_matches_the_audited_method_set() -> None:
    """Every method in `generated/aa-v3-control.meshcall.json` must be covered by the tests above.

    If a new method is added to `aa.v3.Control` without an auth test, this fails so the surface
    cannot silently grow past the audit.
    """
    import json

    contract = Path(__file__).resolve().parents[1] / "generated" / "aa-v3-control.meshcall.json"
    data = json.loads(contract.read_text(encoding="utf-8"))
    contract_methods = {
        m["name"] for svc in data["services"] if svc["name"] == "aa.v3.Control" for m in svc["methods"]
    }
    audited = {name for name, _ in ALL_METHODS}
    assert contract_methods == audited, (
        "aa.v3.Control contract changed without updating the authorization matrix: "
        f"new={sorted(contract_methods - audited)} gone={sorted(audited - contract_methods)}"
    )


def test_push_event_types_used_by_the_audit_still_exist() -> None:
    """Guard the literal used in the `notify_push` probes so the test cannot silently no-op."""
    assert "activity" in PushEventType.__args__  # type: ignore[attr-defined]
