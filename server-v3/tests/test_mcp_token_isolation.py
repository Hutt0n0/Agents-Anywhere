"""A real `aamcp_` grant token must never reach the user control plane or Cloud Drive.

`aa_control/api/deps.py` intercepts MCP tokens in three independent entry points:

* ``current_user_session`` — the user surface (``/providers``, ``/assistant/*``, …)
* ``optional_full_user_session`` — endpoints where auth is optional (``/auth/device/start``,
  ``/auth/mobile-login/status``)
* ``current_drive_caller`` — Cloud Drive

Before this file the repository only ever proved the first one, and only with the fake literal
``aamcp_fake_token``. These tests run the *complete OAuth flow* (dynamic client registration →
PKCE authorize → token exchange) so the token they use is a stored grant that the MCP endpoint
itself accepts, then confirms every surface refuses it.
"""

from __future__ import annotations

import base64
import hashlib

import httpx
import pytest

from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

REDIRECT_URI = "https://aa.example.test/cb"

#: The exact message of the user-plane interceptions (`current_user_session`,
#: `optional_full_user_session`).
USER_PLANE_DETAIL = "MCP tokens are not valid for user control-plane APIs"
#: Cloud Drive keeps its own wording; the machine-readable code is what clients match on.
DRIVE_DETAIL = "MCP tokens cannot access Cloud Drive"


def _pkce_pair() -> tuple[str, str]:
    verifier = "isolation-" + "v" * 40
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return verifier, challenge


async def _register_user(client: httpx.AsyncClient, email: str) -> dict[str, str]:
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
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


async def _issue_real_mcp_token(client: httpx.AsyncClient, user_hdr: dict[str, str]) -> str:
    """Run the full MCP OAuth flow and return the issued `aamcp_` access token."""
    client_id = (
        await client.post(
            "/oauth/register",
            json={"client_name": "Isolation Probe", "redirect_uris": [REDIRECT_URI]},
        )
    ).json()["client_id"]
    verifier, challenge = _pkce_pair()
    approved = await client.post(
        "/oauth/authorize",
        json={
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": ["devices:read", "sessions:read"],
            "all_devices": True,
        },
        headers=user_hdr,
    )
    assert approved.status_code == 200, approved.text
    token_res = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": approved.json()["code"],
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        },
    )
    assert token_res.status_code == 200, token_res.text
    raw = token_res.json()["access_token"]
    assert raw.startswith("aamcp_"), raw[:12]
    return raw


async def _pending_user_code(client: httpx.AsyncClient) -> str:
    res = await client.post("/auth/device/start", json={"access_level": "device"})
    assert res.status_code == 200, res.text
    return res.json()["user_code"]


@pytest.mark.asyncio
async def test_real_mcp_grant_token_is_rejected_on_every_user_and_drive_surface(http_client) -> None:
    user_hdr = await _register_user(http_client, "isolation-real@example.test")
    mcp_token = await _issue_real_mcp_token(http_client, user_hdr)
    mcp_hdr = {"Authorization": f"Bearer {mcp_token}"}
    user_code = await _pending_user_code(http_client)
    mobile_body = {"login_token": "mobile-login-token-0123456789"}

    # The token is genuine: the MCP endpoint accepts it (this is what makes the rejections below
    # meaningful — a bogus string would be rejected too, for a different reason).
    mcp_call = await http_client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers=mcp_hdr,
    )
    assert mcp_call.status_code == 200, mcp_call.text
    assert "result" in mcp_call.json()

    # 1. Control group: an ordinary full user session reaches all of these.
    controls = {
        "/providers": await http_client.get("/providers", headers=user_hdr),
        "/assistant/conversations": await http_client.get("/assistant/conversations", headers=user_hdr),
        "/auth/device/preview": await http_client.get(
            "/auth/device/preview", params={"user_code": user_code}, headers=user_hdr
        ),
        "/auth/device/start": await http_client.post(
            "/auth/device/start", json={"access_level": "device"}, headers=user_hdr
        ),
        "/drive/quota": await http_client.get("/drive/quota", headers=user_hdr),
        "/drive/entries": await http_client.get("/drive/entries", headers=user_hdr),
    }
    for path, res in controls.items():
        assert res.status_code == 200, f"{path} -> {res.status_code}: {res.text}"

    # 2. The same endpoints with the genuine MCP grant token: every one is refused.
    refused = {
        # current_user_session
        "/providers": await http_client.get("/providers", headers=mcp_hdr),
        "/assistant/conversations": await http_client.get("/assistant/conversations", headers=mcp_hdr),
        "/auth/device/preview": await http_client.get(
            "/auth/device/preview", params={"user_code": user_code}, headers=mcp_hdr
        ),
        # optional_full_user_session
        "/auth/device/start": await http_client.post(
            "/auth/device/start", json={"access_level": "device"}, headers=mcp_hdr
        ),
        "/auth/mobile-login/status": await http_client.post(
            "/auth/mobile-login/status", json=mobile_body, headers=mcp_hdr
        ),
        # current_drive_caller
        "/drive/quota": await http_client.get("/drive/quota", headers=mcp_hdr),
        "/drive/entries": await http_client.get("/drive/entries", headers=mcp_hdr),
    }
    for path, res in refused.items():
        assert res.status_code == 403, f"{path} -> {res.status_code}: {res.text}"
        assert res.status_code != 200
        assert res.json()["code"] == "oauth_app_forbidden", path

    # Drive must not serve a single byte of quota/listing data to an MCP token.
    assert "remaining_bytes" not in refused["/drive/quota"].text
    assert "files" not in refused["/drive/entries"].text


@pytest.mark.asyncio
async def test_three_interception_points_share_one_error_code(http_client) -> None:
    """All three deps answer `403 oauth_app_forbidden`; the human-readable detail differs by surface.

    Clients match on `code`, so the shared code is the contract. The Drive wording is intentionally
    specific ("cannot access Cloud Drive"); this test records the difference instead of flattening
    product behaviour.
    """
    user_hdr = await _register_user(http_client, "isolation-codes@example.test")
    mcp_token = await _issue_real_mcp_token(http_client, user_hdr)
    mcp_hdr = {"Authorization": f"Bearer {mcp_token}"}
    user_code = await _pending_user_code(http_client)

    current_user_session = await http_client.get("/providers", headers=mcp_hdr)
    optional_full_user_session = await http_client.post(
        "/auth/device/start", json={"access_level": "device"}, headers=mcp_hdr
    )
    current_drive_caller = await http_client.get("/drive/quota", headers=mcp_hdr)

    for response in (current_user_session, optional_full_user_session, current_drive_caller):
        assert response.status_code == 403
        assert response.json()["code"] == "oauth_app_forbidden"

    # User-plane interceptions are word-for-word identical.
    assert current_user_session.json()["detail"] == USER_PLANE_DETAIL
    assert optional_full_user_session.json()["detail"] == USER_PLANE_DETAIL
    # Drive says the same thing, in its own words. Same status, same code, different detail.
    assert current_drive_caller.json()["detail"] == DRIVE_DETAIL
    assert current_drive_caller.json()["detail"] != USER_PLANE_DETAIL
    assert current_drive_caller.status_code == current_user_session.status_code == 403

    # A user_code is only valid for the preview endpoint when a real device flow exists, so the
    # preview interception is asserted separately (it shares `current_user_session`).
    preview = await http_client.get(
        "/auth/device/preview", params={"user_code": user_code}, headers=mcp_hdr
    )
    assert preview.status_code == 403
    assert preview.json() == current_user_session.json()


@pytest.mark.asyncio
async def test_revoked_mcp_grant_token_stops_working_everywhere(http_client) -> None:
    """Revocation removes the underlying grant: the token is then rejected on the MCP surface too."""
    user_hdr = await _register_user(http_client, "isolation-revoke@example.test")
    mcp_token = await _issue_real_mcp_token(http_client, user_hdr)
    mcp_hdr = {"Authorization": f"Bearer {mcp_token}"}

    grants = await http_client.get("/mcp/grants", headers=user_hdr)
    assert grants.status_code == 200, grants.text
    grant_ids = [g["id"] for g in grants.json()["grants"]]
    assert grant_ids
    for grant_id in grant_ids:
        assert (await http_client.delete(f"/mcp/grants/{grant_id}", headers=user_hdr)).json()["ok"] is True

    assert (await http_client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=mcp_hdr)).status_code == 401
    assert (await http_client.get("/providers", headers=mcp_hdr)).status_code == 403
    assert (await http_client.get("/drive/quota", headers=mcp_hdr)).status_code == 403
