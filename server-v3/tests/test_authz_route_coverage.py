"""Deny-by-default coverage guard for **every** HTTP route exposed by server-v3.

Why this file exists
--------------------
The security property we care about is not "the endpoints I remembered have a guard" but
"no route is reachable without a valid identity unless somebody wrote down, in this file, why
it must be public". That property must hold for routes that do not exist yet, so the route list
here is *derived by reflection* from the FastAPI application, never maintained by hand.

Two independent checks are applied to that derived list:

1. **Structural** (``test_every_route_requires_authentication_or_is_declared_public``):
   every route must either
   * appear in :data:`PUBLIC_ROUTES` (deliberately unauthenticated, with a written reason),
   * appear in :data:`INLINE_GUARD_PROBES` (the handler authenticates the caller itself; the
     probe below proves it rejects an anonymous request), or
   * depend — anywhere in its dependency tree — on one of the authentication dependencies in
     :data:`AUTH_DEPENDENCIES`.
   A newly added endpoint that forgets ``Depends(...)`` fails here immediately.

2. **Empirical** (the ``*_reject_*`` tests): the same reflected routes are actually *called*
   in-process under five identity classes (anonymous, invalid token, member, device-tier token,
   ``aamcp_`` MCP token) and the responses are asserted. A guard that exists in the dependency
   tree but is overridden, short-circuited or copy-pasted away shows up here.

The two checks are deliberately not the same check: the structural one catches the common
mistake before anyone thinks about it, the empirical one catches a guard that does not actually
deny. Both whitelists are cross-validated for staleness, and public routes are asserted to still
be reachable without a token, so the file cannot silently rot in either direction.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx

from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN

# ---------------------------------------------------------------------------
# Authentication dependencies (api/deps.py). Anything listed here *requires* an identity; the
# deliberately optional variant (`optional_full_user_session`) is excluded because routes that use
# it stay usable without a token by design (RFC 8628 device flow start, mobile-login status).
# ---------------------------------------------------------------------------

AUTH_DEPENDENCIES = frozenset(
    {
        "current_user_session",  # any user access token (`device` or `full` tier)
        "current_user",
        "require_full_user_session",  # `full`-tier session only
        "require_full_user",
        "current_own_session_user",  # first-party `full` session only
        "require_admin_user",  # administrator role
        "current_drive_caller",  # user token *or* device id/secret credentials
    }
)

#: Dependencies that require the administrator role specifically.
ADMIN_DEPENDENCIES = frozenset({"require_admin_user"})

#: Dependencies that reject a `device`-tier token.
FULL_SESSION_DEPENDENCIES = frozenset(
    {"require_full_user_session", "require_full_user", "current_own_session_user"}
)


# ---------------------------------------------------------------------------
# Public surface — every entry needs a reason. Keep it exact: one `(method, path)` per line.
# ---------------------------------------------------------------------------

#: ``(method, path)`` -> why this route is intentionally reachable without an identity.
PUBLIC_ROUTES: dict[tuple[str, str], str] = {
    # -- health / operational probes -------------------------------------------------------
    ("GET", "/"): "browser landing on the control origin; 307 redirect to the Web workbench",
    ("GET", "/help"): "static redirect to the Web Help Center (no data)",
    ("GET", "/help/{rest:path}"): "static redirect to the Web Help Center (no data)",
    ("GET", "/healthz"): "liveness probe; static build/version metadata only",
    ("GET", "/readyz"): "readiness probe; reports dependency reachability only",
    # -- generated API documentation --------------------------------------------------------
    # P3: these are FastAPI defaults and are public on every deployment. The schema is already
    # shipped in `generated/openapi.json`, but exposing interactive docs on a production control
    # plane is still avoidable attack surface (see the audit report).
    ("GET", "/docs"): "FastAPI Swagger UI (framework default, not disabled)",
    ("GET", "/docs/oauth2-redirect"): "FastAPI Swagger OAuth helper page",
    ("GET", "/redoc"): "FastAPI ReDoc UI (framework default, not disabled)",
    ("GET", "/openapi.json"): "FastAPI schema endpoint (framework default, not disabled)",
    # -- login / account bootstrap ----------------------------------------------------------
    ("GET", "/auth/config"): "auth UI needs registration/OIDC availability before any token exists",
    ("POST", "/auth/register"): "account creation; gated by registration_open + bootstrap setup token",
    ("POST", "/auth/login"): "password login; the credential is the request body itself",
    ("POST", "/auth/refresh"): "refresh-token rotation; the refresh token *is* the credential",
    ("POST", "/auth/logout"): "revokes the presented refresh token; presenting it is the authority",
    # -- RFC 8628 device flow (the device_code / user_code is the credential) ---------------
    ("POST", "/auth/device/start"): "device flow initiation; optional auth only binds an existing session",
    ("POST", "/auth/device/poll"): "device flow poll; the device_code is the credential",
    # -- mobile handoff login (the login_token is the credential) ---------------------------
    ("POST", "/auth/mobile-login/request"): "mobile login request; unauthenticated by design",
    ("POST", "/auth/mobile-login/status"): "mobile login status; login_token is the credential",
    ("POST", "/auth/mobile-login/exchange"): "mobile login exchange; consumes the one-time login_token",
    # -- upstream OIDC login ----------------------------------------------------------------
    ("GET", "/auth/oauth/start"): "starts the upstream OIDC redirect for a not-yet-signed-in browser",
    ("POST", "/auth/oauth/callback"): "OIDC callback; authorization code + state are the credential",
    # -- MCP OAuth discovery / dynamic registration / consent ----------------------------
    ("GET", "/.well-known/oauth-protected-resource"): "RFC 9728 protected-resource metadata (public by spec)",
    ("GET", "/.well-known/oauth-authorization-server"): "RFC 8414 authorization-server metadata (public by spec)",
    ("POST", "/oauth/register"): "RFC 7591 dynamic client registration; rate limited, issues a public client_id",
    (
        "GET",
        "/oauth/authorize",
    ): "unauthenticated callers are redirected to the Web consent page; a supplied token is validated inline",
    ("POST", "/oauth/token"): "authorization_code + PKCE exchange; client_id/code/verifier are the credential",
    # -- client bootstrap metadata (needed before a token exists) --------------------------
    ("GET", "/announcement"): "public admin announcement shown on the login screen",
    ("GET", "/push/config"): "tells a client which push routes the deployment supports, before sign-in",
    ("GET", "/push/vapid-public-key"): "Web Push VAPID public key; public key material by design",
}


# ---------------------------------------------------------------------------
# Routes that authenticate *inside* the handler (no FastAPI dependency to reflect). Each probe
# sends an unauthenticated request that reaches the inline guard, and asserts the denial code.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InlineProbe:
    method: str
    path: str
    expected: frozenset[int]
    headers: dict[str, str] = field(default_factory=dict)
    json_body: Any = None
    params: dict[str, str] | None = None
    note: str = ""


INLINE_GUARD_PROBES: tuple[InlineProbe, ...] = (
    InlineProbe(
        method="POST",
        path="/mcp",
        expected=frozenset({401}),
        json_body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        note="MCP transport: Bearer aamcp_ grant required, answered inline with a 401 + WWW-Authenticate",
    ),
    InlineProbe(
        method="POST",
        path="/devices/router-token",
        expected=frozenset({401}),
        json_body={"device_id": "dev_000000000000000000000000", "device_secret": "x" * 32},
        note="device credential pair is verified inside the handler, not by a FastAPI dependency",
    ),
    InlineProbe(
        method="GET",
        path="/internal/previews/check",
        expected=frozenset({403}),
        note="frps gateway access check; X-AA-Frps-Secret shared secret, fail-closed when unconfigured",
    ),
    InlineProbe(
        method="GET",
        path="/internal/previews/tls-ask",
        expected=frozenset({403}),
        params={"domain": "nope.invalid", "secret": "wrong"},
        note="Caddy on-demand TLS gate; shared secret compared with hmac.compare_digest",
    ),
    InlineProbe(
        method="POST",
        path="/internal/previews/verify-code",
        expected=frozenset({403}),
        json_body={"code": "0" * 32, "subdomain": "nope"},
        note="preview auth-code exchange; X-AA-Frps-Secret shared secret",
    ),
    InlineProbe(
        method="POST",
        path="/internal/frps/handler",
        expected=frozenset({403}),
        json_body={"op": "Login"},
        note="frps plugin callback via header secret",
    ),
    InlineProbe(
        method="POST",
        path="/internal/frps/handler/{plugin_secret}",
        expected=frozenset({403}),
        json_body={"op": "Login"},
        note="frps plugin callback via path secret (frps 0.61 cannot send plugin headers)",
    ),
    InlineProbe(
        method="GET",
        path="/__aa/auth",
        expected=frozenset({403}),
        params={"code": "0123456789abcdef"},
        note="reverse-proxy preview cookie exchange; X-AA-Frps-Secret shared secret",
    ),
)

_INLINE_PROBE_KEYS = frozenset((probe.method, probe.path) for probe in INLINE_GUARD_PROBES)


# ---------------------------------------------------------------------------
# Reflection helpers
# ---------------------------------------------------------------------------


#: Sample value per path parameter. Only needs to be *routable*: every route that is not public
#: rejects the caller before it ever resolves the identifier.
PATH_PARAM_SAMPLES = {
    "device_id": "dev_000000000000000000000000",
    "file_id": "drv_000000000000000000000000",
    "folder_id": "dfd_000000000000000000000000",
    "conversation_id": "conv_probe_1",
    "preview_id": "prv_000000000000000000000000",
    "user_id": "usr_000000000000000000000000",
    "provider_id": "prov_probe_1",
    "grant_id": "mcpg_000000000000000000000000",
    "invite_id": "dsi_000000000000000000000000",
    "share_id": "dsh_000000000000000000000000",
    "token": "aashi_probe_token_0000000000",
    "plugin_secret": "wrong-plugin-secret",
    "rest": "x",
}


@dataclass(frozen=True)
class Route:
    path: str
    methods: tuple[str, ...]
    endpoint: str
    module: str
    dependencies: frozenset[str]

    @property
    def concrete_path(self) -> str:
        def _sub(match: re.Match[str]) -> str:
            name = match.group(1)
            # Unknown parameter names are fine: the caller is denied before routing resolves
            # the value. A pattern mismatch would surface as 422/404 and fail the probe, which
            # keeps the test fail-closed for endpoints we have not seen yet.
            return PATH_PARAM_SAMPLES.get(name, f"probe_{name}_0001")

        return re.sub(r"\{([^}:]+)(?::[^}]*)?\}", _sub, self.path)


def _dependency_names(dependant: Any) -> frozenset[str]:
    """Flatten the whole dependency tree of a route (recursively through sub-dependencies)."""
    names: set[str] = set()
    seen: set[int] = set()

    def walk(current: Any) -> None:
        for sub in current.dependencies:
            key = id(sub)
            if key in seen:
                continue
            seen.add(key)
            call = getattr(sub, "call", None)
            if call is not None:
                names.add(getattr(call, "__name__", repr(call)))
            walk(sub)

    walk(dependant)
    return frozenset(names)


def _iter_routes(app: Any) -> Iterator[Route]:
    """Yield every routable method of the application, flattening included routers."""
    from fastapi.routing import APIRoute  # local import keeps module import cheap

    try:  # FastAPI >= 0.168 wraps `include_router` lazily; older versions keep app.routes flat.
        from fastapi.routing import iter_route_contexts
    except ImportError:  # pragma: no cover - compatibility with an older FastAPI
        iter_route_contexts = None

    if iter_route_contexts is not None:
        contexts = list(iter_route_contexts(app.routes))
        entries = [
            (
                ctx.path,
                set(ctx.methods or set()),
                getattr(ctx, "dependant", None),
                getattr(ctx.endpoint, "__name__", str(ctx.endpoint)),
                getattr(ctx.endpoint, "__module__", "?"),
            )
            for ctx in contexts
        ]
    else:  # pragma: no cover - compatibility with an older FastAPI
        entries = [
            (
                route.path,
                set(route.methods or set()),
                route.dependant,
                route.endpoint.__name__,
                route.endpoint.__module__,
            )
            for route in app.routes
            if isinstance(route, APIRoute)
        ]

    for path, methods, dependant, endpoint, module in entries:
        routable = sorted(methods - {"HEAD", "OPTIONS"})
        if not path or not routable:
            continue
        dependencies = _dependency_names(dependant) if dependant is not None else frozenset()
        for method in routable:
            yield Route(
                path=path,
                methods=(method,),
                endpoint=endpoint,
                module=module,
                dependencies=dependencies,
            )


def _routes(app: Any) -> list[Route]:
    return list(_iter_routes(app))


# ---------------------------------------------------------------------------
# In-process probes
# ---------------------------------------------------------------------------


async def _call(
    client: httpx.AsyncClient,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    params: dict[str, str] | None = None,
) -> int:
    response = await client.request(method, path, headers=headers, json=json_body, params=params)
    return response.status_code


def _denied(status: int) -> bool:
    return status in (401, 403)


# ---------------------------------------------------------------------------
# Identity fixtures (real tokens, minted through the product's own flows)
# ---------------------------------------------------------------------------


async def _register(client: httpx.AsyncClient, email: str) -> dict[str, Any]:
    response = await client.post(
        "/auth/register",
        json={
            "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
            "email": email,
            "password": "password-1234",
            "display_name": email.split("@")[0],
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _device_tier_token(client: httpx.AsyncClient, full_user_headers: dict[str, str]) -> str:
    """Mint a real ``device``-tier access token via the RFC 8628 device flow."""
    started = await client.post("/auth/device/start", json={"access_level": "device"})
    assert started.status_code == 200, started.text
    flow = started.json()
    claimed = await client.post(
        "/auth/device/claim", json={"user_code": flow["user_code"]}, headers=full_user_headers
    )
    assert claimed.status_code == 200, claimed.text
    polled = await client.post("/auth/device/poll", json={"device_code": flow["device_code"]})
    assert polled.status_code == 200, polled.text
    token = polled.json()["access_token"]
    assert polled.json()["access_level"] == "device"
    return token


async def _mcp_grant_token(client: httpx.AsyncClient, user_headers: dict[str, str]) -> str:
    """Mint a real ``aamcp_`` grant token through dynamic registration + PKCE + exchange."""
    redirect_uri = "https://aa.example.test/cb"
    registered = await client.post(
        "/oauth/register",
        json={"client_name": "authz-coverage-probe", "redirect_uris": [redirect_uri]},
    )
    assert registered.status_code == 201, registered.text
    client_id = registered.json()["client_id"]
    verifier = "coverage-" + "v" * 40
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    approved = await client.post(
        "/oauth/authorize",
        json={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scopes": ["devices:read"],
            "all_devices": True,
        },
        headers=user_headers,
    )
    assert approved.status_code == 200, approved.text
    exchanged = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": approved.json()["code"],
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert exchanged.status_code == 200, exchanged.text
    token = exchanged.json()["access_token"]
    assert token.startswith("aamcp_"), token[:12]
    return token


# ---------------------------------------------------------------------------
# 1. Structural coverage: no route escapes the three-way classification
# ---------------------------------------------------------------------------


def test_every_route_requires_authentication_or_is_declared_public(app) -> None:
    """Every reflected route is public-by-declaration, inline-guarded, or has an auth dependency."""
    offenders: list[str] = []
    for route in _routes(app):
        key = (route.methods[0], route.path)
        if key in PUBLIC_ROUTES or key in _INLINE_PROBE_KEYS:
            continue
        if route.dependencies & AUTH_DEPENDENCIES:
            continue
        offenders.append(
            f"{key[0]:6s} {key[1]:52s} ({route.module}.{route.endpoint}) "
            f"deps={sorted(route.dependencies)}"
        )

    assert not offenders, (
        "These routes neither declare a public reason nor depend on an authentication "
        "dependency. Add a `Depends(...)` guard, or (only if it is truly public) add an entry "
        "to PUBLIC_ROUTES with a reason:\n  " + "\n  ".join(offenders)
    )


def test_public_whitelist_has_no_stale_entries(app) -> None:
    """The public whitelists may not drift: every declared entry must exist in the app."""
    routes = {(route.methods[0], route.path) for route in _routes(app)}
    stale_public = sorted(set(PUBLIC_ROUTES) - routes)
    stale_inline = sorted(_INLINE_PROBE_KEYS - routes)

    assert not stale_public, f"PUBLIC_ROUTES lists routes that no longer exist: {stale_public}"
    assert not stale_inline, f"INLINE_GUARD_PROBES lists routes that no longer exist: {stale_inline}"


def test_public_and_guarded_sets_do_not_overlap() -> None:
    overlap = sorted(set(PUBLIC_ROUTES) & _INLINE_PROBE_KEYS)
    assert not overlap, f"a route cannot be both public and inline-guarded: {overlap}"


def test_every_public_route_documents_a_reason() -> None:
    undocumented = sorted(key for key, reason in PUBLIC_ROUTES.items() if not reason.strip())
    assert not undocumented, f"public routes need a written reason: {undocumented}"


# ---------------------------------------------------------------------------
# 2. Empirical coverage: anonymous callers are denied everywhere else
# ---------------------------------------------------------------------------


async def test_anonymous_callers_are_denied_outside_the_public_whitelist(app, http_client) -> None:
    """Fail-closed proof: an unauthenticated request to any non-public route is 401/403."""
    reachable: list[str] = []
    checked = 0
    for route in _routes(app):
        key = (route.methods[0], route.path)
        if key in PUBLIC_ROUTES or key in _INLINE_PROBE_KEYS:
            continue
        checked += 1
        status = await _call(http_client, key[0], route.concrete_path)
        if not _denied(status):
            reachable.append(f"{key[0]:6s} {key[1]:52s} -> {status}")

    assert checked > 50, f"reflection found suspiciously few guarded routes ({checked})"
    assert not reachable, (
        "Anonymous requests reached routes that are not on the public whitelist (potential P0):\n  "
        + "\n  ".join(reachable)
    )


async def test_public_routes_are_still_reachable_without_a_token(app, http_client) -> None:
    """The inverse invariant: a declared-public route must not demand an identity."""
    blocked: list[str] = []
    for route in _routes(app):
        key = (route.methods[0], route.path)
        if key not in PUBLIC_ROUTES:
            continue
        status = await _call(http_client, key[0], route.concrete_path)
        if _denied(status):
            blocked.append(f"{key[0]:6s} {key[1]:52s} -> {status}")

    assert not blocked, (
        "PUBLIC_ROUTES claims these are unauthenticated, but anonymous requests are denied — "
        "fix the whitelist (or the guard):\n  " + "\n  ".join(blocked)
    )


async def test_inline_guarded_routes_reject_unauthenticated_callers(http_client) -> None:
    """Handlers that authenticate themselves must still deny a caller without the secret."""
    failures: list[str] = []
    for probe in INLINE_GUARD_PROBES:
        status = await _call(
            http_client,
            probe.method,
            probe.path,
            headers=probe.headers or None,
            json_body=probe.json_body,
            params=probe.params,
        )
        if status not in probe.expected:
            failures.append(
                f"{probe.method:6s} {probe.path:52s} -> {status} (expected {sorted(probe.expected)}; {probe.note})"
            )

    assert not failures, "inline guards did not deny an unauthenticated caller:\n  " + "\n  ".join(failures)


async def test_inline_guards_fail_closed_when_secrets_are_unconfigured(
    settings, db_engine, redis_client
) -> None:
    """A deployment that forgot the internal shared secrets must not expose `/internal/*`."""
    import dataclasses

    from aa_control.app import create_app

    unconfigured = dataclasses.replace(
        settings,
        previews=dataclasses.replace(
            settings.previews,
            frp_plugin_secret=None,
            tls_ask_secret=None,
        ),
    )
    app = create_app(
        settings=unconfigured,
        # Reuse the test fixtures so this check does not open an orphan connection pool.
        engine=db_engine,
        redis_client=redis_client,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_preview_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.v3.example.test"
    ) as client:
        for probe in INLINE_GUARD_PROBES:
            if not probe.path.startswith(("/internal/", "/__aa/auth")):
                continue
            status = await _call(
                client,
                probe.method,
                probe.path,
                json_body=probe.json_body,
                params=probe.params,
            )
            assert status == 403, (
                f"{probe.method} {probe.path} answered {status} with no shared secret configured; "
                "it must fail closed with 403"
            )


async def test_invalid_tokens_are_denied_outside_the_public_whitelist(app, http_client) -> None:
    """A syntactically valid but unverifiable Bearer token must never unlock a guarded route."""
    headers = {"Authorization": "Bearer garbage.token.value"}
    reachable: list[str] = []
    for route in _routes(app):
        key = (route.methods[0], route.path)
        if key in PUBLIC_ROUTES or key in _INLINE_PROBE_KEYS:
            continue
        status = await _call(http_client, key[0], route.concrete_path, headers=headers)
        if not _denied(status):
            reachable.append(f"{key[0]:6s} {key[1]:52s} -> {status}")

    assert not reachable, (
        "An invalid Bearer token reached guarded routes:\n  " + "\n  ".join(reachable)
    )


# ---------------------------------------------------------------------------
# 3. Privilege tiers: administrator / full-session / MCP-token boundaries
# ---------------------------------------------------------------------------


async def test_admin_routes_reject_authenticated_members(app, http_client) -> None:
    """Routes depending on `require_admin_user` must answer 403 (not 200) for a plain member."""
    await _register(http_client, "coverage-admin@example.test")  # first account becomes admin
    member = await _register(http_client, "coverage-member@example.test")
    assert member["user"]["role"] != "admin"
    member_headers = {"Authorization": f"Bearer {member['access_token']}"}

    admin_routes = [
        route for route in _routes(app) if route.dependencies & ADMIN_DEPENDENCIES
    ]
    assert admin_routes, "reflection found no administrator routes — the guard would be vacuous"

    failures: list[str] = []
    for route in admin_routes:
        status = await _call(
            http_client, route.methods[0], route.concrete_path, headers=member_headers
        )
        if status != 403:
            failures.append(f"{route.methods[0]:6s} {route.path:52s} -> {status} (expected 403)")

    assert not failures, (
        "Member sessions were not rejected with 403 by administrator routes:\n  "
        + "\n  ".join(failures)
    )


async def test_full_session_routes_reject_device_tier_tokens(app, http_client) -> None:
    """Routes needing a `full` session must reject a `device`-tier token with 403."""
    admin = await _register(http_client, "coverage-tier-admin@example.test")
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}
    device_token = await _device_tier_token(http_client, admin_headers)
    device_headers = {"Authorization": f"Bearer {device_token}"}

    full_session_routes = [
        route for route in _routes(app) if route.dependencies & FULL_SESSION_DEPENDENCIES
    ]
    assert full_session_routes, "reflection found no full-session routes"

    failures: list[str] = []
    for route in full_session_routes:
        status = await _call(
            http_client, route.methods[0], route.concrete_path, headers=device_headers
        )
        if status != 403:
            failures.append(f"{route.methods[0]:6s} {route.path:52s} -> {status} (expected 403)")

    assert not failures, (
        "`device`-tier tokens were not rejected by full-session routes:\n  " + "\n  ".join(failures)
    )


async def test_user_plane_routes_reject_mcp_grant_tokens(app, http_client) -> None:
    """A genuine `aamcp_` grant token must be refused by every user-plane route."""
    user = await _register(http_client, "coverage-mcp-user@example.test")
    user_headers = {"Authorization": f"Bearer {user['access_token']}"}
    mcp_token = await _mcp_grant_token(http_client, user_headers)
    mcp_headers = {"Authorization": f"Bearer {mcp_token}"}

    user_plane_routes = [
        route
        for route in _routes(app)
        if route.dependencies & (AUTH_DEPENDENCIES - {"current_drive_caller"})
    ]
    assert user_plane_routes, "reflection found no user-plane routes"

    failures: list[str] = []
    for route in user_plane_routes:
        status = await _call(http_client, route.methods[0], route.concrete_path, headers=mcp_headers)
        if status != 403:
            failures.append(f"{route.methods[0]:6s} {route.path:52s} -> {status} (expected 403)")

    assert not failures, (
        "MCP grant tokens were not rejected with 403 by user-plane routes:\n  " + "\n  ".join(failures)
    )


async def test_drive_routes_reject_mcp_grant_tokens(app, http_client) -> None:
    """Cloud Drive keeps its own dependency, but must also refuse `aamcp_` tokens."""
    user = await _register(http_client, "coverage-mcp-drive@example.test")
    user_headers = {"Authorization": f"Bearer {user['access_token']}"}
    mcp_token = await _mcp_grant_token(http_client, user_headers)
    mcp_headers = {"Authorization": f"Bearer {mcp_token}"}

    drive_routes = [route for route in _routes(app) if "current_drive_caller" in route.dependencies]
    assert drive_routes, "reflection found no drive routes"

    failures: list[str] = []
    for route in drive_routes:
        status = await _call(http_client, route.methods[0], route.concrete_path, headers=mcp_headers)
        if status != 403:
            failures.append(f"{route.methods[0]:6s} {route.path:52s} -> {status} (expected 403)")

    assert not failures, (
        "MCP grant tokens were not rejected with 403 by Cloud Drive routes:\n  "
        + "\n  ".join(failures)
    )
