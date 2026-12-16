# Agents Anywhere v3 Control Plane (`server-v3`)

Lightweight, privacy-preserving control plane for Agents Anywhere v3. Hosts HTTP auth/device/drive/assistant/MCP/preview/admin APIs on FastAPI and the MeshCall v0.5 `aa.v3.Control` RPC service.

## Implemented Capabilities

- **Auth & Unified RFC 8628 Device Flow** (`/auth/*`): Supports `local` (PBKDF2 password + first-admin bootstrap) and `oidc` (JWKS + periodic upstream status/entitlements re-check). The first-admin bootstrap only runs when `AA_CONTROL_SETUP_TOKEN` is set and the request presents it; without a setup token an empty deployment refuses registration with `403 bootstrap_requires_setup_token`. Unified `/auth/device/{start,preview,claim,poll}` issues two server-signed token tiers:
  - `device`: CLI/automation business access (explicitly forbidden from `/auth/device/claim|preview`, `/mcp/grants*`, `/oauth/authorize`, `/assistant/encryption*`, `/assistant/tokens`, `/admin/*`).
  - `full`: Full user session for Desktop SSO and Web.
  - **Token revocation**: every access token carries a `jti` and the account's `token_version` (`ver`). `POST /auth/logout` accepts the caller's access token via `Authorization: Bearer …` and denies exactly that token in Redis until it expires; `POST /auth/logout-all` (listed as `logout_all_auth_logout_all_post`) bumps `users.token_version`, which invalidates every access token and refresh token of the account. Disabling an account or resetting its password bumps the same counter. If Redis is unreachable the deny-list fails open (the DB-backed version check still applies) and a warning is logged.
  - **Password KDF**: records are `pbkdf2_sha256$<iterations>$<salt>$<digest>`; the legacy 3-field v2 layout (`pbkdf2_sha256$<salt>$<digest>`, 120 000 iterations) still verifies and is transparently upgraded to the current `AA_CONTROL_PASSWORD_ITERATIONS` (default 600 000) on the next successful login. The configured value is bounded to 100 000–4 000 000.
- **Device Lifecycle, Tunnels, Presence & SAS Pairing Relay** (`/devices/*`, `aa.v3.Control`):
  - Client-generated UUID `device_id` (409 conflict retry), mandatory `mode_hint` (`normal` | `encrypted`), mandatory `e2e_public_key_hint` for encrypted devices.
  - Tunnels scoped across all 7 v3 business services (`aap.v1.Agents`, `aap.v1.Sessions`, `aa.v3.Agents`, `aa.v3.Terminals`, `aa.v3.Device`, `aa.v3.Logs`, `aa.v3.Previews`).
  - `pairing_start`, `pairing_reveal`, `pairing_status` relay to `aa.v3.DeviceAdmin` (zero access to private keys or SAS verification codes).
  - Classic-mode Redis digest cache for normal devices only (never PG, never encrypted devices).
- **Port Previews** (`/previews*`, `/internal/frps/handler`, `/internal/previews/*`, `/admin/previews*`): 3-tier policies (global -> entitlements -> per-user admin overrides), `frps` HTTP plugin verification, and host-only `__Host-aa_preview` gateway auth.
- **Admin Console & Analytics** (`/admin/*`, `/announcement`): Real-time KPIs (`/admin/analytics/live`), daily usage trends (`/admin/analytics/trends`), users & fleet device management, metadata-only audit logs, runtime toggles, and site-wide announcements.
- **Cloud Drive, Portable Assistant (Orches), MCP & Push**: Presigned S3/R2 filesystem (`/Transfers` + `/Orches`), whole-conversation sync + KEK/DEK envelope + Tokens Anywhere reuse, OAuth 2.1 PKCE `/mcp` over `aap.v1.Sessions` (normal devices with `allow_mcp` only), and JPush (Android/iOS), APNs, & Web Push (VAPID) retry pipeline (`/push/*`).

## Quick Start (Local Development)

```bash
cd server-v3
uv sync --group dev

# Run Alembic migrations against PostgreSQL
AA_CONTROL_DB_URL=postgresql+asyncpg://agents_anywhere:agents_anywhere_dev_password@127.0.0.1:55432/agents_anywhere \
  uv run alembic upgrade head

# Start server
uv run uvicorn aa_control.main:app --host 127.0.0.1 --port 8080 --reload
```

## Self-Hosted Service Endpoints

The control plane ships **no built-in vendor or official hostnames** — every outbound integration must be configured explicitly, and unconfigured capabilities stay disabled instead of falling back to a public site:

- **Tokens Anywhere** (`AA_CONTROL_TOKENS_URL`, or `AA_CONTROL_TOKENS_URLS` for a self-hosted site list, plus `AA_CONTROL_TOKENS_CLIENT_ID`): managed-key reuse and auto-refresh stay off while these are unset. `GET /assistant/tokens` then answers `configured: false` with empty `tokens_url` / `client_id` / `available_sites` and a "not configured" hint, `PUT /assistant/tokens*` fails with `503 tokens_not_configured`, and no refresh/revocation request is ever attempted. Setting a site without `AA_CONTROL_TOKENS_CLIENT_ID` fails at startup.
- **OIDC** (`AA_CONTROL_OIDC_ISSUER`, `AA_CONTROL_OIDC_CLIENT_ID`, …): required when `AA_CONTROL_AUTH_MODE=oidc`; there is no default issuer or account host.
- **MeshCall Router** (`AA_CONTROL_ROUTER_URL`, or `AA_CONTROL_ROUTERS_JSON`): `wss://` is accepted for any host. A cleartext `ws://` (or `http://`) URL is only accepted when the host is loopback, on a private network, under a private-use name (`.local`, `.internal`, `.lan`, `.svc`, …), or a single-label service name — which keeps the shipped Compose default `ws://router:8765` working while refusing to send Router credentials to a public host in the clear.
- **Push**: APNs (`api.push.apple.com`) and JPush (`api.jpush.cn`) are third-party service endpoints and are only contacted once their credentials are configured.

## Security-Relevant Configuration

`AA_CONTROL_SECRET` is the signing key for access tokens, preview cookies, and the Tokens-envelope
derivation. It is mandatory and must be at least 32 bytes: the built-in development default,
`change-me-…` placeholders from the example env file, and blank values all make startup fail with a
`ValueError`. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AA_CONTROL_SECRET` | — (required) | Token / cookie / envelope signing key, ≥ 32 bytes |
| `AA_CONTROL_SETUP_TOKEN` | unset | Enables the one-time first-admin bootstrap; unset means "no anonymous admin" |
| `AA_CONTROL_REGISTRATION_OPEN` | `false` | Open self-service registration; an admin can also toggle it in the console |
| `AA_CONTROL_DEVICE_SHARING_ENABLED` | `false` | Device sharing (share invites, collaborators, collaborator tunnels). When off, all seven `/devices/{id}/shares*` and `/shares/invites/*` endpoints answer `403 sharing_disabled`, no collaborator tunnel is ever issued, and `GET /auth/config` reports `device_sharing_enabled: false` so clients hide the entry points |
| `AA_CONTROL_MAX_REQUEST_BYTES` | `8388608` (8 MiB) | Requests above this get `413 payload_too_large` without reading the body |
| `AA_CONTROL_MAX_JSON_DEPTH` | `64` | JSON nested deeper gets `400 payload_too_deep` |
| `AA_CONTROL_PUSH_MAX_CLIENTS_PER_USER` | `20` | Push-enabled clients per account; further registrations get `429` |
| `AA_CONTROL_PUSH_MAX_FANOUT` | `50` | Targets notified per event |
| `AA_CONTROL_PUSH_WORKER_CONCURRENCY` | `4` | Concurrent push deliveries (one slow target cannot stall the queue) |
| `AA_CONTROL_WEB_PUSH_ALLOW_PRIVATE_EGRESS` | `false` | Allows Web Push endpoints on private/loopback addresses |
| `AA_CONTROL_WEB_PUSH_EGRESS_ALLOW_HOSTS` | unset | Comma-separated hostnames exempt from the Web Push egress guard |
| `AA_CONTROL_DEVICE_FLOW_REQUIRE_CLAIM_BINDING` | `false` | Refuse device-flow claims whose flow carries no initiator binding |

The default posture is **one owner managing their own devices**. Two switches enforce it, and both
are safe by default:

- **Device sharing is off** (`AA_CONTROL_DEVICE_SHARING_ENABLED=false`). Every sharing endpoint
  (`GET /devices/{device_id}/shares`, `POST /devices/{device_id}/shares/invites`,
  `DELETE /devices/{device_id}/shares/invites/{invite_id}`, `DELETE /devices/{device_id}/shares/me`,
  `DELETE /devices/{device_id}/shares/{share_id}`, `GET /shares/invites/{token}`,
  `POST /shares/invites/{token}/accept`) answers `403` with `code="sharing_disabled"` before any
  share logic runs, and tunnel admission refuses to mint a collaborator tunnel even when a
  historical `device_shares` row is still in the database. Turning the flag on restores the
  feature unchanged — the code is shipped, just unreachable. `GET /auth/config` exposes
  `device_sharing_enabled` (additive field) so Web, Desktop and mobile clients can hide sharing UI.
- **Registration is closed** (`AA_CONTROL_REGISTRATION_OPEN=false`), which now also covers OIDC:
  a verified token whose `(issuer, subject)` has no local account gets `403
  registration_closed` instead of JIT-provisioning a shadow account. Accounts that already exist
  keep signing in and keep syncing role/email/entitlements. `POST /admin/users` stays available
  for an operator to create an emergency account by hand.

Web Push endpoints are attacker-supplied (the browser chooses them), so they are validated as SSRF
targets at registration and again right before each delivery: only public HTTPS hosts are accepted,
and loopback, RFC 1918, CGNAT, link-local/cloud-metadata (`169.254.0.0/16`), `0.0.0.0/8`, IPv6 ULA,
and single-label hostnames are refused — including decimal/hex/octal IP spellings and trailing-dot
forms. A self-hosted push gateway on a private address requires one of the two opt-outs above.

## Verification & Contract Export

```bash
cd server-v3
uv run ruff check aa_control migrations scripts tests
MESHCALL_STRICT=1 uv run python scripts/export_contracts.py --check
MESHCALL_STRICT=1 uv run pytest -q
```

## Notes

- Never commit `uv.lock`.
- Encrypted device content is never cached in Redis or persisted in PostgreSQL.
- Docker Compose deployment templates live in [docker/v3/compose.yml](../docker/v3/compose.yml).
- Architecture specification: [docs/v3/next-architecture-proposal.md](../docs/v3/next-architecture-proposal.md).
