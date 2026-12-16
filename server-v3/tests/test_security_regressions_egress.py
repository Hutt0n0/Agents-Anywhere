"""Regression tests for the server-v3 SSRF, DoS and push fan-out fixes (P1-6, P1-7, P1-8, P2-9).

The SSRF cases below are the exact bypass spellings that used to be accepted by
``validate_web_push_subscription`` and POSTed verbatim by the push worker.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from aa_control.core.config import WebPushConfig
from aa_control.core.egress import (
    EgressBlockedError,
    parse_host_literal,
    validate_egress_target,
    validate_host,
)
from aa_control.core.push import validate_web_push_subscription
from aa_control.infra.push import (
    PushDeliveryEnvelope,
    PushPermanentError,
    PushRetryWorker,
    WebPushSender,
)

# A structurally valid P-256 key pair + auth secret so the *only* rejection reason is the destination.
P256DH = "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM"
AUTH = "tBHItJI5svbpez7KI4CCXg"


# ---------------------------------------------------------------------------
# P1-6 — Web Push endpoint SSRF guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "endpoint",
    [
        # Loopback in every spelling an attacker can write
        "https://127.0.0.1:55432/push",
        "https://127.0.0.1/",
        "https://2130706433/",  # decimal 127.0.0.1
        "https://0x7f000001/",  # hex 127.0.0.1
        "https://0177.0.0.1/",  # octal 127.0.0.1
        "https://127.1/",  # shortened form
        "https://[::1]/",  # IPv6 loopback
        "https://[::ffff:127.0.0.1]/",  # IPv4-mapped IPv6
        "https://localhost/",
        "https://LOCALHOST./",
        "https://foo.localhost/",
        # Cloud metadata / link-local
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.0.1/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://metadata/",
        "https://kubernetes.default.svc/api",
        # RFC 1918 / CGNAT / reserved / unspecified
        "https://10.0.0.5/",
        "https://172.16.5.5/",
        "https://192.168.1.10/",
        "https://100.64.0.1/",
        "https://0.0.0.0/",
        "https://[fc00::1]/",  # IPv6 ULA
        "https://[fd12:3456::1]/",
        "https://[fe80::1]/",  # link-local
        # Single-label names can only resolve through private search domains
        "https://redis/",
        "https://intranet/",
        "https://push-gw/",
        # Internal-only suffixes
        "https://push.corp.internal/",
        "https://printer.local/",
    ],
)
def test_web_push_registration_rejects_internal_destinations(endpoint: str) -> None:
    """Every one of these used to be stored and POSTed to by the server process."""
    with pytest.raises(ValueError, match="not an allowed destination"):
        validate_web_push_subscription(endpoint=endpoint, p256dh=P256DH, auth=AUTH)


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://fcm.googleapis.com/fcm/send/abc",
        "https://updates.push.services.mozilla.com/wpush/v2/abc",
        "https://web.push.apple.com/QGxhbWU",
        "https://push.example.test/sub/1",
        "https://1.1.1.1/push",  # a literal public IP is fine
        "https://[2606:4700:4700::1111]/push",  # public IPv6
    ],
)
def test_web_push_registration_accepts_public_https_destinations(endpoint: str) -> None:
    sub = validate_web_push_subscription(endpoint=endpoint, p256dh=P256DH, auth=AUTH)
    assert sub.endpoint == endpoint


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("127.1", "127.0.0.1"),
        ("127.0.1", "127.0.0.1"),
        ("::ffff:127.0.0.1", "::ffff:127.0.0.1"),
    ],
)
def test_host_literal_parsing_normalizes_bypass_spellings(raw: str, expected: str) -> None:
    parsed = parse_host_literal(raw)
    assert parsed is not None, raw
    assert str(parsed) == expected


def test_trailing_dot_and_case_do_not_bypass_the_guard() -> None:
    for host in ("METADATA.GOOGLE.INTERNAL.", "metadata.Google.Internal", "metadata.google.internal."):
        with pytest.raises(EgressBlockedError):
            validate_host(host)


def test_operator_allowlist_and_private_opt_out_are_explicit() -> None:
    # Default: closed.
    with pytest.raises(EgressBlockedError):
        validate_egress_target("https://push.corp.internal/x")
    # Named host exception.
    assert validate_egress_target("https://push.corp.internal/x", allowed_hosts=("push.corp.internal",)) == (
        "push.corp.internal"
    )
    # Explicit global opt-out for a self-hosted push gateway.
    assert validate_egress_target("https://192.168.1.10/push", allow_private=True) == "192.168.1.10"
    # Even with the opt-out, non-HTTPS stays rejected.
    with pytest.raises(EgressBlockedError):
        validate_egress_target("http://192.168.1.10/push", allow_private=True)


async def test_sender_refuses_to_post_to_a_blocked_destination() -> None:
    """Second line of defence: the send path re-checks the stored endpoint."""

    class _BoomClient:
        def __init__(self) -> None:
            self.requests: list[str] = []

        async def post(self, url: str, **kwargs: Any) -> Any:
            self.requests.append(url)
            raise AssertionError("the push worker must never open a socket to this endpoint")

    pem, public_key = _vapid_keypair()
    cfg = WebPushConfig(
        vapid_private_key=pem,
        vapid_subject="mailto:ops@example.test",
        vapid_public_key=public_key,
    )
    client = _BoomClient()
    sender = WebPushSender(cfg, http_client=client)  # type: ignore[arg-type]

    envelope = _web_envelope("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(PushPermanentError, match="blocked destination"):
        await sender.send(envelope)
    assert client.requests == []


async def test_sender_rejects_a_hostname_that_resolves_to_a_private_address() -> None:
    """DNS rebinding: the name looked public at registration and now points inside."""

    class _BoomClient:
        async def post(self, url: str, **kwargs: Any) -> Any:
            raise AssertionError("must not send after a rebinding answer")

    pem, public_key = _vapid_keypair()

    async def rebinding_resolver(host: str) -> tuple[str, ...]:
        return ("127.0.0.1",)

    sender = WebPushSender(
        WebPushConfig(
            vapid_private_key=pem,
            vapid_subject="mailto:ops@example.test",
            vapid_public_key=public_key,
        ),
        http_client=_BoomClient(),  # type: ignore[arg-type]
        resolver=rebinding_resolver,
    )
    envelope = _web_envelope("https://rebind.example.test/push")
    with pytest.raises(PushPermanentError, match="resolves to a blocked address"):
        await sender.send(envelope)


# ---------------------------------------------------------------------------
# P1-7 — request body size limit
# ---------------------------------------------------------------------------


async def test_declared_oversized_body_is_rejected_without_being_read(
    settings: Any,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
    push_provider: Any,
) -> None:
    """An advertised Content-Length over the limit is answered from the header alone."""
    import dataclasses

    from aa_control.app import create_app

    scoped = create_app(
        settings=dataclasses.replace(settings, max_request_bytes=1024),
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
        response = await client.post(
            "/auth/login",
            content=b"x" * 4096,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 413
    assert response.json()["code"] == "payload_too_large"


async def test_streamed_oversized_body_is_rejected(
    settings: Any,
    db_engine: Any,
    redis_client: Any,
    router_pool: Any,
    push_provider: Any,
) -> None:
    """A chunked body without Content-Length must be counted while it streams."""

    body = {"email": "x" * 5000, "password": "password-1234"}

    async def chunks() -> Any:
        yield json.dumps(body).encode("utf-8")

    import dataclasses

    from aa_control.app import create_app

    scoped = create_app(
        settings=dataclasses.replace(settings, max_request_bytes=1024),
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
        response = await client.post(
            "/auth/login",
            content=chunks(),
            headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked"},
        )
    assert response.status_code == 413
    assert response.json()["code"] == "payload_too_large"


async def test_a_body_within_the_limit_is_untouched(http_client: httpx.AsyncClient) -> None:
    response = await http_client.post(
        "/auth/login", json={"email": "small@example.test", "password": "password-1234"}
    )
    assert response.status_code == 401  # reached the login handler, not the body guard


# ---------------------------------------------------------------------------
# P2-9 — deeply nested JSON is a client error, not a 500
# ---------------------------------------------------------------------------


async def test_deeply_nested_json_returns_400(app: Any) -> None:
    depth = 20_000
    payload = (
        '{"email":"deep@example.test","password":"password-1234","display_name":'
        + "[" * depth
        + "]" * depth
        + "}"
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
        response = await client.post(
            "/auth/login",
            content=payload.encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
    assert response.status_code == 400
    assert response.json()["code"] == "payload_too_deep"


# ---------------------------------------------------------------------------
# P1-8 — push fan-out is bounded
# ---------------------------------------------------------------------------


async def test_push_client_registration_is_capped_per_account(app: Any, db_engine: Any) -> None:
    from aa_control.core.errors import RateLimitError
    from aa_control.infra.db.repositories import ControlRepository
    from aa_control.services.push_service import PushService

    repo = ControlRepository(db_engine)
    user = await repo.create_user(
        email="fanout@example.test", password_hash="", display_name="Fan", role="member"
    )
    for index in range(3):
        await repo.upsert_client(
            client_id=f"existing-client-{index}",
            user_id=user.id,
            platform="web",
            push_token=f"token-{index}",
            update_push_token=True,
        )

    service = PushService(
        repo=repo,
        redis_store=RedisStoreStub(),
        max_clients_per_user=3,
        max_fanout_per_notification=100,
    )
    from aa_control.core.models import PutMobilePushTokenRequest

    with pytest.raises(RateLimitError) as excinfo:
        await service.register_mobile_push_token(
            user_id=user.id,
            req=PutMobilePushTokenRequest(client_id="brand-new-client", platform="ios", push_token="tok-new"),
        )
    assert excinfo.value.code == "push_client_limit_reached"

    # Re-registering an existing client does not consume a new slot.
    await service.register_mobile_push_token(
        user_id=user.id,
        req=PutMobilePushTokenRequest(client_id="existing-client-0", platform="ios", push_token="tok-refresh"),
    )


async def test_push_fanout_stops_at_the_configured_cap(app: Any, db_engine: Any) -> None:
    from aa_control.core.models import PushNotificationRequest
    from aa_control.infra.db.repositories import ControlRepository
    from aa_control.services.push_service import PushService

    repo = ControlRepository(db_engine)
    user = await repo.create_user(
        email="fanout2@example.test", password_hash="", display_name="Fan", role="member"
    )
    device = await repo.create_device(
        user_id=user.id,
        name="Box",
        platform="linux",
        connector_version="3.0.0",
        mode_hint="normal",
        e2e_public_key_hint=None,
        secret_hash="h",
        device_id="fanout-device-1",
    )
    for index in range(6):
        await repo.upsert_client(
            client_id=f"cap-client-{index}",
            user_id=user.id,
            platform="android",
            push_token=f"cap-token-{index}",
            update_push_token=True,
        )

    redis_store = RedisStoreStub()
    service = PushService(
        repo=repo,
        redis_store=redis_store,
        max_clients_per_user=20,
        max_fanout_per_notification=2,
    )
    ack = await service.notify_from_device(
        authenticated_device_id=device.id,
        req=PushNotificationRequest(device_id=device.id, event_type="activity", title="hi"),
    )
    assert ack.queued == 2
    assert len(redis_store.enqueued) == 2


async def test_push_worker_delivers_a_batch_concurrently_within_the_bound() -> None:
    class _SlowProvider:
        def __init__(self) -> None:
            self.in_flight = 0
            self.peak = 0
            self.sent: list[str] = []

        async def send(self, envelope: PushDeliveryEnvelope) -> None:
            self.in_flight += 1
            self.peak = max(self.peak, self.in_flight)
            try:
                import asyncio

                await asyncio.sleep(0.01)
                self.sent.append(envelope.job_id)
            finally:
                self.in_flight -= 1

    jobs = [_job(f"job-{index}") for index in range(8)]
    redis_store = QueueStub(jobs)
    worker = PushRetryWorker(redis_store, _SlowProvider(), max_concurrency=4)  # type: ignore[arg-type]

    processed = await worker.process_batch(promote_due=False, max_jobs=8)
    assert processed == 8
    assert worker._provider.sent != []  # type: ignore[attr-defined]
    assert worker._provider.peak <= 4  # type: ignore[attr-defined]
    assert worker._provider.peak > 1  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class RedisStoreStub:
    """Minimal stand-in for the parts of RedisControlStore PushService touches."""

    def __init__(self) -> None:
        self.enqueued: list[dict[str, Any]] = []

    async def enqueue_push_job(self, job: dict[str, Any]) -> None:
        self.enqueued.append(job)

    async def list_live_activities(self, **kwargs: Any) -> list[dict[str, Any]]:
        return []

    async def claim_push_dedup(self, key: str, *, ttl_seconds: int) -> bool:
        return True

    async def get_presence(self, device_id: str) -> None:
        return None


class QueueStub:
    def __init__(self, jobs: list[dict[str, Any]]) -> None:
        self._jobs = list(jobs)

    async def pop_push_job(self, timeout: float = 0.0) -> dict[str, Any] | None:
        return self._jobs.pop(0) if self._jobs else None

    async def promote_due_push_retries(self, *, now_unix: float) -> None:
        return None

    async def record_dead_push_job(self, job: dict[str, Any]) -> None:
        return None

    async def schedule_push_retry(self, job: dict[str, Any], *, deliver_at_unix: float) -> None:
        return None


def _job(job_id: str) -> dict[str, Any]:
    return {
        "job_id": job_id,
        "client_id": "client-1",
        "platform": "android",
        "push_token": "token",
        "device_id": "device-abc-123",
        "event_type": "activity",
        "encrypted_device": False,
        "title": "t",
        "body": "b",
        "session_id": None,
        "attempt": 0,
        "created_at": "2026-01-01T00:00:00Z",
    }


def _web_envelope(endpoint: str) -> PushDeliveryEnvelope:
    return PushDeliveryEnvelope(
        job_id="job-web",
        client_id="client-1",
        platform="web",
        push_token=json.dumps({"endpoint": endpoint, "keys": {"p256dh": P256DH, "auth": AUTH}}),
        device_id="device-abc-123",
        event_type="activity",
        encrypted_device=False,
        title="t",
        body="b",
        session_id=None,
        attempt=1,
    )


def _vapid_keypair() -> tuple[str, str]:
    """Return (PEM private key, base64url public key) for a throwaway VAPID sender."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from aa_control.core.push import b64url_encode

    private = ec.generate_private_key(ec.SECP256R1())
    pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    raw_priv = b64url_encode(private.private_numbers().private_value.to_bytes(32, "big"))
    from aa_control.infra.push.webpush import derive_vapid_public_key_b64url, load_vapid_private_key

    return pem, derive_vapid_public_key_b64url(load_vapid_private_key(raw_priv))


def _subscription_keys() -> tuple[str, str]:
    """A fresh browser P-256 key + 16-byte auth secret in the wire format."""
    import base64
    import os

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from aa_control.core.push import b64url_encode

    private = ec.generate_private_key(ec.SECP256R1())
    point = private.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return b64url_encode(point), base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode("ascii")
