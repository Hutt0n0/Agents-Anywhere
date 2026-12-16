from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from asyncpg.exceptions import PostgresConnectionError as AsyncpgConnectionError
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from loguru import logger
from redis.asyncio import Redis
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from aa_control.api import admin as admin_api
from aa_control.api import assistant as assistant_api
from aa_control.api import auth as auth_api
from aa_control.api import devices as devices_api
from aa_control.api import drive as drive_api
from aa_control.api import health as health_api
from aa_control.api import mcp as mcp_api
from aa_control.api import previews as previews_api
from aa_control.api import providers as providers_api
from aa_control.api import push as push_api
from aa_control.api import shares as shares_api
from aa_control.core.config import ControlSettings
from aa_control.core.errors import ControlError, DependencyUnavailableError
from aa_control.core.utc import utc_now_iso
from aa_control.infra.db.admin_repository import AdminRepository
from aa_control.infra.db.engine import create_engine
from aa_control.infra.db.errors import database_connection_failure, database_unavailable
from aa_control.infra.db.repositories import ControlRepository
from aa_control.infra.object_store import DriveCleanupWorker, ObjectStorePort, S3ObjectStore
from aa_control.infra.oidc import OidcJwksVerifier, OidcVerifierPort
from aa_control.infra.push import (
    PlatformPushProvider,
    PushProvider,
    PushRetryWorker,
    build_push_provider,
)
from aa_control.infra.redis_store import RedisControlStore
from aa_control.infra.router_pool import MeshCallRouterPool, RouterPoolPort
from aa_control.infra.tokens_client import HttpTokensAnywhereClient, TokensAnywhereClientPort
from aa_control.rpc.control_service import ControlRpcService
from aa_control.services.admin_service import APP_VERSION, AdminService
from aa_control.services.analytics_prewarmer import AnalyticsPrewarmWorker
from aa_control.services.assistant_service import AssistantService
from aa_control.services.auth_service import AuthService
from aa_control.services.device_service import DeviceService
from aa_control.services.drive_service import DriveService
from aa_control.services.fanout_service import FanoutService
from aa_control.services.mcp_service import McpService
from aa_control.services.preview_service import PreviewCleanupWorker, PreviewService
from aa_control.services.push_service import PushService
from aa_control.services.share_service import ShareService
from aa_control.services.tunnel_service import TunnelService


class RequestBodyLimitMiddleware:
    """Reject oversized or over-nested request bodies before an endpoint parses them (P1-7, P2-9).

    A declared ``Content-Length`` over the limit is answered before a single body byte is read, so an
    attacker cannot make the server buffer a multi-gigabyte payload. Bodies sent without a length
    (chunked uploads) are counted as they stream in and answered with 413 at the same threshold.

    The response is written by this middleware rather than raised as an exception: FastAPI converts
    any exception escaping the body read into a generic ``400 There was an error parsing the body``,
    which would hide both the 413 status and the machine-readable code.
    """

    def __init__(self, app: Any, *, max_bytes: int, max_json_depth: int = 64) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.max_json_depth = max_json_depth

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":  # websocket / lifespan pass straight through
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers") or []}
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                declared_length = int(declared)
            except (TypeError, ValueError):
                await _send_error(send, 413, "payload_too_large", "invalid Content-Length header")
                return
            if declared_length > self.max_bytes:
                await _send_error(
                    send,
                    413,
                    "payload_too_large",
                    f"request body exceeds the {self.max_bytes} byte limit",
                )
                return

        answered = False

        async def guarded_send(message: Any) -> None:
            # Once the limit has been answered, the application's own (late) response is dropped.
            if answered:
                return
            await send(message)

        received = 0
        is_json = b"json" in headers.get(b"content-type", b"").lower()
        depth = 0
        in_string = False
        escaped = False

        async def limited_receive() -> dict[str, Any]:
            nonlocal answered, received, depth, in_string, escaped
            message = await receive()
            if message.get("type") != "http.request" or answered:
                return message
            body = message.get("body") or b""
            received += len(body)
            if received > self.max_bytes:
                answered = True
                await _send_error(
                    send,
                    413,
                    "payload_too_large",
                    f"request body exceeds the {self.max_bytes} byte limit",
                )
                return {"type": "http.disconnect"}
            if is_json:
                for byte in body:
                    if in_string:
                        if escaped:
                            escaped = False
                        elif byte == 0x5C:  # backslash
                            escaped = True
                        elif byte == 0x22:  # closing quote
                            in_string = False
                        continue
                    if byte == 0x22:  # opening quote
                        in_string = True
                    elif byte in (0x7B, 0x5B):  # { [
                        depth += 1
                        if depth > self.max_json_depth:
                            answered = True
                            await _send_error(
                                send,
                                400,
                                "payload_too_deep",
                                f"request body is nested deeper than {self.max_json_depth} levels",
                            )
                            return {"type": "http.disconnect"}
                    elif byte in (0x7D, 0x5D):  # } ]
                        depth -= 1
            return message

        await self.app(scope, limited_receive, guarded_send)


async def _send_error(send: Any, status: int, code: str, detail: str) -> None:
    body = json.dumps({"code": code, "detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def create_app(
    *,
    settings: ControlSettings | None = None,
    engine: AsyncEngine | None = None,
    redis_client: Redis | None = None,
    router_pool: RouterPoolPort | None = None,
    push_provider: PushProvider | None = None,
    oidc_verifier: OidcVerifierPort | None = None,
    object_store: ObjectStorePort | None = None,
    tokens_client: TokensAnywhereClientPort | None = None,
    start_push_worker: bool = True,
    start_drive_cleanup_worker: bool | None = None,
    start_preview_cleanup_worker: bool | None = None,
    start_oidc_sync_worker: bool = True,
    start_analytics_prewarm_worker: bool | None = None,
) -> FastAPI:
    cfg = settings or ControlSettings.from_env()
    owns_engine = engine is None
    owns_redis = redis_client is None
    owns_router_pool = router_pool is None
    owns_oidc_verifier = False
    owns_object_store = False
    owns_tokens_client = tokens_client is None

    verifier: OidcVerifierPort | None = oidc_verifier
    if cfg.auth_mode == "oidc" and verifier is None:
        assert cfg.oidc_auth is not None
        verifier = OidcJwksVerifier(
            config=cfg.oidc_auth,
            default_entitlements=cfg.default_entitlements,
        )
        owns_oidc_verifier = True

    store: ObjectStorePort | None = object_store
    if store is None and cfg.drive.s3 is not None:
        store = S3ObjectStore(cfg.drive.s3)
        owns_object_store = True

    tc: TokensAnywhereClientPort = tokens_client or HttpTokensAnywhereClient(cfg.assistant.tokens)

    db_engine = engine or create_engine(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
        pool_timeout=cfg.db_pool_timeout_seconds,
        pool_recycle=cfg.db_pool_recycle_seconds,
    )
    if redis_client is not None:
        redis_conn = redis_client
        pubsub_conn: Redis | None = None
    else:
        redis_conn = Redis.from_url(
            cfg.redis_url,
            decode_responses=False,
            max_connections=cfg.redis_max_connections,
            socket_connect_timeout=5.0,
            socket_timeout=5.0,
            socket_keepalive=True,
            health_check_interval=30,
        )
        # Dedicated Pub/Sub connection pool isolated from command traffic so SSE / watch_devices
        # can never exhaust the command pool regardless of active subscriber count.
        pubsub_conn = Redis.from_url(
            cfg.redis_url,
            decode_responses=False,
            max_connections=4,
            socket_connect_timeout=5.0,
            socket_keepalive=True,
            health_check_interval=30,
        )
    redis_store = RedisControlStore(
        redis_conn,
        pubsub_client=pubsub_conn,
        owns_pubsub_client=pubsub_conn is not None,
        presence_ttl_seconds=cfg.presence_ttl_seconds,
        normal_digest_cache_ttl_seconds=cfg.normal_digest_cache_ttl_seconds,
        max_watch_streams_per_user=cfg.max_watch_streams_per_user,
        max_assistant_sse_per_user=cfg.assistant.max_sse_connections_per_user,
    )
    pool: RouterPoolPort = router_pool if router_pool is not None else MeshCallRouterPool(cfg.routers)
    owns_push_provider = push_provider is None
    provider: PushProvider = (
        push_provider
        if push_provider is not None
        else build_push_provider(
            cfg.push,
            web_push_allow_private_egress=cfg.web_push_allow_private_egress,
            web_push_allowed_hosts=cfg.web_push_egress_allow_hosts,
        )
    )

    repo = ControlRepository(db_engine)
    admin_repo = AdminRepository(db_engine)
    auth_service = AuthService(
        settings=cfg,
        repo=repo,
        redis_store=redis_store,
        router_pool=pool,
        oidc_verifier=verifier,
    )
    device_service = DeviceService(repo=repo, redis_store=redis_store, router_pool=pool)
    share_service = ShareService(settings=cfg, repo=repo, redis_store=redis_store, router_pool=pool)
    drive_service = DriveService(
        settings=cfg,
        repo=repo,
        redis_store=redis_store,
        object_store=store,
    )
    assistant_service = AssistantService(
        settings=cfg,
        repo=repo,
        redis_store=redis_store,
        tokens_client=tc,
        drive_service=drive_service,
    )
    tunnel_service = TunnelService(settings=cfg, repo=repo, redis_store=redis_store, router_pool=pool)
    fanout_service = FanoutService(settings=cfg, repo=repo, redis_store=redis_store, router_pool=pool)
    vapid_public_key = (
        provider.web_push_public_key if isinstance(provider, PlatformPushProvider) else None
    )
    ios_push_route = (
        provider.ios_route if isinstance(provider, PlatformPushProvider) else "disabled"
    )
    android_push_route = (
        ("jpush" if provider.jpush_enabled else "disabled")
        if isinstance(provider, PlatformPushProvider)
        else "disabled"
    )
    apns_live_activity_enabled = (
        bool(provider.apns_enabled) if isinstance(provider, PlatformPushProvider) else False
    )
    push_service = PushService(
        repo=repo,
        redis_store=redis_store,
        vapid_public_key=vapid_public_key,
        ios_route=ios_push_route,  # type: ignore[arg-type]
        android_route=android_push_route,  # type: ignore[arg-type]
        apns_live_activity_enabled=apns_live_activity_enabled,
        dedup_window_seconds=cfg.push_dedup_window_seconds,
        max_clients_per_user=cfg.push_max_clients_per_user,
        max_fanout_per_notification=cfg.push_max_fanout_per_notification,
        web_push_allow_private_egress=cfg.web_push_allow_private_egress,
        web_push_egress_allow_hosts=cfg.web_push_egress_allow_hosts,
    )
    mcp_service = McpService(
        settings=cfg,
        repo=repo,
        redis_store=redis_store,
        router_pool=pool,
        fanout_service=fanout_service,
        drive_service=drive_service,
    )
    preview_service = PreviewService(
        settings=cfg,
        repo=repo,
        redis_store=redis_store,
    )
    admin_service = AdminService(
        settings=cfg,
        repo=repo,
        admin_repo=admin_repo,
        redis_store=redis_store,
        router_pool=pool,
    )
    control_rpc = ControlRpcService(
        device_service=device_service,
        tunnel_service=tunnel_service,
        fanout_service=fanout_service,
        push_service=push_service,
    )
    push_worker = PushRetryWorker(
        redis_store=redis_store,
        provider=provider,
        token_store=repo,
        max_attempts=cfg.push_max_attempts,
        base_backoff_seconds=cfg.push_base_backoff_seconds,
        max_concurrency=cfg.push_worker_concurrency,
    )
    push_status = provider.status() if isinstance(provider, PlatformPushProvider) else {"provider": "custom"}
    drive_cleanup_worker = DriveCleanupWorker(
        sweep_fn=drive_service.cleanup_expired,
        interval_seconds=cfg.drive.cleanup_interval_seconds,
        redis_store=redis_store,
    )
    preview_cleanup_worker = PreviewCleanupWorker(
        sweep_fn=preview_service.close_expired_slots,
        interval_seconds=cfg.previews.cleanup_interval_seconds,
        redis_store=redis_store,
    )
    analytics_prewarm_worker = AnalyticsPrewarmWorker(
        admin_service=admin_service,
        redis_store=redis_store,
        config=cfg.analytics,
        drive_enabled=drive_service.enabled,
    )
    run_drive_cleanup = (
        start_drive_cleanup_worker
        if start_drive_cleanup_worker is not None
        else (start_push_worker and store is not None)
    )
    run_preview_cleanup = (
        start_preview_cleanup_worker
        if start_preview_cleanup_worker is not None
        else start_push_worker
    )
    run_oidc_sync = (
        start_oidc_sync_worker
        and cfg.auth_mode == "oidc"
        and cfg.oidc_auth is not None
        and bool(cfg.oidc_auth.status_sync_endpoint)
    )
    run_analytics_prewarm = (
        start_analytics_prewarm_worker
        if start_analytics_prewarm_worker is not None
        else (start_push_worker and cfg.analytics.prewarm_enabled)
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.started_at_monotonic = time.monotonic()
        app.state.started_at_iso = utc_now_iso()
        push_task: asyncio.Task[None] | None = None
        cleanup_task: asyncio.Task[None] | None = None
        preview_cleanup_task: asyncio.Task[None] | None = None
        oidc_sync_task: asyncio.Task[None] | None = None
        analytics_prewarm_task: asyncio.Task[None] | None = None
        try:
            control_rpc.bind_loop(asyncio.get_running_loop())
            if isinstance(store, S3ObjectStore):
                await store.ensure_bucket()
            if isinstance(pool, MeshCallRouterPool):
                await pool.start(control_service=control_rpc)
            if start_push_worker:
                push_task = asyncio.create_task(push_worker.run_forever(), name="aa-control-push-worker")
            if run_drive_cleanup:
                cleanup_task = asyncio.create_task(
                    drive_cleanup_worker.run_forever(),
                    name="aa-control-drive-cleanup-worker",
                )
            if run_preview_cleanup:
                preview_cleanup_task = asyncio.create_task(
                    preview_cleanup_worker.run_forever(),
                    name="aa-control-preview-cleanup-worker",
                )
            if run_oidc_sync:
                oidc_sync_task = asyncio.create_task(
                    auth_service.run_oidc_status_sync_loop(),
                    name="aa-control-oidc-sync-worker",
                )
            if run_analytics_prewarm:
                analytics_prewarm_task = asyncio.create_task(
                    analytics_prewarm_worker.run_forever(),
                    name="aa-control-analytics-prewarm-worker",
                )
            logger.info(
                "aa-control-plane started version={} auth_mode={} routers={} drive={} previews={} push={} analytics_prewarm={}",
                APP_VERSION,
                cfg.auth_mode,
                pool.router_ids,
                drive_service.enabled,
                cfg.previews.enabled,
                push_status,
                run_analytics_prewarm,
            )
            yield
        finally:
            control_rpc.mark_shutting_down()
            for bg_task in (push_task, cleanup_task, preview_cleanup_task, oidc_sync_task, analytics_prewarm_task):
                if bg_task is not None:
                    bg_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await bg_task
            async def _safe_close(label: str, coro: Any) -> None:
                try:
                    await coro
                except Exception as exc:  # noqa: BLE001
                    logger.warning("shutdown teardown {} failed: {}", label, exc)

            await _safe_close("auth_service", auth_service.close())
            if owns_router_pool and isinstance(pool, MeshCallRouterPool):
                await _safe_close("router_pool", pool.stop())
            if owns_oidc_verifier and verifier is not None:
                await _safe_close("oidc_verifier", verifier.close())
            if owns_object_store and store is not None:
                await _safe_close("object_store", store.close())
            if owns_tokens_client:
                await _safe_close("tokens_client", tc.close())
            if owns_push_provider and isinstance(provider, PlatformPushProvider):
                await _safe_close("push_provider", provider.close())
            if owns_redis:
                await _safe_close("redis_store", redis_store.close())
            else:
                await _safe_close("redis_pubsub", redis_store.close_pubsub())
            if owns_engine:
                await _safe_close("db_engine", db_engine.dispose())

    app = FastAPI(title="Agents Anywhere v3 Control Plane", version=APP_VERSION, lifespan=lifespan)
    # P1-7: cap buffered request bodies before any endpoint (or its JSON parser) sees them.
    app.add_middleware(
        RequestBodyLimitMiddleware,
        max_bytes=cfg.max_request_bytes,
        max_json_depth=cfg.max_json_depth,
    )
    if cfg.cors_origins:
        # `*` cannot be combined with credentials; keeping credentials on would make the wildcard a
        # reflected-any-origin hole for browser clients. An empty list means same-origin only, so the
        # middleware is skipped entirely.
        wildcard = "*" in cfg.cors_origins
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=not wildcard,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    @app.exception_handler(ControlError)
    async def handle_control_error(_request: Request, exc: ControlError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.http_status,
            content={"code": exc.code, "detail": exc.message},
        )

    @app.exception_handler(RecursionError)
    async def handle_recursion_limit(_request: Request, _exc: RecursionError) -> JSONResponse:
        # P2-9: a deeply nested JSON body used to surface as an unhandled 500 (and a stack-overflow
        # risk). It is a malformed request, not a server fault.
        return JSONResponse(
            status_code=400,
            content={
                "code": "payload_too_deep",
                "detail": "request body is nested too deeply",
            },
        )

    def _dependency_unavailable_response() -> JSONResponse:
        error = DependencyUnavailableError(
            "the database is temporarily unavailable, please retry later"
        )
        headers: dict[str, str] = {}
        retry_after = cfg.db_unavailable_retry_after_seconds
        if retry_after > 0:
            # Tell clients and proxies when a retry can succeed instead of making them guess.
            headers["Retry-After"] = str(retry_after)
        return JSONResponse(
            status_code=error.http_status,
            content={"code": error.code, "detail": error.message},
            headers=headers,
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_database_error(_request: Request, exc: SQLAlchemyError) -> JSONResponse:
        # A lost/unreachable connection is a dependency failure (503, retry later). A bad statement,
        # constraint violation or data error is a server bug and must stay 500 so it still alerts.
        if database_unavailable(exc):
            logger.warning("database unavailable while serving a request: {}", type(exc).__name__)
            return _dependency_unavailable_response()
        logger.opt(exception=exc).error("unhandled database error")
        return JSONResponse(
            status_code=500,
            content={"code": "internal", "detail": "internal server error"},
        )

    async def handle_raw_dependency_error(_request: Request, exc: Exception) -> JSONResponse:
        # The asyncpg dialect connects outside SQLAlchemy's exception wrapping: a refused port raises
        # a bare `ConnectionRefusedError` and a firewalled database a bare `TimeoutError`. Classify
        # them by where they were raised, so an unrelated socket/timeout failure is not relabelled.
        if database_connection_failure(exc):
            logger.warning("database connection failed while serving a request: {}", type(exc).__name__)
            return _dependency_unavailable_response()
        logger.opt(exception=exc).error("unhandled connection/timeout error")
        return JSONResponse(
            status_code=500,
            content={"code": "internal", "detail": "internal server error"},
        )

    for raw_error_type in (ConnectionError, TimeoutError, socket.gaierror, AsyncpgConnectionError):
        app.add_exception_handler(raw_error_type, handle_raw_dependency_error)  # type: ignore[arg-type]

    app.state.settings = cfg
    app.state.engine = db_engine
    app.state.repo = repo
    app.state.admin_repo = admin_repo
    app.state.redis_store = redis_store
    app.state.router_pool = pool
    app.state.oidc_verifier = verifier
    app.state.object_store = store
    app.state.tokens_client = tc
    app.state.auth_service = auth_service
    app.state.device_service = device_service
    app.state.share_service = share_service
    app.state.drive_service = drive_service
    app.state.assistant_service = assistant_service
    app.state.tunnel_service = tunnel_service
    app.state.fanout_service = fanout_service
    app.state.push_service = push_service
    app.state.mcp_service = mcp_service
    app.state.preview_service = preview_service
    app.state.admin_service = admin_service
    app.state.control_rpc = control_rpc
    app.state.push_worker = push_worker
    app.state.push_provider = provider
    app.state.push_status = push_status
    app.state.drive_cleanup_worker = drive_cleanup_worker
    app.state.preview_cleanup_worker = preview_cleanup_worker
    app.state.analytics_prewarm_worker = analytics_prewarm_worker
    app.state.started_at_monotonic = time.monotonic()
    app.state.started_at_iso = utc_now_iso()

    app.include_router(health_api.router)
    app.include_router(auth_api.router)
    app.include_router(devices_api.router)
    app.include_router(shares_api.router)
    app.include_router(previews_api.router)
    app.include_router(drive_api.router)
    app.include_router(assistant_api.router)
    app.include_router(providers_api.router)
    app.include_router(mcp_api.router)
    app.include_router(push_api.router)
    app.include_router(admin_api.router)
    return app
