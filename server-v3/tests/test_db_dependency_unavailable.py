"""A missing PostgreSQL must answer 503 (retry later), never 500 (server bug).

Fault injection showed a stopped database surfacing as HTTP 500: the client and its monitoring read
that as "the server has a bug", and clients retry on 503 but give up on 500. The mapping is
deliberately narrow — only *connection* failures become 503; a bad statement, a constraint
violation or a data error still answers 500 so real defects keep alerting.
"""

from __future__ import annotations

import asyncio
from dataclasses import replace

import asyncpg
import httpx
import pytest
from sqlalchemy.exc import (
    DataError,
    IntegrityError,
    InterfaceError,
    OperationalError,
    ProgrammingError,
)
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import create_async_engine

from aa_control.app import create_app
from aa_control.infra.db.engine import create_engine
from aa_control.infra.db.errors import database_connection_failure, database_unavailable
from tests.conftest import TEST_BOOTSTRAP_SETUP_TOKEN


async def _register_user(client: httpx.AsyncClient, email: str) -> tuple[dict, dict[str, str]]:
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
    body = res.json()
    return body["user"], {"Authorization": f"Bearer {body['access_token']}"}


def _refused() -> ConnectionRefusedError:
    return ConnectionRefusedError(61, "Connection refused")


def test_classifier_separates_connection_loss_from_bad_sql() -> None:
    """Only retryable connection problems classify as unavailable; query/data errors never do."""
    # Connection-level failures are retryable.
    assert database_unavailable(OperationalError("SELECT 1", {}, _refused())) is True
    assert database_unavailable(InterfaceError("cursor closed", {}, Exception("connection is closed"))) is True
    assert database_unavailable(PoolTimeoutError("QueuePool limit of size 10 overflow 15 reached")) is True
    assert database_unavailable(OperationalError("SELECT 1", {}, asyncpg.exceptions.ConnectionDoesNotExistError("gone"))) is True
    assert database_unavailable(OperationalError("SELECT 1", {}, asyncpg.exceptions.CannotConnectNowError("starting up"))) is True
    assert database_unavailable(asyncpg.exceptions.ConnectionFailureError("unexpected EOF")) is True
    assert database_unavailable(ConnectionRefusedError(61, "Connection refused")) is True

    # Real programming / data errors must keep surfacing as 500.
    assert database_unavailable(ProgrammingError("SELEC 1", {}, Exception('syntax error at or near "SELEC"'))) is False
    assert database_unavailable(IntegrityError("INSERT", {}, Exception("duplicate key value violates unique constraint"))) is False
    assert database_unavailable(DataError("INSERT", {}, Exception("value too long for type character(3)"))) is False
    assert database_unavailable(asyncpg.exceptions.UniqueViolationError("duplicate key")) is False
    assert database_unavailable(ValueError("not a database error")) is False


def test_classifier_reads_sqlstate_through_the_orig_chain() -> None:
    """SQLSTATE 08xxx / 53 / 57P0x mean "cannot serve", whatever the driver's exception class."""

    class _DriverError(Exception):
        def __init__(self, sqlstate: str) -> None:
            super().__init__(sqlstate)
            self.sqlstate = sqlstate

    for sqlstate in ("08000", "08003", "08006", "53300", "57P01", "57P02", "57P03"):
        exc = OperationalError("SELECT 1", {}, _DriverError(sqlstate))
        assert database_unavailable(exc) is True, sqlstate
    for sqlstate in ("42601", "23505", "22001", "42P01"):
        exc = OperationalError("SELECT 1", {}, _DriverError(sqlstate))
        # OperationalError is itself the retryable DBAPI class, so this one stays True by design;
        # a non-connection class such as ProgrammingError must not.
        assert database_unavailable(ProgrammingError("SELECT 1", {}, _DriverError(sqlstate))) is False, sqlstate


@pytest.mark.asyncio
async def test_database_outage_returns_503_with_retry_after(http_client, app, settings) -> None:
    _, hdr = await _register_user(http_client, "db-outage@example.test")

    async def boom(*_args, **_kwargs):
        raise OperationalError("SELECT drive_policy FROM ...", {}, _refused())

    app.state.repo.get_drive_policy = boom

    res = await http_client.get("/drive/quota", headers=hdr)
    assert res.status_code == 503, res.text
    assert res.json() == {
        "code": "dependency_unavailable",
        "detail": "the database is temporarily unavailable, please retry later",
    }
    # Clients and proxies are told when to come back instead of guessing.
    assert res.headers["retry-after"] == str(settings.db_unavailable_retry_after_seconds)
    # The internal statement never leaks to the client.
    assert "SELECT drive_policy" not in res.text


@pytest.mark.asyncio
async def test_real_unreachable_postgres_answers_503(settings, redis_client, router_pool, push_provider) -> None:
    """No monkeypatching: a genuinely closed port must answer 503, not an unhandled 500."""
    dead_engine = create_engine("postgresql+asyncpg://agents_anywhere:secret@127.0.0.1:1/aa_t4_srv_test")
    test_app = create_app(
        settings=settings,
        engine=dead_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    transport = httpx.ASGITransport(app=test_app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
            res = await client.post("/auth/login", json={"email": "nobody@example.test", "password": "password-1234"})
    finally:
        await dead_engine.dispose()

    assert res.status_code == 503, res.text
    assert res.json()["code"] == "dependency_unavailable"
    assert res.headers["retry-after"] == str(settings.db_unavailable_retry_after_seconds)


@pytest.mark.asyncio
async def test_database_failure_in_dependency_resolution_returns_503(http_client, app, monkeypatch) -> None:
    """The auth dependency hits the database too: that outage is a 503, not a 500 and not a 401."""
    _, hdr = await _register_user(http_client, "db-dependency@example.test")

    async def boom(_token: str):
        raise OperationalError("SELECT session ...", {}, _refused())

    monkeypatch.setattr(app.state.auth_service, "authenticate_access_token_session", boom)

    res = await http_client.get("/providers", headers=hdr)
    assert res.status_code == 503, res.text
    assert res.json()["code"] == "dependency_unavailable"
    assert res.headers["retry-after"] == str(app.state.settings.db_unavailable_retry_after_seconds)
    # The same endpoint still works once the database is back.
    monkeypatch.undo()
    assert (await http_client.get("/providers", headers=hdr)).status_code == 200


@pytest.mark.asyncio
async def test_firewalled_postgres_connect_timeout_answers_503(
    settings, redis_client, router_pool, push_provider
) -> None:
    """A database behind a firewall accepts the TCP handshake and then never answers.

    asyncpg's connect timeout raises a bare ``TimeoutError`` (not a SQLAlchemy error), which used to
    surface as 500. It is a dependency failure like any other.
    """

    async def _hold(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await asyncio.sleep(5)
        writer.close()

    server = await asyncio.start_server(_hold, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    silent_engine = create_async_engine(
        f"postgresql+asyncpg://agents_anywhere:secret@127.0.0.1:{port}/aa_t4_srv_test",
        connect_args={"timeout": 0.3},
    )
    test_app = create_app(
        settings=settings,
        engine=silent_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    transport = httpx.ASGITransport(app=test_app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
            res = await client.post("/auth/login", json={"email": "nobody@example.test", "password": "password-1234"})
    finally:
        await silent_engine.dispose()
        server.close()
        await server.wait_closed()

    assert res.status_code == 503, res.text
    assert res.json()["code"] == "dependency_unavailable"


def test_raw_socket_failure_is_only_unavailable_when_it_came_from_the_database() -> None:
    """The traceback decides: a socket error raised by our own code is not "the database is down"."""
    # Raised here, no database frame in the traceback.
    for exc in (ConnectionRefusedError(61, "refused"), TimeoutError("slow"), OSError("dns")):
        assert database_connection_failure(exc) is False

    # Now raise the same error from a function whose module looks like the database stack.
    def _raise_from(module_name: str, exc: BaseException) -> BaseException:
        namespace = {"__name__": module_name}
        exec(compile("def _boom(error):\n    raise error\n", "<fake-db>", "exec"), namespace)  # noqa: S102
        try:
            namespace["_boom"](exc)
        except BaseException as raised:  # noqa: BLE001
            return raised
        raise AssertionError("unreachable")

    for module_name in ("sqlalchemy.pool.impl", "asyncpg.connection", "psycopg._async"):
        assert database_connection_failure(_raise_from(module_name, TimeoutError("connect timed out"))) is True
        assert database_connection_failure(_raise_from(module_name, ConnectionRefusedError(61, "refused"))) is True

    # A non-connection error from the database keeps its own meaning.
    assert database_connection_failure(_raise_from("sqlalchemy.pool.impl", ValueError("bad pool arg"))) is False


@pytest.mark.asyncio
async def test_non_database_timeout_is_not_relabelled_as_dependency_outage(http_client, app) -> None:
    """An unrelated timeout keeps 500 — otherwise real bugs would hide behind "try again"."""
    _, hdr = await _register_user(http_client, "db-other-timeout@example.test")

    async def slow_elsewhere(*_args, **_kwargs):
        raise TimeoutError("some other awaited call timed out")

    app.state.repo.get_drive_policy = slow_elsewhere
    res = await http_client.get("/drive/quota", headers=hdr)
    assert res.status_code == 500, res.text
    assert res.json() == {"code": "internal", "detail": "internal server error"}


@pytest.mark.asyncio
async def test_query_and_data_errors_stay_500(http_client, app) -> None:
    """A syntax error or constraint violation is a server bug: it must not hide behind a 503."""
    _, hdr = await _register_user(http_client, "db-bug@example.test")

    async def bad_sql(*_args, **_kwargs):
        raise ProgrammingError("SELEC 1", {}, Exception('syntax error at or near "SELEC"'))

    app.state.repo.get_drive_policy = bad_sql
    res = await http_client.get("/drive/quota", headers=hdr)
    assert res.status_code == 500, res.text
    assert res.json() == {"code": "internal", "detail": "internal server error"}

    async def constraint(*_args, **_kwargs):
        raise IntegrityError("INSERT", {}, Exception("duplicate key value violates unique constraint"))

    app.state.repo.get_drive_policy = constraint
    res = await http_client.get("/drive/quota", headers=hdr)
    assert res.status_code == 500, res.text
    assert res.json()["code"] == "internal"


@pytest.mark.asyncio
async def test_business_errors_are_not_affected(http_client) -> None:
    """404/409 keep their own status and code; the new handler only touches database failures."""
    user, hdr = await _register_user(http_client, "db-business@example.test")

    missing = await http_client.get("/drive/files/drv_does_not_exist", headers=hdr)
    assert missing.status_code == 404
    assert missing.json()["code"] == "not_found"

    duplicate = await http_client.post(
        "/auth/register",
        json={
            "setup_token": TEST_BOOTSTRAP_SETUP_TOKEN,
            "email": "db-business@example.test",
            "password": "password-1234",
            "display_name": "dup",
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["code"] == "conflict"
    assert user["email"] == "db-business@example.test"


@pytest.mark.asyncio
async def test_retry_after_can_be_switched_off(
    settings, db_engine, redis_client, router_pool, push_provider
) -> None:
    """`AA_CONTROL_DB_UNAVAILABLE_RETRY_AFTER=0` omits the header instead of sending `Retry-After: 0`."""
    cfg = replace(settings, db_unavailable_retry_after_seconds=0)
    test_app = create_app(
        settings=cfg,
        engine=db_engine,
        redis_client=redis_client,
        router_pool=router_pool,
        push_provider=push_provider,
        start_push_worker=False,
        start_drive_cleanup_worker=False,
        start_oidc_sync_worker=False,
        start_analytics_prewarm_worker=False,
    )
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.v3.example.test") as client:
        _, hdr = await _register_user(client, "db-no-retry@example.test")

        async def boom(*_args, **_kwargs):
            raise OperationalError("SELECT 1", {}, _refused())

        test_app.state.repo.get_drive_policy = boom
        res = await client.get("/drive/quota", headers=hdr)

    assert res.status_code == 503, res.text
    assert res.json()["code"] == "dependency_unavailable"
    assert "retry-after" not in res.headers
