"""Tell "the database is down" apart from "our SQL is wrong".

`app.py` answers a request whose database disappeared with ``503 dependency_unavailable`` so clients
and health checks retry instead of reporting a server bug. The reverse mistake is worse: swallowing a
bad statement, a constraint violation or a data error as 503 would hide real defects behind "try
again", so everything that is not a *connection* problem keeps its 500.
"""

from __future__ import annotations

import socket
from collections.abc import Iterator

from sqlalchemy.exc import (
    DBAPIError,
    DisconnectionError,
    InterfaceError,
    OperationalError,
)
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

#: SQLSTATE class 08 is "connection exception" (`08000`, `08003`, `08006`, …).
_CONNECTION_SQLSTATE_CLASS = "08"
#: Single SQLSTATEs that mean the server refuses work right now rather than rejecting our SQL.
_UNAVAILABLE_SQLSTATES = frozenset(
    {
        "53300",  # too_many_connections
        "57P01",  # admin_shutdown
        "57P02",  # crash_shutdown
        "57P03",  # cannot_connect_now
    }
)
#: asyncpg raises these when it cannot reach or hold a connection. Matched by class name so this
#: module stays importable without asyncpg being touched at import time.
_ASYNCPG_CONNECTION_ERROR_NAMES = frozenset(
    {
        "InterfaceError",
        "PostgresConnectionError",
        "CannotConnectNowError",
        "ConnectionDoesNotExistError",
        "ConnectionFailureError",
        "ConnectionTimeoutError",
        "TooManyConnectionsError",
        "ClientConnectionError",
    }
)


def _exception_chain(exc: BaseException) -> Iterator[BaseException]:
    """Yield ``exc`` plus its ``orig`` / ``__cause__`` / ``__context__`` links (cycle safe)."""
    stack: list[BaseException] = [exc]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        orig = getattr(current, "orig", None)
        if isinstance(orig, BaseException):
            stack.append(orig)
        for linked in (current.__cause__, current.__context__):
            if linked is not None:
                stack.append(linked)


def _sqlstate(exc: BaseException) -> str | None:
    """Best-effort SQLSTATE of a driver exception (asyncpg: ``sqlstate``, psycopg: ``pgcode``)."""
    for attribute in ("sqlstate", "pgcode"):
        value = getattr(exc, attribute, None)
        if isinstance(value, str) and value:
            return value
    return None


def _is_asyncpg_connection_error(exc: BaseException) -> bool:
    module = type(exc).__module__ or ""
    if not module.startswith("asyncpg"):
        return False
    return any(cls.__name__ in _ASYNCPG_CONNECTION_ERROR_NAMES for cls in type(exc).__mro__)


#: Modules that belong to the database stack. A raw socket/timeout failure raised from one of them is
#: the database going away; the same failure raised anywhere else is not.
_DATABASE_MODULE_PREFIXES = ("sqlalchemy", "asyncpg", "psycopg")


def _originates_in_database_layer(exc: BaseException) -> bool:
    """True when ``exc``'s traceback passes through the database driver/pool (SQLAlchemy, asyncpg)."""
    tb = exc.__traceback__
    while tb is not None:
        module = tb.tb_frame.f_globals.get("__name__", "")
        if module.startswith(_DATABASE_MODULE_PREFIXES):
            return True
        tb = tb.tb_next
    return False


def database_connection_failure(exc: BaseException) -> bool:
    """True for a raw driver failure that escaped SQLAlchemy's exception wrapping.

    The asyncpg dialect connects outside its DBAPI wrapper, so a refused port surfaces as a bare
    ``ConnectionRefusedError`` and a firewalled/blackholed database as a bare ``TimeoutError`` — both
    used to become an unhandled 500. They are only classified as unavailable when their traceback
    proves they came out of the database layer, so an unrelated socket or timeout error keeps its own
    meaning.
    """
    if _is_asyncpg_connection_error(exc):
        return _originates_in_database_layer(exc)
    if not isinstance(exc, (ConnectionError, TimeoutError, socket.gaierror)):
        return False
    return _originates_in_database_layer(exc)


def database_unavailable(exc: BaseException) -> bool:
    """True when ``exc`` means the database could not be reached or the connection died.

    Connection loss is retryable (pool timeout, driver disconnect, SQLSTATE 08xxx, socket refused or
    reset). Statement-level failures — ``ProgrammingError``, ``IntegrityError``, ``DataError``,
    ``NotSupportedError``, plain ``StatementError`` — are *not* retryable and stay 500.
    """
    for current in _exception_chain(exc):
        state = _sqlstate(current)
        if state is not None:
            if state.startswith(_CONNECTION_SQLSTATE_CLASS) or state in _UNAVAILABLE_SQLSTATES:
                return True
        # Pool exhaustion: every pooled connection stayed busy past `db_pool_timeout_seconds`.
        if isinstance(current, (DisconnectionError, PoolTimeoutError)):
            return True
        if isinstance(current, DBAPIError):
            if current.connection_invalidated:
                return True
            # Drivers report "could not connect" / "server closed the connection" through these two.
            if isinstance(current, (OperationalError, InterfaceError)):
                return True
            continue
        if _is_asyncpg_connection_error(current):
            return True
        if isinstance(current, (ConnectionError, socket.gaierror)):
            return True
    return False
