from __future__ import annotations


class ControlError(Exception):
    """Base application/domain error raised by core & service layers."""

    code: str = "internal"
    http_status: int = 500

    def __init__(self, message: str, *, code: str | None = None, http_status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        if code is not None:
            self.code = code
        if http_status is not None:
            self.http_status = http_status


class ValidationError(ControlError):
    code = "invalid_argument"
    http_status = 422


class UnauthenticatedError(ControlError):
    code = "unauthenticated"
    http_status = 401


class ForbiddenError(ControlError):
    code = "permission_denied"
    http_status = 403


class NotFoundError(ControlError):
    code = "not_found"
    http_status = 404


class ConflictError(ControlError):
    code = "conflict"
    http_status = 409


class PayloadTooLargeError(ControlError):
    code = "payload_too_large"
    http_status = 413


class RateLimitError(ControlError):
    code = "resource_exhausted"
    http_status = 429


class DeviceOfflineError(ControlError):
    code = "device_offline"
    http_status = 503


class NotConfiguredError(ControlError):
    """The capability exists but this self-hosted deployment did not configure it.

    Every call site must name its own capability code (``tokens_not_configured``,
    ``drive_not_configured``, ``push_not_configured``, …). The old default of ``not_configured``
    never reached a client — the single caller overrode it — so a new endpoint that forgot to pass
    a code would have shipped a value clients do not match on.
    """

    http_status = 503

    def __init__(self, message: str, *, code: str | None = None, http_status: int | None = None) -> None:
        if not code:
            raise TypeError("NotConfiguredError requires an explicit capability code")
        super().__init__(message, code=code, http_status=http_status)


class UpstreamUnavailableError(ControlError):
    code = "unavailable"
    http_status = 503


class DependencyUnavailableError(ControlError):
    """A backing dependency (today: PostgreSQL) is unreachable right now; retrying later may work.

    This is deliberately *not* used for bad SQL, constraint conflicts or data errors: those stay a
    500 so a real server bug keeps alerting instead of hiding behind "try again".
    """

    code = "dependency_unavailable"
    http_status = 503
