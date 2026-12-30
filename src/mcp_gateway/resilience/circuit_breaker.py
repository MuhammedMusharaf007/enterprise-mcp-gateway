"""Per-connector async circuit breaker with half-open recovery probing."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

from mcp_gateway.config import redact_secrets
from mcp_gateway.connectors.base import (
    ConnectorException,
    NotFoundConnectorError,
    OpenCircuitError,
    ValidationConnectorError,
)
from mcp_gateway.models import CircuitState

T = TypeVar("T")

_CALLER_ERROR_STATUS_CODES = frozenset({400, 404})
_MAX_ERROR_CHARS = 300


def _is_caller_error(exc: BaseException) -> bool:
    """Return True for 400/404 caller errors that must not trip the circuit breaker."""
    if isinstance(exc, (ValidationConnectorError, NotFoundConnectorError)):
        return True
    return (
        type(exc) is ConnectorException
        and exc.status_code in _CALLER_ERROR_STATUS_CODES
    )


class CircuitBreaker:
    """Async circuit breaker protecting an upstream connector source."""

    def __init__(
        self,
        source: str,
        failure_threshold: int = 3,
        cooldown_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        *,
        error_sanitizer: Callable[[str], str] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if cooldown_seconds <= 0:
            raise ValueError("cooldown_seconds must be > 0")

        self._source = source
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._clock = clock
        self._error_sanitizer = error_sanitizer or redact_secrets

        self._state: CircuitState = "closed"
        self._failure_count: int = 0
        self._last_error: str | None = None
        self._opened_at: float | None = None
        self._half_open_probe_in_flight: bool = False

    @property
    def source(self) -> str:
        """Return the protected connector source name."""
        return self._source

    @property
    def state(self) -> CircuitState:
        """Return current circuit state, auto-transitioning open -> half_open after cooldown."""
        if self._state == "open" and self._opened_at is not None:
            if (self._clock() - self._opened_at) >= self._cooldown_seconds:
                self._state = "half_open"
                self._half_open_probe_in_flight = False
        return self._state

    @property
    def failure_count(self) -> int:
        """Return the number of consecutive upstream failures recorded."""
        return self._failure_count

    @property
    def last_error(self) -> str | None:
        """Return the sanitized message of the most recent recorded failure."""
        return self._last_error

    def _sanitize_error(self, error_msg: str) -> str:
        cleaned = self._error_sanitizer(error_msg).strip()
        if len(cleaned) > _MAX_ERROR_CHARS:
            return cleaned[: _MAX_ERROR_CHARS - 3] + "..."
        return cleaned or "Connector failure."

    def allow_request(self) -> bool:
        """Return True if a request is currently allowed through the breaker."""
        current = self.state
        if current == "closed":
            return True
        if current == "open":
            return False
        return not self._half_open_probe_in_flight

    def record_success(self) -> None:
        """Close the circuit and reset failure counters after a healthy call."""
        self._state = "closed"
        self._failure_count = 0
        self._last_error = None
        self._opened_at = None
        self._half_open_probe_in_flight = False

    def record_failure(self, error_msg: str) -> None:
        """Record an upstream failure, opening or re-opening the circuit as needed."""
        current = self.state
        self._failure_count += 1
        self._last_error = self._sanitize_error(error_msg)

        if current == "half_open" or self._failure_count >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()
            self._half_open_probe_in_flight = False

    def reset(self) -> None:
        """Reset the breaker back to its initial closed state."""
        self.record_success()

    async def call(self, operation: Callable[[], Awaitable[T]]) -> T:
        """Execute an async operation guarded by the circuit breaker."""
        current = self.state
        if current == "open":
            raise OpenCircuitError(
                source=self._source,
                message=(
                    f"Circuit breaker for '{self._source}' is open; failing fast "
                    f"after {self._failure_count} consecutive failure(s)."
                ),
            )

        is_probe = False
        if current == "half_open":
            if self._half_open_probe_in_flight:
                raise OpenCircuitError(
                    source=self._source,
                    message=(
                        f"Circuit breaker for '{self._source}' is half-open with a "
                        "recovery probe already in flight."
                    ),
                )
            self._half_open_probe_in_flight = True
            is_probe = True

        try:
            result = await operation()
        except BaseException as exc:
            if not isinstance(exc, Exception):
                if is_probe:
                    self._half_open_probe_in_flight = False
                raise
            if _is_caller_error(exc) or isinstance(exc, OpenCircuitError):
                if is_probe:
                    self._half_open_probe_in_flight = False
                raise
            detail = str(exc) or type(exc).__name__
            self.record_failure(detail)
            raise

        self.record_success()
        return result
