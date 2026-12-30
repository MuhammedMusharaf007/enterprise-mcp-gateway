"""Abstract connector contract and typed connector exception hierarchy."""

from abc import ABC, abstractmethod
from typing import ClassVar

from mcp_gateway.config import GatewaySettings
from mcp_gateway.models import CircuitState, ConnectorError, ConnectorHealthRecord


class ConnectorException(Exception):
    """Base exception for all typed connector failures."""

    def __init__(
        self,
        source: str,
        error_code: str,
        message: str,
        retryable: bool = False,
        status_code: int | None = None,
    ) -> None:
        self.source = source
        self.error_code = error_code
        self.message = message
        self.retryable = retryable
        self.status_code = status_code
        super().__init__(f"[{source}] {error_code}: {message}")

    def to_error(self) -> ConnectorError:
        """Convert this exception into a serializable ConnectorError model."""
        return ConnectorError(
            source=self.source,
            error_code=self.error_code,
            message=self.message,
            retryable=self.retryable,
            status_code=self.status_code,
        )


class TransientConnectorError(ConnectorException):
    """Retryable upstream failure (e.g. 429, 502, 503, 504, timeout)."""

    def __init__(
        self,
        source: str,
        message: str,
        error_code: str = "TRANSIENT_ERROR",
        status_code: int | None = None,
    ) -> None:
        super().__init__(
            source=source,
            error_code=error_code,
            message=message,
            retryable=True,
            status_code=status_code,
        )


class AuthConnectorError(ConnectorException):
    """Non-retryable authentication or authorization failure (401/403)."""

    def __init__(
        self,
        source: str,
        message: str,
        error_code: str = "AUTH_ERROR",
        status_code: int | None = 401,
    ) -> None:
        super().__init__(
            source=source,
            error_code=error_code,
            message=message,
            retryable=False,
            status_code=status_code,
        )


class ValidationConnectorError(ConnectorException):
    """Non-retryable input or guardrail validation failure (400)."""

    def __init__(
        self,
        source: str,
        message: str,
        error_code: str = "VALIDATION_ERROR",
        status_code: int | None = 400,
    ) -> None:
        super().__init__(
            source=source,
            error_code=error_code,
            message=message,
            retryable=False,
            status_code=status_code,
        )


class NotFoundConnectorError(ConnectorException):
    """Non-retryable missing resource failure (404)."""

    def __init__(
        self,
        source: str,
        message: str,
        error_code: str = "NOT_FOUND",
        status_code: int | None = 404,
    ) -> None:
        super().__init__(
            source=source,
            error_code=error_code,
            message=message,
            retryable=False,
            status_code=status_code,
        )


class OpenCircuitError(ConnectorException):
    """Fast-fail error raised when a connector circuit breaker is open."""

    def __init__(
        self,
        source: str,
        message: str,
        error_code: str = "OPEN_CIRCUIT",
        status_code: int | None = None,
    ) -> None:
        super().__init__(
            source=source,
            error_code=error_code,
            message=message,
            retryable=False,
            status_code=status_code,
        )


class BaseConnector(ABC):
    """Shared async interface for all Enterprise MCP Gateway data connectors."""

    source_name: ClassVar[str]

    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings
        self._recent_failure_count: int = 0
        self._last_error: str | None = None
        self._circuit_state: CircuitState = "closed"

    def record_success(self) -> None:
        """Reset failure tracking after a successful connector call."""
        self._recent_failure_count = 0
        self._last_error = None
        self._circuit_state = "closed"

    def record_failure(self, error_msg: str) -> None:
        """Record a connector failure message and increment recent failure count."""
        self._recent_failure_count += 1
        self._last_error = error_msg

    @abstractmethod
    async def health_check(self) -> ConnectorHealthRecord:
        """Return a non-throwing health snapshot for this connector."""
