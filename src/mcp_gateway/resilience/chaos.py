"""Deterministic chaos fault injector with test-only override hooks."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager

from pydantic import BaseModel

from mcp_gateway.config import ChaosFaultSource, ChaosFaultType, GatewaySettings
from mcp_gateway.connectors.base import AuthConnectorError, TransientConnectorError


class ChaosConfig(BaseModel):
    """Typed fault-injection target and failure mode."""

    source: ChaosFaultSource = "none"
    fault_type: ChaosFaultType = "none"


_chaos_override: ChaosConfig | None = None


def set_chaos_override(source: ChaosFaultSource, fault_type: ChaosFaultType) -> None:
    """Set a process-wide test override taking precedence over environment settings."""
    global _chaos_override
    _chaos_override = ChaosConfig(source=source, fault_type=fault_type)


def clear_chaos_override() -> None:
    """Clear any active test-only chaos override."""
    global _chaos_override
    _chaos_override = None


def get_chaos_override() -> ChaosConfig | None:
    """Return the active test-only chaos override, if any."""
    return _chaos_override


@contextmanager
def chaos_override(
    source: ChaosFaultSource, fault_type: ChaosFaultType
) -> Iterator[ChaosConfig]:
    """Temporarily apply a chaos fault override and restore the previous state on exit."""
    global _chaos_override
    previous = _chaos_override
    active = ChaosConfig(source=source, fault_type=fault_type)
    _chaos_override = active
    try:
        yield active
    finally:
        _chaos_override = previous


class ChaosInjector:
    """Injects deterministic faults for a configured connector source."""

    def __init__(self, settings: GatewaySettings) -> None:
        self.settings = settings

    def active_fault(self) -> ChaosConfig:
        """Return the effective chaos configuration (override takes precedence)."""
        override = get_chaos_override()
        if override is not None:
            return override
        return ChaosConfig(
            source=self.settings.chaos_fault_source,
            fault_type=self.settings.chaos_fault_type,
        )

    async def maybe_inject(
        self,
        source: str,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        """Inject the configured fault when it targets the given connector source."""
        fault = self.active_fault()
        if fault.source == "none" or fault.fault_type == "none" or fault.source != source:
            return

        if fault.fault_type == "rate_limit":
            raise TransientConnectorError(
                source=source,
                error_code="RATE_LIMIT",
                message=f"Upstream {source} returned HTTP 429 rate limit exceeded (chaos).",
                status_code=429,
            )
        if fault.fault_type == "timeout":
            await sleep_fn(self.settings.connector_timeout_seconds + 0.5)
            raise TimeoutError(f"Upstream {source} timed out (chaos).")
        if fault.fault_type == "auth_error":
            raise AuthConnectorError(
                source=source,
                error_code="AUTH_ERROR",
                message=f"Upstream {source} returned HTTP 401 unauthorized (chaos).",
                status_code=401,
            )
        if fault.fault_type == "server_error":
            raise TransientConnectorError(
                source=source,
                error_code="SERVER_ERROR",
                message=f"Upstream {source} returned HTTP 500 internal server error (chaos).",
                status_code=500,
            )
        if fault.fault_type == "slow_query":
            await sleep_fn(self.settings.chaos_slow_query_seconds)
            return
