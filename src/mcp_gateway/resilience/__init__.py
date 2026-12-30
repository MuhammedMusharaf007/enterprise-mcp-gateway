"""Resilience primitives and orchestrated ResilientExecutor for gateway connectors."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.resilience.chaos import (
    ChaosConfig,
    ChaosInjector,
    chaos_override,
    clear_chaos_override,
    get_chaos_override,
    set_chaos_override,
)
from mcp_gateway.resilience.circuit_breaker import CircuitBreaker
from mcp_gateway.resilience.retry import execute_with_retry, is_retryable_exception

T = TypeVar("T")

DEFAULT_SOURCES: tuple[str, ...] = ("telemetry_db", "github", "runbooks")


class ResilientExecutor:
    """Runs connector calls through circuit breaker -> retry/timeout -> chaos -> operation."""

    def __init__(
        self,
        settings: GatewaySettings,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.settings = settings
        self._clock = clock
        self._sleep_fn = sleep_fn
        self._sanitizer: Callable[[str], str] = lambda msg: redact_secrets(msg, self.settings)
        self.chaos = ChaosInjector(settings)
        self.breakers: dict[str, CircuitBreaker] = {
            source: self._build_breaker(source) for source in DEFAULT_SOURCES
        }

    def _build_breaker(self, source: str) -> CircuitBreaker:
        return CircuitBreaker(
            source=source,
            failure_threshold=self.settings.circuit_breaker_failure_threshold,
            cooldown_seconds=self.settings.circuit_breaker_cooldown_seconds,
            clock=self._clock,
            error_sanitizer=self._sanitizer,
        )

    def get_breaker(self, source: str) -> CircuitBreaker:
        """Return the circuit breaker for a source, creating one if not yet registered."""
        breaker = self.breakers.get(source)
        if breaker is None:
            breaker = self._build_breaker(source)
            self.breakers[source] = breaker
        return breaker

    def reset_all(self) -> None:
        """Reset all registered circuit breakers back to closed."""
        for breaker in self.breakers.values():
            breaker.reset()

    async def run(self, source: str, operation: Callable[[], Awaitable[T]]) -> T:
        """Execute a connector call with circuit breaking, retries, timeouts, and chaos."""
        breaker = self.get_breaker(source)

        async def _attempt() -> T:
            await self.chaos.maybe_inject(source, sleep_fn=self._sleep_fn)
            return await operation()

        async def _with_retry() -> T:
            return await execute_with_retry(
                _attempt,
                source=source,
                timeout_seconds=self.settings.connector_timeout_seconds,
                max_retries=self.settings.retry_max_attempts,
                base_delay_seconds=self.settings.retry_base_delay_seconds,
                jitter_seconds=self.settings.retry_jitter_seconds,
                sleep_fn=self._sleep_fn,
            )

        return await breaker.call(_with_retry)


__all__ = [
    "ChaosConfig",
    "ChaosInjector",
    "CircuitBreaker",
    "ResilientExecutor",
    "chaos_override",
    "clear_chaos_override",
    "execute_with_retry",
    "get_chaos_override",
    "is_retryable_exception",
    "set_chaos_override",
]
