"""Per-attempt timeout and exponential backoff retry helper for transient failures."""

from __future__ import annotations

import asyncio
import logging
import random
from collections.abc import Awaitable, Callable
from typing import TypeVar

from mcp_gateway.connectors.base import (
    AuthConnectorError,
    ConnectorException,
    NotFoundConnectorError,
    OpenCircuitError,
    TransientConnectorError,
    ValidationConnectorError,
)

logger = logging.getLogger(__name__)

T = TypeVar("T")

_NON_RETRYABLE_STATUS_CODES = frozenset({400, 401, 403, 404})


def is_retryable_exception(exc: BaseException) -> bool:
    """Return True only for transient upstream failures and timeouts."""
    if isinstance(
        exc,
        (
            AuthConnectorError,
            ValidationConnectorError,
            NotFoundConnectorError,
            OpenCircuitError,
        ),
    ):
        return False
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, TransientConnectorError):
        return exc.status_code not in _NON_RETRYABLE_STATUS_CODES
    if isinstance(exc, ConnectorException):
        return bool(exc.retryable) and exc.status_code not in _NON_RETRYABLE_STATUS_CODES
    return False


async def execute_with_retry(
    operation: Callable[[], Awaitable[T]],
    *,
    source: str,
    timeout_seconds: float = 3.0,
    max_retries: int = 2,
    base_delay_seconds: float = 0.25,
    jitter_seconds: float = 0.05,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    rng: Callable[[float, float], float] = random.uniform,
) -> T:
    """Run an async operation with per-attempt timeout and exponential backoff retries."""
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")
    if max_retries < 0:
        raise ValueError("max_retries must be >= 0")

    for attempt in range(max_retries + 1):
        try:
            return await asyncio.wait_for(operation(), timeout=timeout_seconds)
        except Exception as exc:
            if not is_retryable_exception(exc) or attempt >= max_retries:
                raise
            delay = max(0.0, base_delay_seconds * (2**attempt) + rng(0.0, jitter_seconds))
            logger.debug(
                "Retrying source=%s attempt=%d/%d delay=%.3fs error_type=%s",
                source,
                attempt + 1,
                max_retries,
                delay,
                type(exc).__name__,
            )
            await sleep_fn(delay)

    raise RuntimeError(f"Unreachable retry state for source '{source}'.")
