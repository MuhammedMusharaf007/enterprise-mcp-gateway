"""Unit tests for circuit breaker, retry backoff, chaos injector, and ResilientExecutor."""

from __future__ import annotations

import asyncio
import time

import pytest

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import (
    AuthConnectorError,
    ConnectorException,
    NotFoundConnectorError,
    OpenCircuitError,
    TransientConnectorError,
    ValidationConnectorError,
)
from mcp_gateway.resilience import (
    ChaosConfig,
    ChaosInjector,
    CircuitBreaker,
    ResilientExecutor,
    chaos_override,
    clear_chaos_override,
    execute_with_retry,
    get_chaos_override,
    is_retryable_exception,
    set_chaos_override,
)


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("timed out"),
        TransientConnectorError(source="github", message="rate limited", status_code=429),
        TransientConnectorError(source="github", message="bad gateway", status_code=502),
        TransientConnectorError(source="github", message="unavailable", status_code=503),
        TransientConnectorError(source="github", message="gateway timeout", status_code=504),
        ConnectorException(
            source="github", error_code="TEMP", message="retry", retryable=True, status_code=500
        ),
    ],
)
def test_is_retryable_exception_true_for_transient(exc: BaseException) -> None:
    assert is_retryable_exception(exc) is True


@pytest.mark.parametrize(
    "exc",
    [
        AuthConnectorError(source="github", message="unauthorized", status_code=401),
        AuthConnectorError(source="github", message="forbidden", status_code=403),
        ValidationConnectorError(source="telemetry_db", message="bad sql", status_code=400),
        NotFoundConnectorError(source="runbooks", message="missing", status_code=404),
        OpenCircuitError(source="github", message="open"),
        ConnectorException(
            source="github",
            error_code="RETRY_FLAG_ON_401",
            message="auth",
            retryable=True,
            status_code=401,
        ),
        ValueError("unexpected"),
    ],
)
def test_is_retryable_exception_false_for_non_transient(exc: BaseException) -> None:
    assert is_retryable_exception(exc) is False


@pytest.mark.parametrize("status_code", [429, 502, 503, 504])
async def test_execute_with_retry_retries_transient_with_backoff_and_jitter(
    status_code: int,
) -> None:
    attempts = 0
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    async def flaky_op() -> str:
        nonlocal attempts
        attempts += 1
        raise TransientConnectorError(
            source="github",
            message=f"HTTP {status_code}",
            status_code=status_code,
        )

    with pytest.raises(TransientConnectorError):
        await execute_with_retry(
            flaky_op,
            source="github",
            timeout_seconds=1.0,
            max_retries=2,
            base_delay_seconds=0.25,
            jitter_seconds=0.05,
            sleep_fn=fake_sleep,
            rng=lambda low, high: 0.03,
        )

    assert attempts == 3
    assert sleeps == pytest.approx([0.28, 0.53])


async def test_execute_with_retry_timeout_retries_then_succeeds() -> None:
    attempts = 0
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    async def slow_then_ok() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            await asyncio.sleep(0.2)
        return "ok"

    result = await execute_with_retry(
        slow_then_ok,
        source="telemetry_db",
        timeout_seconds=0.03,
        max_retries=2,
        base_delay_seconds=0.25,
        jitter_seconds=0.05,
        sleep_fn=fake_sleep,
        rng=lambda low, high: 0.01,
    )

    assert result == "ok"
    assert attempts == 3
    assert sleeps == pytest.approx([0.26, 0.51])


@pytest.mark.parametrize(
    "exc",
    [
        AuthConnectorError(source="github", message="401", status_code=401),
        AuthConnectorError(source="github", message="403", status_code=403),
        ValidationConnectorError(source="telemetry_db", message="400", status_code=400),
        NotFoundConnectorError(source="runbooks", message="404", status_code=404),
        OpenCircuitError(source="github", message="open"),
    ],
)
async def test_execute_with_retry_does_not_retry_non_retryable(exc: BaseException) -> None:
    attempts = 0
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    async def failing_op() -> None:
        nonlocal attempts
        attempts += 1
        raise exc

    with pytest.raises(type(exc)):
        await execute_with_retry(
            failing_op,
            source="github",
            timeout_seconds=1.0,
            max_retries=2,
            sleep_fn=fake_sleep,
        )

    assert attempts == 1
    assert sleeps == []


async def test_circuit_breaker_lifecycle_open_fast_fail_half_open_and_recover() -> None:
    clock = _FakeClock()
    breaker = CircuitBreaker(
        source="github",
        failure_threshold=3,
        cooldown_seconds=30.0,
        clock=clock,
    )
    invocations = 0

    async def fail_upstream() -> str:
        nonlocal invocations
        invocations += 1
        raise TransientConnectorError(source="github", message="HTTP 500", status_code=500)

    async def ok_upstream() -> str:
        nonlocal invocations
        invocations += 1
        return "recovered"

    assert breaker.state == "closed"
    assert breaker.allow_request() is True

    for expected_failures in (1, 2, 3):
        with pytest.raises(TransientConnectorError):
            await breaker.call(fail_upstream)
        assert breaker.failure_count == expected_failures

    assert breaker.state == "open"
    assert breaker.allow_request() is False
    assert breaker.last_error is not None and "HTTP 500" in breaker.last_error

    invocations_before_open = invocations
    start = time.perf_counter()
    with pytest.raises(OpenCircuitError) as exc_info:
        await breaker.call(ok_upstream)
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert elapsed_ms < 5.0
    assert exc_info.value.source == "github"
    assert invocations == invocations_before_open

    clock.advance(29.9)
    assert breaker.state == "open"

    clock.advance(0.1)
    assert breaker.state == "half_open"
    assert breaker.allow_request() is True

    # Failed half_open probe immediately re-opens for another cooldown window.
    with pytest.raises(TransientConnectorError):
        await breaker.call(fail_upstream)
    assert breaker.state == "open"
    assert breaker.allow_request() is False

    clock.advance(30.0)
    assert breaker.state == "half_open"

    # Healthy half_open probe closes circuit and resets failure counters.
    result = await breaker.call(ok_upstream)
    assert result == "recovered"
    assert breaker.state == "closed"
    assert breaker.failure_count == 0
    assert breaker.last_error is None


async def test_circuit_breaker_ignores_caller_errors_and_counts_unexpected() -> None:
    breaker = CircuitBreaker(source="telemetry_db", failure_threshold=2, cooldown_seconds=30.0)

    async def raise_validation() -> None:
        raise ValidationConnectorError(source="telemetry_db", message="bad query")

    async def raise_not_found() -> None:
        raise NotFoundConnectorError(source="runbooks", message="missing runbook")

    async def raise_runtime() -> None:
        raise RuntimeError("boom")

    for _ in range(5):
        with pytest.raises(ValidationConnectorError):
            await breaker.call(raise_validation)
        with pytest.raises(NotFoundConnectorError):
            await breaker.call(raise_not_found)

    assert breaker.failure_count == 0
    assert breaker.state == "closed"

    with pytest.raises(RuntimeError):
        await breaker.call(raise_runtime)
    assert breaker.failure_count == 1
    assert breaker.state == "closed"

    with pytest.raises(AuthConnectorError):
        async def raise_auth() -> None:
            raise AuthConnectorError(source="telemetry_db", message="bad creds")

        await breaker.call(raise_auth)

    assert breaker.failure_count == 2
    assert breaker.state == "open"


async def test_chaos_injector_fault_types_and_non_matching_passthrough() -> None:
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    settings = GatewaySettings(
        connector_timeout_seconds=2.0,
        chaos_fault_source="github",
        chaos_fault_type="rate_limit",
        chaos_slow_query_seconds=0.35,
    )
    injector = ChaosInjector(settings)

    # Non-matching source passes through cleanly.
    await injector.maybe_inject("telemetry_db", sleep_fn=fake_sleep)
    assert sleeps == []

    with pytest.raises(TransientConnectorError) as rate_exc:
        await injector.maybe_inject("github", sleep_fn=fake_sleep)
    assert rate_exc.value.status_code == 429
    assert rate_exc.value.error_code == "RATE_LIMIT"

    # Test override takes precedence over settings and restores cleanly on exit.
    clear_chaos_override()
    assert get_chaos_override() is None

    set_chaos_override("runbooks", "auth_error")
    assert get_chaos_override() == ChaosConfig(source="runbooks", fault_type="auth_error")
    try:
        with pytest.raises(AuthConnectorError) as auth_exc:
            await injector.maybe_inject("runbooks", sleep_fn=fake_sleep)
        assert auth_exc.value.status_code == 401
        assert auth_exc.value.error_code == "AUTH_ERROR"

        with chaos_override("telemetry_db", "server_error"):
            with pytest.raises(TransientConnectorError) as srv_exc:
                await injector.maybe_inject("telemetry_db", sleep_fn=fake_sleep)
            assert srv_exc.value.status_code == 500
            assert srv_exc.value.error_code == "SERVER_ERROR"

        # Outer override is restored after exiting nested context manager.
        assert get_chaos_override() == ChaosConfig(source="runbooks", fault_type="auth_error")
    finally:
        clear_chaos_override()

    with chaos_override("github", "timeout"):
        with pytest.raises(TimeoutError):
            await injector.maybe_inject("github", sleep_fn=fake_sleep)
    assert sleeps[-1] == pytest.approx(2.5)

    with chaos_override("github", "slow_query"):
        await injector.maybe_inject("github", sleep_fn=fake_sleep)
    assert sleeps[-1] == pytest.approx(0.35)


async def test_resilient_executor_ordering_and_secret_redaction() -> None:
    clock = _FakeClock()
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    settings = GatewaySettings(
        connector_timeout_seconds=1.0,
        retry_max_attempts=2,
        retry_base_delay_seconds=0.25,
        retry_jitter_seconds=0.0,
        circuit_breaker_failure_threshold=3,
        circuit_breaker_cooldown_seconds=30.0,
        github_token="opaque_test_token_value_99",
    )
    executor = ResilientExecutor(settings, clock=clock, sleep_fn=fake_sleep)
    assert set(executor.breakers.keys()) == {"telemetry_db", "github", "runbooks"}

    # Chaos rate_limit fails before invoking operation and retries 2 times (3 attempts, 2 sleeps)
    # while recording only 1 outer failure on the circuit breaker.
    op_calls = 0

    async def op() -> str:
        nonlocal op_calls
        op_calls += 1
        return "ok"

    with chaos_override("github", "rate_limit"):
        for expected_count in (1, 2, 3):
            with pytest.raises(TransientConnectorError):
                await executor.run("github", op)
            assert executor.get_breaker("github").failure_count == expected_count

    assert op_calls == 0
    assert len(sleeps) == 6  # 2 retries * 3 outer calls
    assert executor.get_breaker("github").state == "open"

    # When open, even with chaos active, breaker fails fast before retry/chaos/operation.
    sleeps_before_open = len(sleeps)
    start = time.perf_counter()
    with chaos_override("github", "rate_limit"):
        with pytest.raises(OpenCircuitError):
            await executor.run("github", op)
    assert (time.perf_counter() - start) * 1000 < 5.0
    assert len(sleeps) == sleeps_before_open
    assert op_calls == 0

    # Recovery after cooldown clears fault and closes circuit.
    clock.advance(30.0)
    assert await executor.run("github", op) == "ok"
    assert op_calls == 1
    assert executor.get_breaker("github").state == "closed"

    # Configured secrets are redacted inside breaker.last_error.
    async def leak_secret() -> str:
        raise AuthConnectorError(
            source="github",
            message=f"Rejected token {settings.github_token}",
        )

    with pytest.raises(AuthConnectorError):
        await executor.run("github", leak_secret)
    last_error = executor.get_breaker("github").last_error
    assert last_error is not None
    assert settings.github_token not in last_error
    assert "[REDACTED]" in last_error

    executor.reset_all()
    assert executor.get_breaker("github").failure_count == 0
    assert executor.get_breaker("github").state == "closed"
