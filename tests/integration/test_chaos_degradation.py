"""End-to-end integration tests for chaos degradation, circuit breakers, RBAC, and audit logs."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest
from fastmcp import Client

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import AuthConnectorError, TransientConnectorError
from mcp_gateway.models import (
    ConnectorHealthData,
    ConnectorHealthRecord,
    DeniedData,
    FetchRunbookInput,
    GatewayResponse,
    GitHubSearchData,
    IncidentInvestigationResult,
    QueryIncidentMetricsInput,
    RunbookData,
    SearchGitHubIssuesInput,
    TelemetryData,
)
from mcp_gateway.resilience import ResilientExecutor, chaos_override
from mcp_gateway.server import EnterpriseMCPGateway, mcp, reset_gateway, set_gateway


class _CountingGitHubConnector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc
        self.calls = 0

    async def search_issues(
        self,
        req: SearchGitHubIssuesInput,
        repo: str | None = None,
    ) -> GitHubSearchData:
        self.calls += 1
        raise self._exc

    async def health_check(self) -> ConnectorHealthRecord:
        return ConnectorHealthRecord(
            source="github",
            mode="mock",
            healthy=True,
            circuit_state="closed",
            recent_failure_count=0,
            latency_ms=1,
        )


class _LeakyTelemetryConnector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def query_incident_metrics(self, req: QueryIncidentMetricsInput) -> TelemetryData:
        raise self._exc

    async def health_check(self) -> ConnectorHealthRecord:
        raise self._exc


class _LeakyRunbookConnector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def fetch_runbook(self, req: FetchRunbookInput) -> RunbookData:
        raise self._exc

    async def health_check(self) -> ConnectorHealthRecord:
        raise self._exc


def _extract_tool_payload(call_result: Any) -> dict[str, Any]:
    structured = getattr(call_result, "structured_content", None)
    if isinstance(structured, dict):
        if "result" in structured and isinstance(structured["result"], dict):
            return structured["result"]
        return structured
    data = getattr(call_result, "data", None)
    if isinstance(data, dict):
        return data
    if hasattr(call_result, "content") and call_result.content:
        text = getattr(call_result.content[0], "text", None)
        if isinstance(text, str):
            return json.loads(text)
    if isinstance(call_result, list) and call_result:
        text = getattr(call_result[0], "text", None)
        if isinstance(text, str):
            return json.loads(text)
    raise AssertionError(f"Unsupported FastMCP tool result format: {type(call_result)!r}")


async def test_chaos_github_rate_limit_env_degrades_gracefully(
    integration_settings: GatewaySettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CHAOS_FAULT_SOURCE", "github")
    monkeypatch.setenv("CHAOS_FAULT_TYPE", "rate_limit")
    settings = GatewaySettings(
        gateway_mode=integration_settings.gateway_mode,
        user_role=integration_settings.user_role,
        fixtures_dir=integration_settings.fixtures_dir,
        telemetry_db_path=integration_settings.telemetry_db_path,
        mock_latency_ms=0,
        connector_timeout_seconds=1.0,
        retry_max_attempts=2,
        retry_base_delay_seconds=0.0,
        retry_jitter_seconds=0.0,
        audit_log_path=integration_settings.audit_log_path,
    )
    gateway = EnterpriseMCPGateway(settings=settings)

    resp = await gateway.investigate_incident("checkout-api")

    assert resp.status == "degraded"
    assert isinstance(resp.data, IncidentInvestigationResult)
    assert resp.data.failed_sources == ["github"]
    assert resp.data.telemetry is not None
    assert resp.data.runbook is not None
    assert resp.data.runbook.content_chars > 500
    assert resp.data.github is None
    assert resp.source_statuses["github"].state == "error"
    assert resp.source_statuses["telemetry_db"].state == "healthy"
    assert resp.source_statuses["runbooks"].state == "healthy"
    assert any("github" in w.lower() and "failed_source:" in w for w in resp.warnings)

    entries = gateway.audit_logger.read_entries()
    assert len(entries) == 1
    assert entries[0].decision == "allow"
    assert entries[0].degraded is True
    assert entries[0].failed_sources == ["github"]
    assert entries[0].status == "degraded"


async def test_chaos_telemetry_timeout_degrades_gracefully(
    integration_settings: GatewaySettings,
) -> None:
    settings = integration_settings.model_copy(
        update={
            "connector_timeout_seconds": 0.05,
            "chaos_fault_source": "telemetry_db",
            "chaos_fault_type": "timeout",
        }
    )
    sleeps: list[float] = []

    async def _fast_sleep(delay: float) -> None:
        sleeps.append(delay)
        import asyncio

        await asyncio.sleep(delay)

    executor = ResilientExecutor(settings=settings, sleep_fn=_fast_sleep)
    gateway = EnterpriseMCPGateway(settings=settings, executor=executor)

    resp = await gateway.investigate_incident("checkout-api")

    assert resp.status == "degraded"
    assert isinstance(resp.data, IncidentInvestigationResult)
    assert resp.data.failed_sources == ["telemetry_db"]
    assert resp.source_statuses["telemetry_db"].error_code == "TIMEOUT"
    assert resp.data.github is not None
    assert resp.data.runbook is not None


async def test_auth_error_does_not_retry_while_server_error_retries(
    integration_settings: GatewaySettings,
) -> None:
    auth_stub = _CountingGitHubConnector(
        AuthConnectorError(
            source="github",
            error_code="AUTH_ERROR",
            message="HTTP 401 unauthorized",
            status_code=401,
        )
    )
    auth_gw = EnterpriseMCPGateway(settings=integration_settings, github=auth_stub)  # type: ignore[arg-type]
    auth_resp = await auth_gw.search_github_issues("checkout-api")
    assert auth_resp.status == "error"
    assert auth_stub.calls == 1

    server_stub = _CountingGitHubConnector(
        TransientConnectorError(
            source="github",
            error_code="SERVER_ERROR",
            message="HTTP 500 internal error",
            status_code=500,
        )
    )
    server_gw = EnterpriseMCPGateway(settings=integration_settings, github=server_stub)  # type: ignore[arg-type]
    server_resp = await server_gw.search_github_issues("checkout-api")
    assert server_resp.status == "error"
    assert server_stub.calls == 3

    # Also verify via ChaosInjector + injected sleep_fn counts (0 retries on 401, 2 retries on 500).
    auth_sleeps: list[float] = []

    async def _record_auth_sleep(delay: float) -> None:
        auth_sleeps.append(delay)

    chaos_auth_settings = integration_settings.model_copy(
        update={"chaos_fault_source": "github", "chaos_fault_type": "auth_error"}
    )
    chaos_auth_gw = EnterpriseMCPGateway(
        settings=chaos_auth_settings,
        executor=ResilientExecutor(settings=chaos_auth_settings, sleep_fn=_record_auth_sleep),
    )
    res_auth = await chaos_auth_gw.search_github_issues("checkout-api")
    assert res_auth.status == "error"
    assert auth_sleeps == []

    server_sleeps: list[float] = []

    async def _record_server_sleep(delay: float) -> None:
        server_sleeps.append(delay)

    chaos_500_settings = integration_settings.model_copy(
        update={"chaos_fault_source": "github", "chaos_fault_type": "server_error"}
    )
    chaos_500_gw = EnterpriseMCPGateway(
        settings=chaos_500_settings,
        executor=ResilientExecutor(settings=chaos_500_settings, sleep_fn=_record_server_sleep),
    )
    res_500 = await chaos_500_gw.search_github_issues("checkout-api")
    assert res_500.status == "error"
    assert len(server_sleeps) == 2


async def test_chaos_slow_query_delays_but_succeeds(
    integration_settings: GatewaySettings,
) -> None:
    settings = integration_settings.model_copy(
        update={
            "chaos_fault_source": "runbooks",
            "chaos_fault_type": "slow_query",
            "chaos_slow_query_seconds": 0.06,
            "connector_timeout_seconds": 1.0,
        }
    )
    gateway = EnterpriseMCPGateway(settings=settings)

    start = time.perf_counter()
    resp = await gateway.fetch_runbook("checkout-api")
    elapsed_ms = (time.perf_counter() - start) * 1000

    assert resp.status == "ok"
    assert isinstance(resp.data, RunbookData)
    assert resp.data.id == "rb-checkout-latency"
    assert elapsed_ms >= 50.0


async def test_circuit_breaker_full_lifecycle_end_to_end(
    integration_settings: GatewaySettings,
    fake_clock: Any,
) -> None:
    executor = ResilientExecutor(settings=integration_settings, clock=fake_clock)
    gateway = EnterpriseMCPGateway(settings=integration_settings, executor=executor)

    with chaos_override("github", "server_error"):
        for _ in range(3):
            err_resp = await gateway.search_github_issues("checkout-api")
            assert err_resp.status == "error"

    breaker = executor.get_breaker("github")
    assert breaker.state == "open"
    assert breaker.failure_count == 3

    health_open = await gateway.check_connector_health()
    assert health_open.status == "degraded"
    assert isinstance(health_open.data, ConnectorHealthData)
    gh_health = next(c for c in health_open.data.connectors if c.source == "github")
    assert gh_health.circuit_state == "open"
    assert gh_health.healthy is False
    assert gh_health.recent_failure_count >= 3
    assert health_open.source_statuses["github"].state == "open_circuit"

    # 4th call fails fast in < 5 ms with open_circuit while healthy sources remain intact.
    t0 = time.perf_counter()
    fast_fail = await gateway.investigate_incident("checkout-api")
    total_ms = (time.perf_counter() - t0) * 1000
    assert fast_fail.status == "degraded"
    assert fast_fail.source_statuses["github"].state == "open_circuit"
    assert fast_fail.source_statuses["github"].latency_ms < 5
    assert total_ms < 500
    assert isinstance(fast_fail.data, IncidentInvestigationResult)
    assert fast_fail.data.telemetry is not None
    assert fast_fail.data.runbook is not None

    # Advance past cooldown -> half_open; fault cleared -> next call closes circuit.
    fake_clock.advance(integration_settings.circuit_breaker_cooldown_seconds + 0.1)
    assert breaker.state == "half_open"

    recovered = await gateway.search_github_issues("checkout-api")
    assert recovered.status == "ok"
    assert breaker.state == "closed"
    assert breaker.failure_count == 0

    health_closed = await gateway.check_connector_health()
    assert health_closed.status == "ok"
    assert isinstance(health_closed.data, ConnectorHealthData)
    gh_health_after = next(c for c in health_closed.data.connectors if c.source == "github")
    assert gh_health_after.circuit_state == "closed"
    assert gh_health_after.healthy is True


async def test_viewer_rbac_denied_gateway_and_fastmcp_logged_to_audit(
    integration_settings: GatewaySettings,
) -> None:
    viewer_settings = integration_settings.model_copy(update={"user_role": "viewer"})
    gateway = EnterpriseMCPGateway(settings=viewer_settings)

    direct = await gateway.create_incident_ticket(
        service_name="checkout-api",
        severity="sev1",
        summary="Checkout latency spike",
    )
    assert direct.status == "denied"
    assert isinstance(direct.data, DeniedData)

    set_gateway(gateway)
    try:
        async with Client(mcp) as client:
            result = await client.call_tool(
                "create_incident_ticket",
                {
                    "service_name": "checkout-api",
                    "severity": "sev2",
                    "summary": "Latency regression via MCP client",
                },
            )
            validated = GatewayResponse.model_validate(_extract_tool_payload(result))
            assert validated.status == "denied"
            assert isinstance(validated.data, DeniedData)
            assert validated.data.current_role == "viewer"
    finally:
        reset_gateway()

    entries = gateway.audit_logger.read_entries()
    assert len(entries) == 2
    assert all(entry.decision == "deny" for entry in entries)
    assert all(entry.status == "denied" for entry in entries)
    assert all(entry.user_role == "viewer" for entry in entries)


async def test_no_secret_or_traceback_leak_in_responses_or_audit_log(
    integration_settings: GatewaySettings,
) -> None:
    dsn_password = "s3cr3tDbPassword99"
    fake_dsn = f"postgresql://svc:{dsn_password}@db.internal:5432/telemetry"
    fake_gh = "ghp_FakeAuditToken9999999999999999"
    fake_notion = "ntn_FakeNotionKey8888888888888888"

    secret_settings = integration_settings.model_copy(
        update={
            "postgres_dsn": fake_dsn,
            "github_token": fake_gh,
            "notion_api_key": fake_notion,
        }
    )

    def _boom(secret_val: str) -> RuntimeError:
        return RuntimeError(
            "Traceback (most recent call last):\n"
            '  File "/opt/secret/client.py", line 17, in execute\n'
            f"RuntimeError: failed with {secret_val} / {fake_dsn}"
        )

    gateway = EnterpriseMCPGateway(
        settings=secret_settings,
        telemetry=_LeakyTelemetryConnector(_boom(fake_dsn)),  # type: ignore[arg-type]
        github=_CountingGitHubConnector(_boom(fake_gh)),  # type: ignore[arg-type]
        runbooks=_LeakyRunbookConnector(_boom(fake_notion)),  # type: ignore[arg-type]
    )

    responses = [
        await gateway.query_incident_metrics("checkout-api"),
        await gateway.search_github_issues("checkout-api"),
        await gateway.fetch_runbook("checkout-api"),
        await gateway.investigate_incident("checkout-api"),
        await gateway.check_connector_health(),
    ]

    forbidden = (
        fake_dsn,
        dsn_password,
        fake_gh,
        fake_notion,
        "Traceback (most recent call last)",
        'File "/opt/secret/client.py"',
    )
    for resp in responses:
        raw = resp.model_dump_json()
        for token in forbidden:
            assert token not in raw

    audit_raw = secret_settings.audit_log_path.read_text(encoding="utf-8")
    for token in forbidden:
        assert token not in audit_raw


async def test_fastmcp_end_to_end_chaos_degradation_smoke(
    integration_settings: GatewaySettings,
) -> None:
    gateway = EnterpriseMCPGateway(settings=integration_settings)
    set_gateway(gateway)
    try:
        with chaos_override("github", "rate_limit"):
            async with Client(mcp) as client:
                result = await client.call_tool(
                    "investigate_incident",
                    {"service_name": "checkout-api", "window_hours": 24},
                )
                validated = GatewayResponse.model_validate(_extract_tool_payload(result))
                assert validated.status == "degraded"
                assert isinstance(validated.data, IncidentInvestigationResult)
                assert validated.data.failed_sources == ["github"]
                assert validated.data.telemetry is not None
                assert validated.data.runbook is not None
                assert validated.data.runbook.content_chars > 500
    finally:
        reset_gateway()
