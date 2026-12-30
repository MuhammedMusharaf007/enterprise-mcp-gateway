"""Unit tests for EnterpriseMCPGateway and FastMCP tool registrations."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastmcp import Client

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import OpenCircuitError, TransientConnectorError
from mcp_gateway.models import (
    ConnectorHealthData,
    ConnectorHealthRecord,
    DeniedData,
    FetchRunbookInput,
    GatewayResponse,
    GitHubIssueRecord,
    GitHubSearchData,
    IncidentInvestigationResult,
    IncidentTicketData,
    MetricRecord,
    QueryIncidentMetricsInput,
    RunbookData,
    SearchGitHubIssuesInput,
    TelemetryData,
    TelemetrySummary,
)
from mcp_gateway.server import EnterpriseMCPGateway, mcp, reset_gateway, set_gateway


def _fast_settings(mock_settings: GatewaySettings, **updates: Any) -> GatewaySettings:
    params: dict[str, Any] = {
        "retry_base_delay_seconds": 0.0,
        "retry_jitter_seconds": 0.0,
    }
    params.update(updates)
    return mock_settings.model_copy(update=params)


class _FailingTelemetryConnector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def query_incident_metrics(self, req: QueryIncidentMetricsInput) -> TelemetryData:
        raise self._exc

    async def health_check(self) -> ConnectorHealthRecord:
        raise self._exc


class _FailingGitHubConnector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def search_issues(
        self,
        req: SearchGitHubIssuesInput,
        repo: str | None = None,
    ) -> GitHubSearchData:
        raise self._exc

    async def health_check(self) -> ConnectorHealthRecord:
        raise self._exc


class _FailingRunbookConnector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def fetch_runbook(self, req: FetchRunbookInput) -> RunbookData:
        raise self._exc

    async def health_check(self) -> ConnectorHealthRecord:
        raise self._exc


class _SlowGitHubConnector:
    async def search_issues(
        self,
        req: SearchGitHubIssuesInput,
        repo: str | None = None,
    ) -> GitHubSearchData:
        await asyncio.sleep(2.0)
        raise AssertionError("Should have timed out before returning")

    async def health_check(self) -> ConnectorHealthRecord:
        await asyncio.sleep(2.0)
        raise AssertionError("Should have timed out before returning")


class _OversizedTelemetryConnector:
    async def query_incident_metrics(self, req: QueryIncidentMetricsInput) -> TelemetryData:
        records = [
            MetricRecord(
                id=idx,
                service_name=req.service_name,
                recorded_at="2026-12-30T10:00:00Z",
                p50_ms=40.0,
                p95_ms=200.0,
                p99_ms=1900.0,
                error_rate_pct=4.5,
                request_rate_rps=120.0,
                sla_breached=True,
                region="us-east-1",
                deployment_sha="f9e8d7c",
                notes="Detailed telemetry annotation " + ("x" * 180),
            )
            for idx in range(50)
        ]
        return TelemetryData(
            service_name=req.service_name,
            window_hours=req.window_hours,
            limit_applied=50,
            truncated=False,
            summary=TelemetrySummary(
                record_count=50,
                max_p99_ms=1900.0,
                avg_error_rate_pct=4.5,
                sla_breach_count=50,
                latest_deployment_sha="f9e8d7c",
            ),
            metrics=records,
        )

    async def health_check(self) -> ConnectorHealthRecord:
        return ConnectorHealthRecord(
            source="telemetry_db",
            mode="mock",
            healthy=True,
            circuit_state="closed",
            recent_failure_count=0,
            latency_ms=1,
        )


class _OversizedGitHubConnector:
    async def search_issues(
        self,
        req: SearchGitHubIssuesInput,
        repo: str | None = None,
    ) -> GitHubSearchData:
        items = [
            GitHubIssueRecord(
                number=400 + idx,
                kind="pr",
                title=f"PR #{400 + idx} checkout-api change referencing f9e8d7c",
                state="open",
                repo="acme-corp/commerce-platform",
                author="dev",
                labels=["latency"],
                created_at="2026-12-30T08:00:00Z",
                updated_at="2026-12-30T09:00:00Z",
                url=f"https://github.com/acme-corp/commerce-platform/pull/{400 + idx}",
                commit_sha="f9e8d7c" if idx == 0 else f"abc{idx:04d}",
                summary="Long PR summary " + ("y" * 450),
            )
            for idx in range(15)
        ]
        return GitHubSearchData(
            query=req.query,
            repo="acme-corp/commerce-platform",
            state=req.state,
            total_matched=15,
            truncated=False,
            items=items,
        )

    async def health_check(self) -> ConnectorHealthRecord:
        return ConnectorHealthRecord(
            source="github",
            mode="mock",
            healthy=True,
            circuit_state="closed",
            recent_failure_count=0,
            latency_ms=1,
        )


class _OversizedRunbookConnector:
    async def fetch_runbook(self, req: FetchRunbookInput) -> RunbookData:
        body = "## Rollback Checklist\n" + ("Check latency metrics and rollback.\n" * 180)
        return RunbookData(
            id="rb-checkout-latency",
            title="Checkout API Latency Rollback",
            service="checkout-api",
            owner="checkout-sre",
            escalation_channel="#inc-checkout",
            last_updated="2026-12-29",
            tags=["checkout", "latency"],
            truncated=False,
            content_chars=len(body),
            steps_markdown=body,
        )

    async def health_check(self) -> ConnectorHealthRecord:
        return ConnectorHealthRecord(
            source="runbooks",
            mode="mock",
            healthy=True,
            circuit_state="closed",
            recent_failure_count=0,
            latency_ms=1,
        )


async def test_all_read_tools_and_health(mock_settings: GatewaySettings) -> None:
    gateway = EnterpriseMCPGateway(settings=_fast_settings(mock_settings))

    metrics_resp = await gateway.query_incident_metrics("checkout-api", window_hours=24, limit=20)
    assert metrics_resp.status == "ok"
    assert isinstance(metrics_resp.data, TelemetryData)
    assert metrics_resp.data.summary.record_count > 0

    gh_resp = await gateway.search_github_issues("checkout-api", state="all", limit=10)
    assert gh_resp.status == "ok"
    assert isinstance(gh_resp.data, GitHubSearchData)
    assert any(item.number == 482 for item in gh_resp.data.items)

    rb_resp = await gateway.fetch_runbook("checkout-api", max_chars=2000)
    assert rb_resp.status == "ok"
    assert isinstance(rb_resp.data, RunbookData)
    assert rb_resp.data.id == "rb-checkout-latency"

    health_resp = await gateway.check_connector_health()
    assert health_resp.status == "ok"
    assert isinstance(health_resp.data, ConnectorHealthData)
    assert len(health_resp.data.connectors) == 3
    assert all(record.healthy for record in health_resp.data.connectors)

    entries = gateway.audit_logger.read_entries()
    assert len(entries) == 4
    assert {entry.tool_name for entry in entries} == {
        "query_incident_metrics",
        "search_github_issues",
        "fetch_runbook",
        "check_connector_health",
    }


async def test_investigate_incident_correlates_checkout_api(
    mock_settings: GatewaySettings,
) -> None:
    gateway = EnterpriseMCPGateway(settings=_fast_settings(mock_settings))

    resp = await gateway.investigate_incident("checkout-api", window_hours=24)

    assert resp.status == "ok"
    assert resp.latency_ms < 500
    assert len(resp.model_dump_json().encode("utf-8")) < 10_240
    assert isinstance(resp.data, IncidentInvestigationResult)
    assert resp.data.failed_sources == []
    assert resp.data.correlation is not None
    assert resp.data.correlation.suspected_commit_sha == "f9e8d7c"
    assert 482 in resp.data.correlation.linked_pr_numbers
    assert resp.data.correlation.recommended_runbook_id == "rb-checkout-latency"
    assert resp.data.runbook is not None
    assert resp.data.runbook.content_chars > 500
    assert len(resp.data.runbook.steps_markdown) > 500
    assert "checkout-api" in resp.data.correlation.summary


async def test_investigate_incident_degrades_gracefully_on_single_failure(
    mock_settings: GatewaySettings,
) -> None:
    failing_gh = _FailingGitHubConnector(
        TransientConnectorError(
            source="github",
            error_code="RATE_LIMITED",
            message="HTTP 429 rate limit exceeded",
            status_code=429,
        )
    )
    gateway = EnterpriseMCPGateway(settings=_fast_settings(mock_settings), github=failing_gh)  # type: ignore[arg-type]

    resp = await gateway.investigate_incident("checkout-api")

    assert resp.status == "degraded"
    assert isinstance(resp.data, IncidentInvestigationResult)
    assert resp.data.failed_sources == ["github"]
    assert resp.data.telemetry is not None
    assert resp.data.runbook is not None
    assert resp.data.github is None
    assert resp.source_statuses["github"].state == "error"
    assert resp.source_statuses["github"].error_code == "RATE_LIMITED"
    assert resp.source_statuses["telemetry_db"].state == "healthy"
    assert resp.source_statuses["runbooks"].state == "healthy"
    assert any("failed_source: github" in warning for warning in resp.warnings)


async def test_investigate_incident_all_three_fail_returns_error(
    mock_settings: GatewaySettings,
) -> None:
    gateway = EnterpriseMCPGateway(
        settings=_fast_settings(mock_settings),
        telemetry=_FailingTelemetryConnector(  # type: ignore[arg-type]
            OpenCircuitError(source="telemetry_db", message="circuit open")
        ),
        github=_FailingGitHubConnector(  # type: ignore[arg-type]
            TransientConnectorError(
                source="github",
                error_code="HTTP_500",
                message="server error",
                status_code=500,
            )
        ),
        runbooks=_FailingRunbookConnector(  # type: ignore[arg-type]
            TransientConnectorError(
                source="runbooks",
                error_code="HTTP_503",
                message="service unavailable",
                status_code=503,
            )
        ),
    )

    resp = await gateway.investigate_incident("checkout-api")

    assert resp.status == "error"
    assert isinstance(resp.data, IncidentInvestigationResult)
    assert resp.data.failed_sources == ["telemetry_db", "github", "runbooks"]
    assert resp.source_statuses["telemetry_db"].state == "open_circuit"
    assert resp.source_statuses["github"].state == "error"
    assert resp.source_statuses["runbooks"].state == "error"
    assert len(resp.warnings) == 3


async def test_investigate_incident_enforces_connector_timeout(
    mock_settings: GatewaySettings,
) -> None:
    tight_settings = _fast_settings(mock_settings, connector_timeout_seconds=0.05)
    gateway = EnterpriseMCPGateway(
        settings=tight_settings,
        github=_SlowGitHubConnector(),  # type: ignore[arg-type]
    )

    resp = await gateway.investigate_incident("checkout-api")

    assert resp.status == "degraded"
    assert resp.source_statuses["github"].error_code == "TIMEOUT"
    assert any("timed out" in warning.lower() for warning in resp.warnings)


async def test_payload_cap_enforcement_trims_oversized_responses(
    mock_settings: GatewaySettings,
) -> None:
    capped_settings = _fast_settings(mock_settings, max_payload_bytes=2048)
    gateway = EnterpriseMCPGateway(
        settings=capped_settings,
        telemetry=_OversizedTelemetryConnector(),  # type: ignore[arg-type]
        github=_OversizedGitHubConnector(),  # type: ignore[arg-type]
        runbooks=_OversizedRunbookConnector(),  # type: ignore[arg-type]
    )

    inv_resp = await gateway.investigate_incident("checkout-api")
    assert len(inv_resp.model_dump_json().encode("utf-8")) <= 2048
    assert any("truncated" in w.lower() for w in inv_resp.warnings)

    tel_resp = await gateway.query_incident_metrics("checkout-api", limit=50)
    assert len(tel_resp.model_dump_json().encode("utf-8")) <= 2048
    assert isinstance(tel_resp.data, TelemetryData)
    assert tel_resp.data.truncated is True

    gh_resp = await gateway.search_github_issues("checkout-api", limit=15)
    assert len(gh_resp.model_dump_json().encode("utf-8")) <= 2048
    assert isinstance(gh_resp.data, GitHubSearchData)
    assert gh_resp.data.truncated is True

    rb_resp = await gateway.fetch_runbook("checkout-api", max_chars=4000)
    assert len(rb_resp.model_dump_json().encode("utf-8")) <= 2048
    assert isinstance(rb_resp.data, RunbookData)
    assert rb_resp.data.truncated is True


async def test_create_incident_ticket_rbac_viewer_denied_and_oncall_allowed(
    mock_settings: GatewaySettings,
) -> None:
    viewer_settings = _fast_settings(mock_settings, user_role="viewer")
    viewer_gw = EnterpriseMCPGateway(settings=viewer_settings)
    denied = await viewer_gw.create_incident_ticket(
        service_name="checkout-api",
        severity="sev1",
        summary="Checkout latency spike",
    )
    assert denied.status == "denied"
    assert isinstance(denied.data, DeniedData)
    assert denied.data.current_role == "viewer"
    assert denied.data.required_roles == ["oncall_engineer", "admin"]
    assert denied.data.tool_name == "create_incident_ticket"
    audit_entries = viewer_gw.audit_logger.read_entries()
    assert len(audit_entries) == 1
    assert audit_entries[0].decision == "deny"
    assert audit_entries[0].status == "denied"

    oncall_settings = _fast_settings(mock_settings, user_role="oncall_engineer")
    oncall_gw = EnterpriseMCPGateway(settings=oncall_settings)
    allowed = await oncall_gw.create_incident_ticket(
        service_name="checkout-api",
        severity="sev1",
        summary="Checkout latency spike after deploy f9e8d7c",
    )
    assert allowed.status == "ok"
    assert isinstance(allowed.data, IncidentTicketData)
    assert allowed.data.ticket_id.startswith("INC-")
    assert allowed.data.status == "simulated"
    assert allowed.data.created_by_role == "oncall_engineer"


async def test_unexpected_exception_sanitized_without_traceback_or_secrets(
    mock_settings: GatewaySettings,
) -> None:
    secret_token = "ghp_superSecretTokenValue9876543210"
    secret_settings = _fast_settings(mock_settings, github_token=secret_token)
    boom = RuntimeError(
        "Traceback (most recent call last):\n"
        '  File "/app/internal/client.py", line 42, in call\n'
        f"RuntimeError: boom using token {secret_token}"
    )
    gateway = EnterpriseMCPGateway(
        settings=secret_settings,
        github=_FailingGitHubConnector(boom),  # type: ignore[arg-type]
    )

    resp = await gateway.search_github_issues("checkout-api")
    serialized = resp.model_dump_json()

    assert resp.status == "error"
    assert resp.source_statuses["github"].error_code == "INTERNAL_ERROR"
    assert "Traceback (most recent call last)" not in serialized
    assert "/app/internal/client.py" not in serialized
    assert secret_token not in serialized

    audit_raw = secret_settings.audit_log_path.read_text(encoding="utf-8")
    assert "Traceback (most recent call last)" not in audit_raw
    assert "/app/internal/client.py" not in audit_raw
    assert secret_token not in audit_raw


def _extract_tool_payload(call_result: Any) -> dict[str, Any]:
    """Normalize FastMCP CallToolResult across v2/v3/v4 client APIs."""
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


async def test_fastmcp_lists_and_invokes_all_six_tools(mock_settings: GatewaySettings) -> None:
    set_gateway(EnterpriseMCPGateway(settings=_fast_settings(mock_settings)))
    try:
        async with Client(mcp) as client:
            tools = await client.list_tools()
            tool_names = {tool.name for tool in tools}
            assert tool_names == {
                "query_incident_metrics",
                "search_github_issues",
                "fetch_runbook",
                "investigate_incident",
                "check_connector_health",
                "create_incident_ticket",
            }

            result = await client.call_tool(
                "investigate_incident",
                {"service_name": "checkout-api", "window_hours": 24},
            )
            payload = _extract_tool_payload(result)
            validated = GatewayResponse.model_validate(payload)
            assert validated.status == "ok"
            assert isinstance(validated.data, IncidentInvestigationResult)
            assert validated.data.correlation is not None
            assert validated.data.correlation.suspected_commit_sha == "f9e8d7c"
    finally:
        reset_gateway()
