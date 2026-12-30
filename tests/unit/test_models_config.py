"""Unit tests for Pydantic models, GatewaySettings, and secret redaction."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.models import (
    CreateIncidentTicketInput,
    DeniedData,
    FetchRunbookInput,
    GatewayResponse,
    InvestigateIncidentInput,
    QueryIncidentMetricsInput,
    SearchGitHubIssuesInput,
    SourceStatus,
    TelemetryData,
    TelemetrySummary,
)


class TestInputValidation:
    def test_query_incident_metrics_bounds_and_extra_forbid(self) -> None:
        valid = QueryIncidentMetricsInput(service_name="checkout-api", window_hours=24, limit=20)
        assert valid.service_name == "checkout-api"

        with pytest.raises(ValidationError):
            QueryIncidentMetricsInput(service_name="checkout-api", window_hours=0)
        with pytest.raises(ValidationError):
            QueryIncidentMetricsInput(service_name="checkout-api", window_hours=169)
        with pytest.raises(ValidationError):
            QueryIncidentMetricsInput(service_name="checkout-api", limit=0)
        with pytest.raises(ValidationError):
            QueryIncidentMetricsInput(service_name="checkout-api", limit=51)
        with pytest.raises(ValidationError):
            QueryIncidentMetricsInput(service_name="checkout-api", unknown_field="nope")  # type: ignore[call-arg]

    def test_search_github_issues_bounds_and_extra_forbid(self) -> None:
        valid = SearchGitHubIssuesInput(query="checkout-api", state="open", limit=10)
        assert valid.state == "open"

        with pytest.raises(ValidationError):
            SearchGitHubIssuesInput(query="checkout-api", limit=0)
        with pytest.raises(ValidationError):
            SearchGitHubIssuesInput(query="checkout-api", limit=21)
        with pytest.raises(ValidationError):
            SearchGitHubIssuesInput(query="checkout-api", state="invalid")  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            SearchGitHubIssuesInput(query="checkout-api", extra_arg=True)  # type: ignore[call-arg]

    def test_fetch_runbook_bounds_and_extra_forbid(self) -> None:
        valid = FetchRunbookInput(service_or_topic="checkout-api", max_chars=2000)
        assert valid.max_chars == 2000

        with pytest.raises(ValidationError):
            FetchRunbookInput(service_or_topic="checkout-api", max_chars=499)
        with pytest.raises(ValidationError):
            FetchRunbookInput(service_or_topic="checkout-api", max_chars=4001)
        with pytest.raises(ValidationError):
            FetchRunbookInput(service_or_topic="checkout-api", foo="bar")  # type: ignore[call-arg]

    def test_investigate_incident_bounds_and_extra_forbid(self) -> None:
        valid = InvestigateIncidentInput(service_name="checkout-api", window_hours=72)
        assert valid.window_hours == 72

        with pytest.raises(ValidationError):
            InvestigateIncidentInput(service_name="checkout-api", window_hours=0)
        with pytest.raises(ValidationError):
            InvestigateIncidentInput(service_name="checkout-api", window_hours=73)
        with pytest.raises(ValidationError):
            InvestigateIncidentInput(service_name="checkout-api", unexpected=1)  # type: ignore[call-arg]

    def test_create_incident_ticket_summary_len_and_extra_forbid(self) -> None:
        valid = CreateIncidentTicketInput(
            service_name="checkout-api",
            severity="sev1",
            summary="Latency spike above SLA threshold",
        )
        assert valid.severity == "sev1"

        with pytest.raises(ValidationError):
            CreateIncidentTicketInput(service_name="checkout-api", severity="sev1", summary="tiny")
        with pytest.raises(ValidationError):
            CreateIncidentTicketInput(
                service_name="checkout-api",
                severity="sev1",
                summary="x" * 501,
            )
        with pytest.raises(ValidationError):
            CreateIncidentTicketInput(
                service_name="checkout-api",
                severity="sev1",
                summary="Valid summary message",
                injected="bad",  # type: ignore[call-arg]
            )


class TestGatewaySettings:
    def test_defaults_and_allowed_repos(self) -> None:
        settings = GatewaySettings(
            github_repo="acme-corp/commerce-platform",
            github_allowed_repos="acme-corp/payments, acme-corp/auth, , acme-corp/payments ",
        )
        assert settings.gateway_mode == "mock"
        assert settings.user_role == "oncall_engineer"
        assert settings.connector_timeout_seconds == 3.0
        assert settings.max_payload_bytes == 9500
        assert settings.resolved_telemetry_db_path() == settings.fixtures_dir / "telemetry.db"
        assert settings.get_allowed_github_repos() == {
            "acme-corp/commerce-platform",
            "acme-corp/payments",
            "acme-corp/auth",
        }

    def test_redact_secrets_configured_and_patterns(self) -> None:
        settings = GatewaySettings(
            postgres_dsn="postgresql://svc:superpass@db.internal:5432/telemetry",
            github_token="my-configured-gh-token-123",
            notion_api_key="my-notion-key-456",
        )
        raw = (
            "dsn=postgresql://svc:superpass@db.internal:5432/telemetry "
            "gh=my-configured-gh-token-123 notion=my-notion-key-456 "
            "pat=ghp_1234567890abcdef1234567890abcdef "
            "auth='Bearer abcdefghijklmnopqrstuvwxyz1234'"
        )
        redacted = redact_secrets(raw, settings)
        assert "superpass" not in redacted
        assert "my-configured-gh-token-123" not in redacted
        assert "my-notion-key-456" not in redacted
        assert "ghp_1234567890abcdef1234567890abcdef" not in redacted
        assert "abcdefghijklmnopqrstuvwxyz1234" not in redacted


class TestGatewayResponseRoundtrip:
    def test_telemetry_response_json_roundtrip(self) -> None:
        original = GatewayResponse(
            status="ok",
            latency_ms=12,
            sources_queried=["telemetry_db"],
            source_statuses={"telemetry_db": SourceStatus(state="healthy", latency_ms=10)},
            data=TelemetryData(
                service_name="checkout-api",
                window_hours=24,
                limit_applied=20,
                truncated=False,
                summary=TelemetrySummary(
                    record_count=0,
                    max_p99_ms=None,
                    avg_error_rate_pct=None,
                    sla_breach_count=0,
                    latest_deployment_sha=None,
                ),
                metrics=[],
            ),
            warnings=[],
        )
        raw_json = original.model_dump_json()
        restored = GatewayResponse.model_validate_json(raw_json)
        assert restored == original
        assert isinstance(restored.data, TelemetryData)

    def test_denied_response_json_roundtrip(self) -> None:
        original = GatewayResponse(
            status="denied",
            latency_ms=1,
            sources_queried=[],
            source_statuses={},
            data=DeniedData(
                reason="Role viewer denied",
                required_roles=["oncall_engineer", "admin"],
                current_role="viewer",
                tool_name="create_incident_ticket",
            ),
            warnings=["Denied"],
        )
        restored = GatewayResponse.model_validate_json(original.model_dump_json())
        assert restored.status == "denied"
        assert isinstance(restored.data, DeniedData)
        assert restored.data.current_role == "viewer"
