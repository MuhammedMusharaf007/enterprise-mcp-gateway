"""Unit tests for the operational runbooks connector."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import (
    AuthConnectorError,
    NotFoundConnectorError,
    TransientConnectorError,
)
from mcp_gateway.connectors.runbook_connector import (
    RunbookConnector,
    parse_runbook_markdown,
    truncate_markdown,
)
from mcp_gateway.models import FetchRunbookInput


def _live_settings(
    mock_settings: GatewaySettings,
    *,
    notion_api_key: str = "ntn_testnotionkey1234567890",
    notion_database_id: str = "db-runbooks-123",
) -> GatewaySettings:
    return mock_settings.model_copy(
        update={
            "gateway_mode": "live",
            "notion_api_key": notion_api_key,
            "notion_database_id": notion_database_id,
            "connector_timeout_seconds": 1.0,
        }
    )


def test_parse_runbook_markdown_frontmatter() -> None:
    content = (
        "---\n"
        "id: rb-demo\n"
        'title: "Demo Rollback"\n'
        "service: checkout-api\n"
        "owner: platform-oncall\n"
        "escalation_channel: #inc-checkout\n"
        "last_updated: 2026-12-20\n"
        "tags: latency, rollback, sev1\n"
        "---\n\n"
        "# Steps\n"
        "1. Check dashboards.\n"
    )
    meta, body = parse_runbook_markdown(content, fallback_id="fallback")
    assert meta["id"] == "rb-demo"
    assert meta["title"] == "Demo Rollback"
    assert meta["service"] == "checkout-api"
    assert meta["tags"] == ["latency", "rollback", "sev1"]
    assert body.startswith("# Steps")


def test_truncate_markdown_bounds() -> None:
    long_text = "\n".join(f"Step {i}: verify checkout latency and pool metrics." for i in range(60))
    truncated, was_truncated = truncate_markdown(long_text, max_chars=500)
    assert was_truncated is True
    assert len(truncated) <= 500
    assert "[truncated]" in truncated

    full_text, was_truncated_full = truncate_markdown("Short runbook body.", max_chars=500)
    assert was_truncated_full is False
    assert full_text == "Short runbook body."


async def test_mock_fetch_checkout_runbook_and_truncation(
    mock_settings: GatewaySettings,
) -> None:
    connector = RunbookConnector(mock_settings)

    short_rb = await connector.fetch_runbook(
        FetchRunbookInput(service_or_topic="checkout-api", max_chars=500)
    )
    assert short_rb.id == "rb-checkout-latency"
    assert short_rb.service == "checkout-api"
    assert short_rb.truncated is True
    assert short_rb.content_chars == len(short_rb.steps_markdown)
    assert len(short_rb.steps_markdown) <= 500
    assert "[truncated]" in short_rb.steps_markdown

    large_rb = await connector.fetch_runbook(
        FetchRunbookInput(service_or_topic="checkout-api", max_chars=4000)
    )
    assert large_rb.id == "rb-checkout-latency"
    assert large_rb.content_chars == len(large_rb.steps_markdown)
    assert large_rb.content_chars > short_rb.content_chars
    assert len(large_rb.steps_markdown) <= 4000


async def test_mock_fetch_unknown_topic_raises_not_found(mock_settings: GatewaySettings) -> None:
    connector = RunbookConnector(mock_settings)
    with pytest.raises(NotFoundConnectorError) as exc_info:
        await connector.fetch_runbook(
            FetchRunbookInput(service_or_topic="nonexistent-service-xyz")
        )
    assert exc_info.value.source == "runbooks"
    assert exc_info.value.error_code == "RUNBOOK_NOT_FOUND"


async def test_live_mode_missing_credentials_raises_auth_error(
    mock_settings: GatewaySettings,
) -> None:
    connector = RunbookConnector(_live_settings(mock_settings, notion_api_key=""))
    with pytest.raises(AuthConnectorError) as exc_info:
        await connector.fetch_runbook(FetchRunbookInput(service_or_topic="checkout-api"))
    assert exc_info.value.error_code == "MISSING_CREDENTIALS"
    assert connector._recent_failure_count == 1

    connector_no_db = RunbookConnector(_live_settings(mock_settings, notion_database_id=""))
    with pytest.raises(AuthConnectorError):
        await connector_no_db.fetch_runbook(FetchRunbookInput(service_or_topic="checkout-api"))


async def test_live_mode_query_and_blocks_via_mock_transport(
    mock_settings: GatewaySettings,
) -> None:
    secret = "ntn_supersecretvalue12345"
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(f"{request.method} {request.url.path}")
        assert request.headers["Notion-Version"] == "2022-06-28"
        assert request.headers["Authorization"] == f"Bearer {secret}"

        if request.url.path == "/v1/databases/db-runbooks-123/query":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "id": "page-checkout-001",
                            "last_edited_time": "2026-12-30T08:00:00Z",
                            "properties": {
                                "Title": {
                                    "type": "title",
                                    "title": [{"plain_text": "Checkout Latency Rollback"}],
                                },
                                "ID": {
                                    "type": "rich_text",
                                    "rich_text": [{"plain_text": "rb-checkout-latency"}],
                                },
                                "Service": {
                                    "type": "select",
                                    "select": {"name": "checkout-api"},
                                },
                                "Owner": {
                                    "type": "rich_text",
                                    "rich_text": [{"plain_text": "checkout-sre"}],
                                },
                                "Escalation Channel": {
                                    "type": "rich_text",
                                    "rich_text": [{"plain_text": "#inc-checkout"}],
                                },
                                "Tags": {
                                    "type": "multi_select",
                                    "multi_select": [{"name": "latency"}, {"name": "rollback"}],
                                },
                            },
                        }
                    ]
                },
            )
        if request.url.path == "/v1/blocks/page-checkout-001/children":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "type": "heading_2",
                            "heading_2": {"rich_text": [{"plain_text": "Immediate Mitigation"}]},
                        },
                        {
                            "type": "numbered_list_item",
                            "numbered_list_item": {
                                "rich_text": [{"plain_text": f"Revert bad PR (key {secret})."}]
                            },
                        },
                        {
                            "type": "paragraph",
                            "paragraph": {
                                "rich_text": [
                                    {"plain_text": "Confirm p99 latency drops under 400ms. " * 20}
                                ]
                            },
                        },
                    ]
                },
            )
        return httpx.Response(404, json={"message": "unexpected path"})

    settings = _live_settings(mock_settings, notion_api_key=secret)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = RunbookConnector(settings, http_client=client)
        result = await connector.fetch_runbook(
            FetchRunbookInput(service_or_topic="checkout-api", max_chars=500)
        )

    assert seen_paths == [
        "POST /v1/databases/db-runbooks-123/query",
        "GET /v1/blocks/page-checkout-001/children",
    ]
    assert result.id == "rb-checkout-latency"
    assert result.owner == "checkout-sre"
    assert result.escalation_channel == "#inc-checkout"
    assert result.tags == ["latency", "rollback"]
    assert result.truncated is True
    assert result.content_chars == len(result.steps_markdown)
    assert len(result.steps_markdown) <= 500
    assert secret not in result.steps_markdown
    assert "## Immediate Mitigation" in result.steps_markdown


@pytest.mark.parametrize(
    ("status_code", "expected_exc"),
    [
        (401, AuthConnectorError),
        (403, AuthConnectorError),
        (429, TransientConnectorError),
        (502, TransientConnectorError),
    ],
)
async def test_live_mode_http_error_mapping(
    mock_settings: GatewaySettings,
    status_code: int,
    expected_exc: type[Exception],
) -> None:
    secret = "ntn_secretshouldnotleak999"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json={"message": f"Unauthorized {secret}"})

    settings = _live_settings(mock_settings, notion_api_key=secret)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = RunbookConnector(settings, http_client=client)
        with pytest.raises(expected_exc) as exc_info:
            await connector.fetch_runbook(FetchRunbookInput(service_or_topic="checkout-api"))

    assert secret not in str(exc_info.value)
    assert connector._recent_failure_count == 1


async def test_live_mode_timeout_maps_to_transient_error(mock_settings: GatewaySettings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    settings = _live_settings(mock_settings)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = RunbookConnector(settings, http_client=client)
        with pytest.raises(TransientConnectorError) as exc_info:
            await connector.fetch_runbook(FetchRunbookInput(service_or_topic="checkout-api"))

    assert exc_info.value.error_code == "TIMEOUT"
    assert connector._recent_failure_count == 1


async def test_health_check_mock_and_live(mock_settings: GatewaySettings, tmp_path: Path) -> None:
    mock_health = await RunbookConnector(mock_settings).health_check()
    assert mock_health.source == "runbooks"
    assert mock_health.mode == "mock"
    assert mock_health.healthy is True

    empty_dir = tmp_path / "no_runbooks"
    empty_dir.mkdir()
    unhealthy_mock = await RunbookConnector(
        mock_settings.model_copy(update={"fixtures_dir": empty_dir})
    ).health_check()
    assert unhealthy_mock.healthy is False
    assert unhealthy_mock.last_error is not None

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"object": "database", "id": "db-runbooks-123"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as client:
        live_health = await RunbookConnector(
            _live_settings(mock_settings),
            http_client=client,
        ).health_check()
    assert live_health.mode == "live"
    assert live_health.healthy is True

    no_cred_health = await RunbookConnector(
        _live_settings(mock_settings, notion_api_key="")
    ).health_check()
    assert no_cred_health.healthy is False
    assert no_cred_health.last_error is not None
