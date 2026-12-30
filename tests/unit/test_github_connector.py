"""Unit tests for the GitHub issues and PRs connector."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import (
    AuthConnectorError,
    TransientConnectorError,
    ValidationConnectorError,
)
from mcp_gateway.connectors.github_connector import (
    GitHubConnector,
    sanitize_issue_summary,
    validate_repo,
)
from mcp_gateway.models import SearchGitHubIssuesInput


def _live_settings(
    mock_settings: GatewaySettings,
    *,
    github_token: str = "ghp_testtoken1234567890",
    github_repo: str = "acme-corp/commerce-platform",
    github_allowed_repos: str = "",
) -> GatewaySettings:
    return mock_settings.model_copy(
        update={
            "gateway_mode": "live",
            "github_token": github_token,
            "github_repo": github_repo,
            "github_allowed_repos": github_allowed_repos,
            "connector_timeout_seconds": 1.0,
        }
    )


def test_validate_repo_allowlist_and_syntax() -> None:
    allowed = {"acme-corp/commerce-platform", "acme-corp/payments"}
    assert validate_repo("acme-corp/commerce-platform", allowed) == "acme-corp/commerce-platform"
    assert validate_repo("ACME-CORP/payments", allowed) == "ACME-CORP/payments"

    for bad_repo in (
        "evil-org/other-repo",
        "acme-corp",
        "acme-corp/a/b",
        "../secret/repo",
        "acme-corp/bad repo",
        "",
    ):
        with pytest.raises(ValidationConnectorError) as exc_info:
            validate_repo(bad_repo, allowed)
        assert exc_info.value.error_code == "REPO_NOT_ALLOWED"
        assert exc_info.value.source == "github"


def test_sanitize_issue_summary_strips_diffs_redacts_and_caps() -> None:
    secret = "ghp_supersecretvalue987654"
    body = (
        f"Investigating checkout timeout with token {secret}.\n\n"
        "```diff\n"
        "diff --git a/checkout/pool.py b/checkout/pool.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/checkout/pool.py\n"
        "+++ b/checkout/pool.py\n"
        "@@ -10,4 +10,6 @@ def acquire():\n"
        "-    timeout = 2.0\n"
        "+    timeout = 0.05\n"
        "```\n\n"
        "Raw hunk outside fence:\n"
        "diff --git a/app.py b/app.py\n"
        "index aaa1111..bbb2222 100644\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-old_line()\n"
        "+new_line()\n\n"
        + ("Additional context about connection pool exhaustion. " * 20)
    )
    summary = sanitize_issue_summary(body, max_chars=350)
    assert len(summary) <= 350
    assert "diff --git" not in summary
    assert "@@ -10,4" not in summary
    assert "+    timeout = 0.05" not in summary
    assert "+new_line()" not in summary
    assert secret not in summary
    assert "Investigating checkout timeout" in summary
    assert "Additional context" in summary


async def test_mock_search_checkout_api_finds_pr482_and_issue485(
    mock_settings: GatewaySettings,
) -> None:
    connector = GitHubConnector(mock_settings)
    result = await connector.search_issues(SearchGitHubIssuesInput(query="checkout-api"))

    assert result.repo == "acme-corp/commerce-platform"
    assert result.total_matched >= 2
    numbers = {item.number for item in result.items}
    assert 482 in numbers
    assert 485 in numbers

    pr482 = next(item for item in result.items if item.number == 482)
    assert pr482.kind == "pr"
    assert pr482.commit_sha == "f9e8d7c"
    assert len(pr482.summary) <= 350
    assert "diff --git" not in pr482.summary
    assert "@@" not in pr482.summary


async def test_mock_search_state_filter_and_limit_truncation(
    mock_settings: GatewaySettings,
) -> None:
    connector = GitHubConnector(mock_settings)
    open_only = await connector.search_issues(
        SearchGitHubIssuesInput(query="checkout-api", state="open")
    )
    assert open_only.items
    assert all(item.state == "open" for item in open_only.items)

    limited = await connector.search_issues(
        SearchGitHubIssuesInput(query="checkout-api", state="all", limit=1)
    )
    assert len(limited.items) == 1
    assert limited.total_matched >= 2
    assert limited.truncated is True


async def test_repo_allowlist_rejection_on_search(mock_settings: GatewaySettings) -> None:
    connector = GitHubConnector(mock_settings)
    with pytest.raises(ValidationConnectorError) as exc_info:
        await connector.search_issues(
            SearchGitHubIssuesInput(query="checkout-api"),
            repo="untrusted-org/private-repo",
        )
    assert exc_info.value.error_code == "REPO_NOT_ALLOWED"


async def test_live_mode_missing_token_raises_auth_error(mock_settings: GatewaySettings) -> None:
    settings = _live_settings(mock_settings, github_token="")
    connector = GitHubConnector(settings)
    with pytest.raises(AuthConnectorError) as exc_info:
        await connector.search_issues(SearchGitHubIssuesInput(query="checkout-api"))
    assert exc_info.value.error_code == "MISSING_TOKEN"
    assert connector._recent_failure_count == 1


async def test_live_mode_success_via_mock_transport(mock_settings: GatewaySettings) -> None:
    seen_requests: list[httpx.Request] = []
    secret = "ghp_secretvalueforredaction999"

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(
            200,
            json={
                "total_count": 2,
                "items": [
                    {
                        "number": 501,
                        "title": "Checkout pool exhaustion",
                        "state": "open",
                        "user": {"login": "alice"},
                        "labels": [{"name": "sev1"}, {"name": "checkout-api"}],
                        "created_at": "2026-12-30T08:00:00Z",
                        "updated_at": "2026-12-30T09:00:00Z",
                        "html_url": "https://github.com/acme-corp/commerce-platform/pull/501",
                        "pull_request": {"url": "https://api.github.com/pulls/501"},
                        "body": (
                            f"Regression from commit f9e8d7c (leak {secret}).\n"
                            "```diff\n"
                            "@@ -1,1 +1,1 @@\n-a=1\n+a=2\n"
                            "```\n"
                            "Rolling back pool size."
                        ),
                    }
                ],
            },
        )

    settings = _live_settings(mock_settings, github_token=secret)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = GitHubConnector(settings, http_client=client)
        result = await connector.search_issues(
            SearchGitHubIssuesInput(query="checkout-api", state="open", limit=1)
        )

    assert len(seen_requests) == 1
    req = seen_requests[0]
    assert req.url.path == "/search/issues"
    assert "repo:acme-corp/commerce-platform" in req.url.params["q"]
    assert "state:open" in req.url.params["q"]
    assert req.headers["Authorization"] == f"Bearer {secret}"

    assert result.total_matched == 2
    assert result.truncated is True
    assert len(result.items) == 1
    item = result.items[0]
    assert item.kind == "pr"
    assert item.commit_sha == "f9e8d7c"
    assert secret not in item.summary
    assert "@@" not in item.summary
    assert "Rolling back pool size." in item.summary


@pytest.mark.parametrize(
    ("status_code", "expected_exc"),
    [
        (401, AuthConnectorError),
        (403, AuthConnectorError),
        (429, TransientConnectorError),
        (503, TransientConnectorError),
    ],
)
async def test_live_mode_http_error_mapping(
    mock_settings: GatewaySettings,
    status_code: int,
    expected_exc: type[Exception],
) -> None:
    secret = "ghp_shouldneverleak123456"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json={"message": f"Denied for token {secret}"})

    settings = _live_settings(mock_settings, github_token=secret)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = GitHubConnector(settings, http_client=client)
        with pytest.raises(expected_exc) as exc_info:
            await connector.search_issues(SearchGitHubIssuesInput(query="checkout-api"))

    assert secret not in str(exc_info.value)
    assert connector._recent_failure_count == 1


async def test_live_mode_timeout_maps_to_transient_error(mock_settings: GatewaySettings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    settings = _live_settings(mock_settings)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        connector = GitHubConnector(settings, http_client=client)
        with pytest.raises(TransientConnectorError) as exc_info:
            await connector.search_issues(SearchGitHubIssuesInput(query="checkout-api"))

    assert exc_info.value.error_code == "TIMEOUT"
    assert connector._recent_failure_count == 1


async def test_health_check_mock_and_live(mock_settings: GatewaySettings, tmp_path: Path) -> None:
    mock_connector = GitHubConnector(mock_settings)
    mock_health = await mock_connector.health_check()
    assert mock_health.source == "github"
    assert mock_health.mode == "mock"
    assert mock_health.healthy is True

    # Missing fixture reports unhealthy without raising
    bad_fixtures = tmp_path / "empty_fixtures"
    bad_fixtures.mkdir()
    unhealthy_settings = mock_settings.model_copy(update={"fixtures_dir": bad_fixtures})
    unhealthy_health = await GitHubConnector(unhealthy_settings).health_check()
    assert unhealthy_health.healthy is False
    assert unhealthy_health.last_error is not None

    # Live healthy via MockTransport
    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"full_name": "acme-corp/commerce-platform"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as client:
        live_health = await GitHubConnector(
            _live_settings(mock_settings),
            http_client=client,
        ).health_check()
    assert live_health.mode == "live"
    assert live_health.healthy is True

    # Live missing token reports unhealthy without raising
    no_token_settings = _live_settings(mock_settings, github_token="")
    no_token_health = await GitHubConnector(no_token_settings).health_check()
    assert no_token_health.healthy is False
    assert no_token_health.last_error is not None

    # Confirm fixture file has expected >2500-char body on PR #482 (sanity check)
    fixture_data = json.loads((mock_settings.fixtures_dir / "github_issues.json").read_text())
    pr482_raw = next(item for item in fixture_data["items"] if item["number"] == 482)
    assert len(pr482_raw["body"]) > 2500
