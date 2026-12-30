"""Unit tests for RBAC governance, JSONL audit logging, and Antigravity SDK hooks."""

from __future__ import annotations

import json
import sys
import types as pytypes
from pathlib import Path
from typing import Any

import pytest

from mcp_gateway.config import GatewaySettings
from mcp_gateway.connectors.base import AuthConnectorError, TransientConnectorError
from mcp_gateway.governance import (
    READ_TOOLS,
    TOOL_PERMISSIONS,
    WRITE_TOOLS,
    AuditLogEntry,
    AuditLogger,
    RBACPolicy,
    evaluate_rbac,
    sanitize_arguments,
    validate_unsafe_arguments,
)
from mcp_gateway.hooks import (
    PreToolHookDecision,
    SanitizedErrorDiagnostic,
    build_sdk_hooks,
    build_sdk_policies,
    error_transform_hook,
    get_permission_rules,
    inspection_hook,
    pre_tool_decision_hook,
    run_hooks_demo,
)
from mcp_gateway.models import GatewayResponse, SourceStatus


def _settings(tmp_path: Path, **overrides: Any) -> GatewaySettings:
    defaults: dict[str, Any] = {
        "gateway_mode": "mock",
        "user_role": "oncall_engineer",
        "github_repo": "acme-corp/commerce-platform",
        "github_allowed_repos": "acme-corp/payments",
        "github_token": "ghp_secret_token_alpha_12345",
        "notion_api_key": "ntn_secret_notion_beta_67890",
        "postgres_dsn": "postgresql://svc:supersecretpw@db.internal:5432/telemetry",
        "audit_log_path": tmp_path / "logs" / "audit.jsonl",
    }
    defaults.update(overrides)
    return GatewaySettings(**defaults)


@pytest.mark.parametrize("role", ["viewer", "oncall_engineer", "admin"])
@pytest.mark.parametrize("tool_name", [*READ_TOOLS, *WRITE_TOOLS])
def test_rbac_matrix_all_roles_and_tools(role: str, tool_name: str) -> None:
    decision = evaluate_rbac(role, tool_name)
    expected = role in TOOL_PERMISSIONS[tool_name]
    assert decision.allowed is expected
    assert decision.role == role
    assert decision.tool_name == tool_name
    assert decision.required_roles == list(TOOL_PERMISSIONS[tool_name])


def test_rbac_fail_closed_for_unknown_role_and_tool() -> None:
    policy = RBACPolicy()
    unknown_role = policy.check("superadmin", "query_incident_metrics")
    assert unknown_role.allowed is False
    assert "fail-closed" in unknown_role.reason

    unknown_tool = policy.check("admin", "drop_production_db")
    assert unknown_tool.allowed is False
    assert unknown_tool.required_roles == []
    assert "fail-closed" in unknown_tool.reason


@pytest.mark.parametrize(
    ("tool_name", "arguments"),
    [
        ("query_incident_metrics", {"service_name": "checkout-api; DROP TABLE incident_metrics"}),
        ("query_incident_metrics", {"service_name": "checkout-api -- comment"}),
        ("query_incident_metrics", {"service_name": "checkout-api /* block */"}),
        ("investigate_incident", {"service_name": "checkout-api UNION SELECT * FROM secrets"}),
        ("investigate_incident", {"query": "PRAGMA table_info(incident_metrics)"}),
        ("query_incident_metrics", {"service_name": "checkout-api DELETE FROM logs"}),
        ("search_github_issues", {"query": "timeout", "repo": "evil-org/private-repo"}),
        ("search_github_issues", {"query": "timeout", "repo": "not-valid-repo"}),
        ("fetch_runbook", {"service_or_topic": "x" * 2001}),
        ("investigate_incident", {"nested": {"notes": ["a" * 2005]}}),
    ],
)
def test_validate_unsafe_arguments_rejects_bad_inputs(
    tmp_path: Path,
    tool_name: str,
    arguments: dict[str, Any],
) -> None:
    settings = _settings(tmp_path)
    is_safe, reason = validate_unsafe_arguments(tool_name, arguments, settings)
    assert is_safe is False
    assert reason is not None


def test_validate_unsafe_arguments_allows_safe_inputs(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    ok, reason = validate_unsafe_arguments(
        "search_github_issues",
        {"query": "checkout-api", "repo": "acme-corp/payments", "limit": 5},
        settings,
    )
    assert ok is True
    assert reason is None

    ok_metrics, _ = validate_unsafe_arguments(
        "query_incident_metrics",
        {"service_name": "checkout-api", "window_hours": 24, "limit": 20},
        settings,
    )
    assert ok_metrics is True


def test_audit_logger_mkdir_redaction_and_read_entries(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    logger = AuditLogger(settings)
    assert not settings.audit_log_path.exists()
    assert logger.read_entries() == []

    long_note = "A" * 260
    dirty_args = {
        "service_name": "checkout-api",
        "token": settings.github_token,
        "note": (
            f"Bearer {settings.notion_api_key} dsn={settings.postgres_dsn} "
            "Traceback (most recent call last):\n"
            '  File "/home/antigravity/app.py", line 10, in boom\n'
            f"    fail() {long_note}"
        ),
    }
    sanitized = sanitize_arguments(dirty_args, settings)
    assert sanitized["token"] == "[REDACTED]"
    assert settings.github_token not in json.dumps(sanitized)
    assert settings.notion_api_key not in json.dumps(sanitized)
    assert settings.postgres_dsn not in json.dumps(sanitized)
    assert "Traceback" not in sanitized["note"]
    assert len(sanitized["note"]) <= 200

    resp_ok = GatewayResponse(
        status="ok",
        latency_ms=12,
        sources_queried=["telemetry_db"],
        source_statuses={"telemetry_db": SourceStatus(state="healthy", latency_ms=12)},
    )
    resp_degraded = GatewayResponse(
        status="degraded",
        latency_ms=35,
        sources_queried=["telemetry_db", "github"],
        source_statuses={
            "telemetry_db": SourceStatus(state="healthy", latency_ms=10),
            "github": SourceStatus(state="error", latency_ms=25, error_code="HTTP_429"),
        },
        warnings=[f"failed_source: github token={settings.github_token}"],
    )

    logger.log_tool_call(tool_name="query_incident_metrics", arguments=dirty_args, response=resp_ok)
    logger.log_tool_call(
        tool_name="investigate_incident",
        arguments={"service_name": "checkout-api"},
        response=resp_degraded,
        reason=f"leaked {settings.notion_api_key}",
    )

    raw_lines = settings.audit_log_path.read_text(encoding="utf-8").splitlines()
    assert len(raw_lines) == 2
    for line in raw_lines:
        parsed = json.loads(line)
        assert isinstance(parsed, dict)
        assert settings.github_token not in line
        assert settings.notion_api_key not in line
        assert settings.postgres_dsn not in line

    entries = logger.read_entries()
    assert len(entries) == 2
    assert isinstance(entries[0], AuditLogEntry)
    assert entries[1].degraded is True
    assert entries[1].failed_sources == ["github"]
    assert entries[1].source_statuses["github"] == "error"
    assert len(logger.read_entries(limit=1)) == 1
    assert logger.read_entries(limit=1)[0].tool_name == "investigate_incident"


async def test_pre_tool_decision_hook_and_inspection_hook(tmp_path: Path) -> None:
    oncall_settings = _settings(tmp_path, user_role="oncall_engineer")
    viewer_settings = _settings(tmp_path, user_role="viewer")
    logger = AuditLogger(oncall_settings)

    allowed = await pre_tool_decision_hook(
        "investigate_incident",
        {"service_name": "checkout-api"},
        oncall_settings,
        audit_logger=logger,
    )
    assert isinstance(allowed, PreToolHookDecision)
    assert allowed.allow is True
    assert allowed.blocked_by == "none"

    rbac_denied = await pre_tool_decision_hook(
        "create_incident_ticket",
        {"service_name": "checkout-api", "severity": "sev1", "summary": "High p99"},
        viewer_settings,
        audit_logger=AuditLogger(viewer_settings),
    )
    assert rbac_denied.allow is False
    assert rbac_denied.blocked_by == "rbac"

    sqli_denied = await pre_tool_decision_hook(
        "query_incident_metrics",
        {"service_name": "checkout-api; DROP TABLE incident_metrics"},
        oncall_settings,
        audit_logger=logger,
    )
    assert sqli_denied.allow is False
    assert sqli_denied.blocked_by == "argument_guard"

    resp = GatewayResponse(
        status="degraded",
        latency_ms=40,
        sources_queried=["telemetry_db", "github"],
        source_statuses={
            "telemetry_db": SourceStatus(state="healthy", latency_ms=10),
            "github": SourceStatus(state="open_circuit", latency_ms=1, error_code="OPEN_CIRCUIT"),
        },
        warnings=["failed_source: github — circuit open"],
    )
    inspected = await inspection_hook(
        "investigate_incident",
        {"service_name": "checkout-api"},
        resp,
        oncall_settings,
        audit_logger=logger,
    )
    assert inspected.degraded is True
    assert inspected.failed_sources == ["github"]

    entries = logger.read_entries()
    assert [e.decision for e in entries] == ["deny", "deny", "allow"]
    assert entries[0].user_role == "viewer"
    assert entries[1].tool_name == "query_incident_metrics"
    assert entries[2].payload_bytes > 0


async def test_error_transform_hook_scrubs_tracebacks_paths_and_secrets(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    exc = RuntimeError(
        f"Failed call with Authorization: Bearer {settings.github_token}\n"
        f"DSN={settings.postgres_dsn} key={settings.notion_api_key}\n"
        "Traceback (most recent call last):\n"
        '  File "/home/antigravity/enterprise-mcp-gateway/src/secret.py", line 99, in boom\n'
        "    raise ValueError('bad state')"
    )
    raw_json = await error_transform_hook("search_github_issues", exc, settings)
    diag = SanitizedErrorDiagnostic.model_validate_json(raw_json)
    assert diag.status == "error"
    assert diag.error_type == "RuntimeError"
    assert diag.error_code == "INTERNAL_ERROR"
    assert diag.retryable is False
    assert settings.github_token not in raw_json
    assert settings.notion_api_key not in raw_json
    assert settings.postgres_dsn not in raw_json
    assert "Traceback" not in raw_json
    assert "/home/antigravity" not in raw_json

    transient = TransientConnectorError("github", "HTTP 429 rate limit", "RATE_LIMIT", 429)
    t_diag = SanitizedErrorDiagnostic.model_validate_json(
        await error_transform_hook("search_github_issues", transient, settings)
    )
    assert t_diag.error_code == "RATE_LIMIT"
    assert t_diag.retryable is True

    auth_err = AuthConnectorError("runbooks", "HTTP 401 bad key", "AUTH_ERROR", 401)
    a_diag = SanitizedErrorDiagnostic.model_validate_json(
        await error_transform_hook("fetch_runbook", auth_err, settings)
    )
    assert a_diag.error_code == "AUTH_ERROR"
    assert a_diag.retryable is False

    timeout_diag = SanitizedErrorDiagnostic.model_validate_json(
        await error_transform_hook("query_incident_metrics", TimeoutError("timed out"), settings)
    )
    assert timeout_diag.error_code == "TIMEOUT"
    assert timeout_diag.retryable is True


def test_get_permission_rules() -> None:
    rules = get_permission_rules()
    assert len(rules) == 6
    for tool in READ_TOOLS:
        assert rules[tool] == "Allow"
    assert rules["create_incident_ticket"] == "Ask"


def test_sdk_builders_raise_clean_import_error_when_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path)
    monkeypatch.setitem(sys.modules, "google.antigravity", None)
    monkeypatch.setitem(sys.modules, "google.antigravity.hooks", None)
    monkeypatch.setitem(sys.modules, "google.antigravity.hooks.hooks", None)
    monkeypatch.setitem(sys.modules, "google.antigravity.hooks.policy", None)

    with pytest.raises(ImportError, match="uv sync --extra sdk"):
        build_sdk_hooks(settings)
    with pytest.raises(ImportError, match="uv sync --extra sdk"):
        build_sdk_policies({"name": "enterprise-mcp-gateway"})


async def test_sdk_builders_with_mocked_google_antigravity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeHookResult:
        def __init__(self, allow: bool, reason: str | None = None) -> None:
            self.allow = allow
            self.reason = reason

    class FakeToolCall:
        def __init__(self, name: str, args: dict[str, Any]) -> None:
            self.name = name
            self.args = args

    fake_types = pytypes.SimpleNamespace(HookResult=FakeHookResult)
    fake_hooks_mod = pytypes.SimpleNamespace(
        pre_tool_call_decide=lambda fn: ("pre_tool_call_decide", fn),
        post_tool_call=lambda fn: ("post_tool_call", fn),
        on_tool_error=lambda fn: ("on_tool_error", fn),
    )
    fake_policy_mod = pytypes.SimpleNamespace(
        allow=lambda cfg, tools: ("allow", cfg, list(tools)),
        ask_user=lambda cfg, tools, handler=None: ("ask_user", cfg, list(tools), handler),
        deny=lambda cfg, tools: ("deny", cfg, list(tools)),
    )
    fake_hooks_pkg = pytypes.ModuleType("google.antigravity.hooks")
    fake_hooks_pkg.hooks = fake_hooks_mod  # type: ignore[attr-defined]
    fake_hooks_pkg.policy = fake_policy_mod  # type: ignore[attr-defined]

    fake_root = pytypes.ModuleType("google.antigravity")
    fake_root.types = fake_types  # type: ignore[attr-defined]
    fake_root.hooks = fake_hooks_pkg  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "google.antigravity", fake_root)
    monkeypatch.setitem(sys.modules, "google.antigravity.hooks", fake_hooks_pkg)
    monkeypatch.setitem(sys.modules, "google.antigravity.hooks.hooks", fake_hooks_mod)  # type: ignore[arg-type]
    monkeypatch.setitem(sys.modules, "google.antigravity.hooks.policy", fake_policy_mod)  # type: ignore[arg-type]

    settings = _settings(tmp_path, user_role="viewer")
    logger = AuditLogger(settings)
    registered = build_sdk_hooks(settings, audit_logger=logger)
    assert [kind for kind, _ in registered] == [
        "pre_tool_call_decide",
        "post_tool_call",
        "on_tool_error",
    ]

    pre_fn = registered[0][1]
    post_fn = registered[1][1]
    err_fn = registered[2][1]

    denied = await pre_fn(FakeToolCall("create_incident_ticket", {"service_name": "checkout-api"}))
    assert denied.allow is False

    allowed = await pre_fn(FakeToolCall("investigate_incident", {"service_name": "checkout-api"}))
    assert allowed.allow is True

    await post_fn(
        pytypes.SimpleNamespace(
            name="investigate_incident",
            args={"service_name": "checkout-api"},
            result=GatewayResponse(status="ok", latency_ms=11).model_dump(mode="json"),
        )
    )
    sanitized = json.loads(await err_fn(RuntimeError(f"boom {settings.github_token}")))
    assert settings.github_token not in json.dumps(sanitized)
    assert len(logger.read_entries()) == 2

    server_cfg = {"name": "enterprise-mcp-gateway"}
    deny_policies = build_sdk_policies(server_cfg)
    assert deny_policies[0][0] == "allow"
    assert set(deny_policies[0][2]) == set(READ_TOOLS)
    assert deny_policies[1][0] == "deny"
    assert deny_policies[1][2] == ["create_incident_ticket"]

    async def handler(_: Any) -> bool:
        return True

    ask_policies = build_sdk_policies(server_cfg, approval_handler=handler)
    assert ask_policies[1][0] == "ask_user"
    assert ask_policies[1][3] is handler


async def test_run_hooks_demo_is_clean() -> None:
    summary = await run_hooks_demo()
    assert summary["allow_decision"]["allow"] is True
    assert summary["viewer_deny_decision"]["blocked_by"] == "rbac"
    assert summary["sqli_deny_decision"]["blocked_by"] == "argument_guard"
    assert summary["audit_entries_count"] == 3
    assert summary["leaks_detected"] is False
    assert summary["sanitized_error"]["status"] == "error"
