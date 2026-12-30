"""Antigravity SDK lifecycle hooks, permission rules, and standalone demo runner."""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.connectors.base import ConnectorException
from mcp_gateway.governance.audit import AuditLogEntry, AuditLogger
from mcp_gateway.governance.rbac import (
    READ_TOOLS,
    WRITE_TOOLS,
    RBACPolicy,
    validate_unsafe_arguments,
)
from mcp_gateway.models import DeniedData, GatewayResponse, SourceStatus

_TRACEBACK_PATTERN = re.compile(r"Traceback \(most recent call last\):.*", re.DOTALL)
_FRAME_PATTERN = re.compile(r"(?m)^\s*File \"[^\"]+\", line \d+.*$")
_PATH_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\[^\s'\":),]+|/(?:home|usr|tmp|var|opt|etc|app|workspace|root)/[^\s'\":),]+)"
)
_HEADER_SECRET_PATTERN = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|cookie|set-cookie)\s*:\s*[^\n,;]+"
)
_SDK_INSTALL_MSG = "Install optional dependency: uv sync --extra sdk"


class PreToolHookDecision(BaseModel):
    """Decision returned by pre_tool_decision_hook before a tool executes."""

    allow: bool
    reason: str
    tool_name: str
    role: str
    blocked_by: Literal["none", "rbac", "argument_guard"] = "none"


class SanitizedErrorDiagnostic(BaseModel):
    """Clean JSON diagnostic emitted by error_transform_hook."""

    status: Literal["error"] = "error"
    tool_name: str
    error_type: str
    error_code: str
    message: str
    retryable: bool = False


def get_permission_rules() -> dict[str, str]:
    """Return recommended Antigravity permission levels for all gateway MCP tools."""
    rules: dict[str, str] = {tool: "Allow" for tool in READ_TOOLS}
    for tool in WRITE_TOOLS:
        rules[tool] = "Ask"
    return rules


def _sanitize_error_message(message: str, settings: GatewaySettings, max_chars: int = 300) -> str:
    cleaned = _TRACEBACK_PATTERN.sub("Internal execution error.", message)
    cleaned = _FRAME_PATTERN.sub("", cleaned)
    cleaned = _HEADER_SECRET_PATTERN.sub(r"\1: [REDACTED]", cleaned)
    cleaned = _PATH_PATTERN.sub("[REDACTED_PATH]", cleaned)
    cleaned = redact_secrets(cleaned, settings)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        cleaned = "Tool execution failed."
    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


async def pre_tool_decision_hook(
    tool_name: str,
    arguments: dict[str, Any],
    settings: GatewaySettings,
    audit_logger: AuditLogger | None = None,
    rbac: RBACPolicy | None = None,
) -> PreToolHookDecision:
    """Enforce RBAC and unsafe-argument guardrails before tool execution."""
    policy_checker = rbac or RBACPolicy()
    logger = audit_logger or AuditLogger(settings)

    rbac_decision = policy_checker.check(settings.user_role, tool_name)
    if not rbac_decision.allowed:
        denied_response = GatewayResponse(
            status="denied",
            latency_ms=0,
            sources_queried=[],
            source_statuses={},
            data=DeniedData(
                reason=rbac_decision.reason,
                required_roles=rbac_decision.required_roles,
                current_role=settings.user_role,
                tool_name=tool_name,
            ),
            warnings=[rbac_decision.reason],
        )
        logger.log_tool_call(
            tool_name=tool_name,
            arguments=arguments,
            response=denied_response,
            decision="deny",
            reason=rbac_decision.reason,
        )
        return PreToolHookDecision(
            allow=False,
            reason=rbac_decision.reason,
            tool_name=tool_name,
            role=settings.user_role,
            blocked_by="rbac",
        )

    is_safe, violation_reason = validate_unsafe_arguments(tool_name, arguments, settings)
    if not is_safe:
        reason = violation_reason or f"Unsafe arguments rejected for tool '{tool_name}'."
        denied_response = GatewayResponse(
            status="denied",
            latency_ms=0,
            sources_queried=[],
            source_statuses={},
            data=DeniedData(
                reason=reason,
                required_roles=rbac_decision.required_roles,
                current_role=settings.user_role,
                tool_name=tool_name,
            ),
            warnings=[reason],
        )
        logger.log_tool_call(
            tool_name=tool_name,
            arguments=arguments,
            response=denied_response,
            decision="deny",
            reason=reason,
        )
        return PreToolHookDecision(
            allow=False,
            reason=reason,
            tool_name=tool_name,
            role=settings.user_role,
            blocked_by="argument_guard",
        )

    return PreToolHookDecision(
        allow=True,
        reason=rbac_decision.reason,
        tool_name=tool_name,
        role=settings.user_role,
        blocked_by="none",
    )


async def inspection_hook(
    tool_name: str,
    arguments: dict[str, Any],
    response: GatewayResponse,
    settings: GatewaySettings,
    audit_logger: AuditLogger | None = None,
) -> AuditLogEntry:
    """Append a sanitized JSONL audit record for a completed tool invocation."""
    logger = audit_logger or AuditLogger(settings)
    decision: Literal["allow", "deny"] = "deny" if response.status == "denied" else "allow"
    reason = response.warnings[0] if response.warnings else None
    return logger.log_tool_call(
        tool_name=tool_name,
        arguments=arguments,
        response=response,
        decision=decision,
        reason=reason,
    )


async def error_transform_hook(
    tool_name: str,
    exc: BaseException,
    settings: GatewaySettings,
) -> str:
    """Transform an exception into a sanitized JSON diagnostic string."""
    error_type = type(exc).__name__
    if isinstance(exc, ConnectorException):
        error_code = exc.error_code
        retryable = exc.retryable
        raw_message = exc.message
    elif isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        error_code = "TIMEOUT"
        retryable = True
        raw_message = str(exc) or f"Tool '{tool_name}' timed out."
    else:
        error_code = "INTERNAL_ERROR"
        retryable = False
        raw_message = str(exc) or f"Tool '{tool_name}' failed unexpectedly."

    diagnostic = SanitizedErrorDiagnostic(
        tool_name=tool_name,
        error_type=error_type,
        error_code=error_code,
        message=_sanitize_error_message(raw_message, settings),
        retryable=retryable,
    )
    return diagnostic.model_dump_json()


def _make_hook_result(types_mod: Any, decision: PreToolHookDecision) -> Any:
    try:
        return types_mod.HookResult(allow=decision.allow, reason=decision.reason)
    except TypeError:
        return types_mod.HookResult(allow=decision.allow)


def _coerce_gateway_response(raw_data: Any) -> GatewayResponse:
    if isinstance(raw_data, GatewayResponse):
        return raw_data
    result = getattr(raw_data, "result", None)
    if isinstance(result, GatewayResponse):
        return result
    candidate = result if result is not None else raw_data
    if isinstance(candidate, dict):
        try:
            return GatewayResponse.model_validate(candidate)
        except Exception:
            pass
    return GatewayResponse(status="ok", latency_ms=0)


def build_sdk_hooks(
    settings: GatewaySettings,
    audit_logger: AuditLogger | None = None,
) -> list[Any]:
    """Bind gateway lifecycle hooks to Google Antigravity SDK decorators."""
    try:
        from google.antigravity import types
        from google.antigravity.hooks import hooks
    except ImportError as exc:
        raise ImportError(_SDK_INSTALL_MSG) from exc

    logger = audit_logger or AuditLogger(settings)

    @hooks.pre_tool_call_decide
    async def pre_tool(data: Any) -> Any:
        tool_name = str(getattr(data, "name", "") or "")
        raw_args = getattr(data, "args", None)
        if raw_args is None:
            raw_args = getattr(data, "arguments", None)
        args = raw_args if isinstance(raw_args, dict) else {}
        decision = await pre_tool_decision_hook(tool_name, args, settings, audit_logger=logger)
        return _make_hook_result(types, decision)

    @hooks.post_tool_call
    async def post_tool(data: Any) -> None:
        tool_name = str(getattr(data, "name", None) or "unknown")
        raw_args = getattr(data, "args", None)
        if raw_args is None:
            raw_args = getattr(data, "arguments", None)
        args = raw_args if isinstance(raw_args, dict) else {}
        response = _coerce_gateway_response(data)
        await inspection_hook(tool_name, args, response, settings, audit_logger=logger)

    @hooks.on_tool_error
    async def on_error(data: Exception) -> str:
        tool_name = str(getattr(data, "tool_name", None) or "unknown")
        return await error_transform_hook(tool_name, data, settings)

    return [pre_tool, post_tool, on_error]


def build_sdk_policies(
    mcp_server_cfg: Any,
    approval_handler: Any = None,
) -> list[Any]:
    """Build Google Antigravity SDK safety policies matching the gateway permission rules."""
    try:
        from google.antigravity.hooks import policy
    except ImportError as exc:
        raise ImportError(_SDK_INSTALL_MSG) from exc

    rules = get_permission_rules()
    allow_tools = [name for name, level in rules.items() if level == "Allow"]
    gated_tools = [name for name, level in rules.items() if level == "Ask"]

    policies: list[Any] = [policy.allow(mcp_server_cfg, allow_tools)]
    if approval_handler is not None:
        policies.append(policy.ask_user(mcp_server_cfg, gated_tools, handler=approval_handler))
    else:
        policies.append(policy.deny(mcp_server_cfg, gated_tools))
    return policies


async def run_hooks_demo() -> dict[str, Any]:
    """Run a self-contained demonstration of all three lifecycle hooks."""
    demo_secret = "ghp_demo_synthetic_secret_000111222"
    with tempfile.TemporaryDirectory(prefix="mcp_hooks_demo_") as tmp_dir:
        audit_path = Path(tmp_dir) / "audit.jsonl"
        oncall_settings = GatewaySettings(
            gateway_mode="mock",
            user_role="oncall_engineer",
            github_token=demo_secret,
            audit_log_path=audit_path,
        )
        viewer_settings = oncall_settings.model_copy(update={"user_role": "viewer"})
        logger = AuditLogger(oncall_settings)

        allow_decision = await pre_tool_decision_hook(
            "investigate_incident",
            {"service_name": "checkout-api", "window_hours": 24},
            oncall_settings,
            audit_logger=logger,
        )
        viewer_deny = await pre_tool_decision_hook(
            "create_incident_ticket",
            {"service_name": "checkout-api", "severity": "sev1", "summary": "p99 latency spike"},
            viewer_settings,
            audit_logger=AuditLogger(viewer_settings),
        )
        sqli_deny = await pre_tool_decision_hook(
            "query_incident_metrics",
            {"service_name": "checkout-api; DROP TABLE incident_metrics"},
            oncall_settings,
            audit_logger=logger,
        )

        sample_response = GatewayResponse(
            status="degraded",
            latency_ms=42,
            sources_queried=["telemetry_db", "github", "runbooks"],
            source_statuses={
                "telemetry_db": SourceStatus(state="healthy", latency_ms=14),
                "github": SourceStatus(
                    state="error",
                    latency_ms=28,
                    error_code="HTTP_429",
                    message="Rate limit exceeded",
                ),
                "runbooks": SourceStatus(state="healthy", latency_ms=9),
            },
            warnings=["failed_source: github — Rate limit exceeded"],
        )
        await inspection_hook(
            "investigate_incident",
            {"service_name": "checkout-api", "token": demo_secret},
            sample_response,
            oncall_settings,
            audit_logger=logger,
        )

        raw_exc = RuntimeError(
            "Upstream failure\n"
            f"Authorization: Bearer {demo_secret}\n"
            "Traceback (most recent call last):\n"
            '  File "/home/antigravity/secret/internal.py", line 42, in fetch\n'
            f"    raise RuntimeError('token={demo_secret}')"
        )
        sanitized_error_json = await error_transform_hook(
            "search_github_issues",
            raw_exc,
            oncall_settings,
        )

        entries = logger.read_entries()
        raw_log_text = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
        leaks_detected = (
            demo_secret in raw_log_text
            or demo_secret in sanitized_error_json
            or "Traceback" in sanitized_error_json
        )

        return {
            "permission_rules": get_permission_rules(),
            "allow_decision": allow_decision.model_dump(mode="json"),
            "viewer_deny_decision": viewer_deny.model_dump(mode="json"),
            "sqli_deny_decision": sqli_deny.model_dump(mode="json"),
            "sanitized_error": json.loads(sanitized_error_json),
            "audit_entries_count": len(entries),
            "leaks_detected": leaks_detected,
        }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_hooks_demo()), indent=2))
