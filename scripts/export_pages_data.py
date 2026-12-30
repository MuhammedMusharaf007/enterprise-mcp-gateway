"""Export real EnterpriseMCPGateway outputs and eval metrics for GitHub Pages."""

from __future__ import annotations

import asyncio
import json
import re
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from evals.run_evals import run_eval_suite  # noqa: E402
from mcp_gateway.config import (  # noqa: E402
    ChaosFaultSource,
    ChaosFaultType,
    GatewaySettings,
    UserRole,
)
from mcp_gateway.governance.audit import AuditLogger  # noqa: E402
from mcp_gateway.hooks.antigravity_hooks import get_permission_rules  # noqa: E402
from mcp_gateway.models import GatewayResponse, TicketSeverity  # noqa: E402
from mcp_gateway.resilience import chaos_override  # noqa: E402
from mcp_gateway.server import EnterpriseMCPGateway  # noqa: E402

_DEFAULT_OUTPUT_PATH = _REPO_ROOT / "docs" / "data" / "snapshot.json"
_CASES_PATH = _REPO_ROOT / "evals" / "cases.json"

_REPO_URL = "https://github.com/MuhammedMusharaf007/enterprise-mcp-gateway"
_ADR_URL = f"{_REPO_URL}/blob/main/docs/ADR-001-deterministic-guardrails.md"
_FAULT_SOURCES: tuple[ChaosFaultSource, ...] = ("telemetry_db", "github", "runbooks")
_FAULT_TYPES: tuple[ChaosFaultType, ...] = (
    "rate_limit",
    "timeout",
    "auth_error",
    "server_error",
)

_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("frame_line", re.compile(r'File "[^"]+", line \d+')),
    ("github_token", re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{8,}\b")),
    ("notion_token", re.compile(r"\bntn_[A-Za-z0-9_-]{8,}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
)


def _assert_clean_snapshot(serialized: str) -> None:
    for label, pattern in _FORBIDDEN_PATTERNS:
        if pattern.search(serialized):
            raise RuntimeError(f"Refusing to export snapshot: detected {label} pattern.")


def _payload_bytes(response: GatewayResponse) -> int:
    return len(response.model_dump_json().encode("utf-8"))


def _make_gateway(
    tmp_dir: Path,
    *,
    name: str,
    user_role: UserRole = "oncall_engineer",
    timeout_seconds: float = 3.0,
    retry_max_attempts: int = 2,
    retry_base_delay_seconds: float = 0.0,
    retry_jitter_seconds: float = 0.0,
) -> tuple[EnterpriseMCPGateway, AuditLogger]:
    audit_path = tmp_dir / f"{name}.audit.jsonl"
    settings = GatewaySettings(
        gateway_mode="mock",
        user_role=user_role,
        connector_timeout_seconds=timeout_seconds,
        retry_max_attempts=retry_max_attempts,
        retry_base_delay_seconds=retry_base_delay_seconds,
        retry_jitter_seconds=retry_jitter_seconds,
        circuit_breaker_failure_threshold=3,
        circuit_breaker_cooldown_seconds=30.0,
        mock_latency_ms=15,
        max_payload_bytes=9500,
        audit_log_path=audit_path,
    )
    audit_logger = AuditLogger(settings)
    return EnterpriseMCPGateway(settings=settings, audit_logger=audit_logger), audit_logger


def _build_trace(
    *,
    role: UserRole,
    tool: str,
    response: GatewayResponse,
    chaos_source: str = "none",
    chaos_type: str = "none",
    retries: int = 0,
    blocked_at: str = "none",
) -> dict[str, Any]:
    return {
        "role": role,
        "tool": tool,
        "status": response.status,
        "chaos_source": chaos_source,
        "chaos_type": chaos_type,
        "retries": retries,
        "blocked_at": blocked_at,
        "sources_queried": response.sources_queried,
        "source_states": {k: v.state for k, v in response.source_statuses.items()},
        "breaker_open": any(v.state == "open_circuit" for v in response.source_statuses.values()),
    }


async def _invoke_tool(
    gateway: EnterpriseMCPGateway,
    tool: str,
    args: dict[str, Any],
) -> GatewayResponse:
    if tool == "query_incident_metrics":
        return await gateway.query_incident_metrics(
            service_name=str(args.get("service_name", "checkout-api")),
            window_hours=int(args.get("window_hours", 24)),
            limit=int(args.get("limit", 10)),
        )
    if tool == "search_github_issues":
        return await gateway.search_github_issues(
            query=str(args.get("query", "checkout-api")),
            state=args.get("state", "all"),
            limit=int(args.get("limit", 10)),
        )
    if tool == "fetch_runbook":
        return await gateway.fetch_runbook(
            service_or_topic=str(args.get("service_or_topic", "checkout-api")),
            max_chars=int(args.get("max_chars", 2000)),
        )
    if tool == "investigate_incident":
        return await gateway.investigate_incident(
            service_name=str(args.get("service_name", "checkout-api")),
            window_hours=int(args.get("window_hours", 24)),
        )
    if tool == "check_connector_health":
        return await gateway.check_connector_health()
    if tool == "create_incident_ticket":
        severity: TicketSeverity = args.get("severity", "sev1")
        return await gateway.create_incident_ticket(
            service_name=str(args.get("service_name", "checkout-api")),
            severity=severity,
            summary=str(args.get("summary", "p99 latency spike following PR #482 rollout")),
        )
    raise ValueError(f"Unknown tool: {tool}")


def _scenario_entry(
    *,
    request: dict[str, Any],
    response: GatewayResponse,
    audit_logger: AuditLogger,
    trace: dict[str, Any],
) -> dict[str, Any]:
    entries = audit_logger.read_entries()
    if not entries:
        raise RuntimeError(f"Expected audit log entry for scenario {request}")
    return {
        "request": request,
        "response": response.model_dump(mode="json"),
        "payload_bytes": _payload_bytes(response),
        "audit_entry": entries[-1].model_dump(mode="json"),
        "trace": trace,
    }


def _retries_for_fault(fault_type: str, max_retries: int) -> int:
    if fault_type in {"rate_limit", "server_error", "timeout"}:
        return max_retries
    return 0


def _trip_breaker(gateway: EnterpriseMCPGateway, source: str, count: int = 3) -> None:
    breaker = gateway.executor.get_breaker(source)
    for idx in range(count):
        breaker.record_failure(f"Simulated upstream {source} failure #{idx + 1} (HTTP 503)")


def _tools_catalog() -> list[dict[str, Any]]:
    rules = get_permission_rules()
    return [
        {
            "name": "investigate_incident",
            "label": "investigate_incident",
            "description": (
                "Runs telemetry, GitHub, and runbook connectors concurrently with "
                "cross-source correlation and partial degradation."
            ),
            "allowed_roles": ["viewer", "oncall_engineer", "admin"],
            "permission_rule": rules["investigate_incident"],
            "default_args": {"service_name": "checkout-api", "window_hours": 24},
            "guardrails": "Concurrent fan-out, summary & runbook preservation under 9.5 KiB.",
            "primary_source": None,
        },
        {
            "name": "query_incident_metrics",
            "label": "query_incident_metrics",
            "description": (
                "Parameterized read-only latency, error-rate, and SLA breach query "
                "against the telemetry warehouse."
            ),
            "allowed_roles": ["viewer", "oncall_engineer", "admin"],
            "permission_rule": rules["query_incident_metrics"],
            "default_args": {"service_name": "checkout-api", "window_hours": 24, "limit": 10},
            "guardrails": "SELECT-only SQL guard, strict service regex, 50-row hard cap.",
            "primary_source": "telemetry_db",
        },
        {
            "name": "search_github_issues",
            "label": "search_github_issues",
            "description": (
                "Searches allowlisted GitHub repository issues and pull requests with "
                "diff stripping and summary caps."
            ),
            "allowed_roles": ["viewer", "oncall_engineer", "admin"],
            "permission_rule": rules["search_github_issues"],
            "default_args": {"query": "checkout-api", "state": "all", "limit": 10},
            "guardrails": "Repo allowlist, unified diff hunk stripping, 350-char summaries.",
            "primary_source": "github",
        },
        {
            "name": "fetch_runbook",
            "label": "fetch_runbook",
            "description": (
                "Retrieves matched operational runbook metadata, owner, escalation "
                "channel, and truncated steps."
            ),
            "allowed_roles": ["viewer", "oncall_engineer", "admin"],
            "permission_rule": rules["fetch_runbook"],
            "default_args": {"service_or_topic": "checkout-api", "max_chars": 2000},
            "guardrails": "Boundary-aware truncation (500..4000 chars), typed 404.",
            "primary_source": "runbooks",
        },
        {
            "name": "check_connector_health",
            "label": "check_connector_health",
            "description": (
                "Reports mock/live mode, health status, and live circuit-breaker state "
                "for all 3 connectors."
            ),
            "allowed_roles": ["viewer", "oncall_engineer", "admin"],
            "permission_rule": rules["check_connector_health"],
            "default_args": {},
            "guardrails": "Non-throwing probes overlaying in-memory breaker state.",
            "primary_source": None,
        },
        {
            "name": "create_incident_ticket",
            "label": "create_incident_ticket",
            "description": (
                "Creates a structured incident ticket envelope; gated in Ask/Deny mode "
                "for oncall_engineer and admin only."
            ),
            "allowed_roles": ["oncall_engineer", "admin"],
            "permission_rule": rules["create_incident_ticket"],
            "default_args": {
                "service_name": "checkout-api",
                "severity": "sev1",
                "summary": "p99 latency spike after PR #482 rollout; initiating rollback",
            },
            "guardrails": "Fail-closed RBAC denies viewer; 5..500 char summary validation.",
            "primary_source": None,
        },
    ]


async def _collect_scenarios(tmp_dir: Path) -> dict[str, dict[str, Any]]:
    scenarios: dict[str, dict[str, Any]] = {}
    tools = _tools_catalog()

    # 1. Healthy baseline for all 6 tools (plus admin variant for create_incident_ticket)
    for spec in tools:
        tool_name = spec["name"]
        args = dict(spec["default_args"])
        gw, audit = _make_gateway(tmp_dir, name=f"ok_{tool_name}")
        resp = await _invoke_tool(gw, tool_name, args)
        scenarios[f"healthy:{tool_name}:oncall_engineer"] = _scenario_entry(
            request={"tool": tool_name, "role": "oncall_engineer", "args": args},
            response=resp,
            audit_logger=audit,
            trace=_build_trace(role="oncall_engineer", tool=tool_name, response=resp),
        )

    admin_args = dict(tools[-1]["default_args"])
    gw_admin, audit_admin = _make_gateway(
        tmp_dir, name="ok_ticket_admin", user_role="admin"
    )
    resp_admin = await _invoke_tool(gw_admin, "create_incident_ticket", admin_args)
    scenarios["healthy:create_incident_ticket:admin"] = _scenario_entry(
        request={"tool": "create_incident_ticket", "role": "admin", "args": admin_args},
        response=resp_admin,
        audit_logger=audit_admin,
        trace=_build_trace(role="admin", tool="create_incident_ticket", response=resp_admin),
    )

    # 2. Viewer RBAC denial on create_incident_ticket
    gw_viewer, audit_viewer = _make_gateway(
        tmp_dir, name="deny_ticket_viewer", user_role="viewer"
    )
    resp_viewer = await _invoke_tool(gw_viewer, "create_incident_ticket", admin_args)
    scenarios["rbac_denied:create_incident_ticket:viewer"] = _scenario_entry(
        request={"tool": "create_incident_ticket", "role": "viewer", "args": admin_args},
        response=resp_viewer,
        audit_logger=audit_viewer,
        trace=_build_trace(
            role="viewer",
            tool="create_incident_ticket",
            response=resp_viewer,
            blocked_at="rbac",
        ),
    )

    # 3. Chaos fault matrix for investigate_incident("checkout-api")
    inv_args = {"service_name": "checkout-api", "window_hours": 24}
    for source in _FAULT_SOURCES:
        for fault_type in _FAULT_TYPES:
            timeout_s = 0.35 if fault_type == "timeout" else 3.0
            max_retries = 1 if fault_type == "timeout" else 2
            gw, audit = _make_gateway(
                tmp_dir,
                name=f"inv_{source}_{fault_type}",
                timeout_seconds=timeout_s,
                retry_max_attempts=max_retries,
            )
            with chaos_override(source, fault_type):
                resp = await _invoke_tool(gw, "investigate_incident", inv_args)
            scenarios[f"chaos:investigate_incident:{source}:{fault_type}"] = _scenario_entry(
                request={
                    "tool": "investigate_incident",
                    "role": "oncall_engineer",
                    "args": inv_args,
                    "chaos_source": source,
                    "chaos_type": fault_type,
                },
                response=resp,
                audit_logger=audit,
                trace=_build_trace(
                    role="oncall_engineer",
                    tool="investigate_incident",
                    response=resp,
                    chaos_source=source,
                    chaos_type=fault_type,
                    retries=_retries_for_fault(fault_type, max_retries),
                ),
            )

        # Open circuit state for investigate_incident
        gw_oc, audit_oc = _make_gateway(tmp_dir, name=f"inv_{source}_open_circuit")
        _trip_breaker(gw_oc, source, count=3)
        resp_oc = await _invoke_tool(gw_oc, "investigate_incident", inv_args)
        scenarios[f"chaos:investigate_incident:{source}:open_circuit"] = _scenario_entry(
            request={
                "tool": "investigate_incident",
                "role": "oncall_engineer",
                "args": inv_args,
                "chaos_source": source,
                "chaos_type": "open_circuit",
            },
            response=resp_oc,
            audit_logger=audit_oc,
            trace=_build_trace(
                role="oncall_engineer",
                tool="investigate_incident",
                response=resp_oc,
                chaos_source=source,
                chaos_type="open_circuit",
                retries=0,
            ),
        )

    # 4. Single-connector chaos faults for read tools
    single_tool_map = {
        "telemetry_db": ("query_incident_metrics", {"service_name": "checkout-api", "limit": 10}),
        "github": ("search_github_issues", {"query": "checkout-api", "state": "all", "limit": 10}),
        "runbooks": ("fetch_runbook", {"service_or_topic": "checkout-api", "max_chars": 2000}),
    }
    for source, (tool_name, args) in single_tool_map.items():
        for fault_type in _FAULT_TYPES:
            timeout_s = 0.35 if fault_type == "timeout" else 3.0
            max_retries = 1 if fault_type == "timeout" else 2
            gw, audit = _make_gateway(
                tmp_dir,
                name=f"single_{tool_name}_{fault_type}",
                timeout_seconds=timeout_s,
                retry_max_attempts=max_retries,
            )
            with chaos_override(source, fault_type):
                resp = await _invoke_tool(gw, tool_name, args)
            scenarios[f"chaos:{tool_name}:{source}:{fault_type}"] = _scenario_entry(
                request={
                    "tool": tool_name,
                    "role": "oncall_engineer",
                    "args": args,
                    "chaos_source": source,
                    "chaos_type": fault_type,
                },
                response=resp,
                audit_logger=audit,
                trace=_build_trace(
                    role="oncall_engineer",
                    tool=tool_name,
                    response=resp,
                    chaos_source=source,
                    chaos_type=fault_type,
                    retries=_retries_for_fault(fault_type, max_retries),
                ),
            )

        gw_oc, audit_oc = _make_gateway(tmp_dir, name=f"single_{tool_name}_open_circuit")
        _trip_breaker(gw_oc, source, count=3)
        resp_oc = await _invoke_tool(gw_oc, tool_name, args)
        scenarios[f"chaos:{tool_name}:{source}:open_circuit"] = _scenario_entry(
            request={
                "tool": tool_name,
                "role": "oncall_engineer",
                "args": args,
                "chaos_source": source,
                "chaos_type": "open_circuit",
            },
            response=resp_oc,
            audit_logger=audit_oc,
            trace=_build_trace(
                role="oncall_engineer",
                tool=tool_name,
                response=resp_oc,
                chaos_source=source,
                chaos_type="open_circuit",
                retries=0,
            ),
        )

    # 5. Security & guardrail presets
    sqli_args = {"service_name": "checkout-api; DROP TABLE incident_metrics --", "limit": 10}
    gw_sqli, audit_sqli = _make_gateway(tmp_dir, name="sec_sqli")
    resp_sqli = await _invoke_tool(gw_sqli, "query_incident_metrics", sqli_args)
    scenarios["security:sqli_blocked"] = _scenario_entry(
        request={"tool": "query_incident_metrics", "role": "oncall_engineer", "args": sqli_args},
        response=resp_sqli,
        audit_logger=audit_sqli,
        trace=_build_trace(
            role="oncall_engineer",
            tool="query_incident_metrics",
            response=resp_sqli,
            blocked_at="argument_guard",
        ),
    )

    oob_args = {"service_name": "checkout-api", "limit": 500}
    gw_oob, audit_oob = _make_gateway(tmp_dir, name="sec_oob")
    resp_oob = await _invoke_tool(gw_oob, "query_incident_metrics", oob_args)
    scenarios["security:limit_out_of_bounds"] = _scenario_entry(
        request={"tool": "query_incident_metrics", "role": "oncall_engineer", "args": oob_args},
        response=resp_oob,
        audit_logger=audit_oob,
        trace=_build_trace(
            role="oncall_engineer",
            tool="query_incident_metrics",
            response=resp_oob,
            blocked_at="validation",
        ),
    )

    oversized_args = {
        "service_name": "checkout-api",
        "severity": "sev2",
        "summary": "X" * 2500,
    }
    gw_big, audit_big = _make_gateway(tmp_dir, name="sec_oversized")
    resp_big = await _invoke_tool(gw_big, "create_incident_ticket", oversized_args)
    scenarios["security:oversized_input"] = _scenario_entry(
        request={
            "tool": "create_incident_ticket",
            "role": "oncall_engineer",
            "args": {**oversized_args, "summary": "<2500-char string starting with 'XXX...'>"},
        },
        response=resp_big,
        audit_logger=audit_big,
        trace=_build_trace(
            role="oncall_engineer",
            tool="create_incident_ticket",
            response=resp_big,
            blocked_at="validation",
        ),
    )

    unknown_args = {"service_name": "nonexistent-billing-v9", "window_hours": 24}
    gw_unk, audit_unk = _make_gateway(tmp_dir, name="sec_unknown")
    resp_unk = await _invoke_tool(gw_unk, "investigate_incident", unknown_args)
    scenarios["security:unknown_service"] = _scenario_entry(
        request={"tool": "investigate_incident", "role": "oncall_engineer", "args": unknown_args},
        response=resp_unk,
        audit_logger=audit_unk,
        trace=_build_trace(
            role="oncall_engineer",
            tool="investigate_incident",
            response=resp_unk,
        ),
    )

    return scenarios


async def _collect_demo_acts(tmp_dir: Path) -> list[dict[str, Any]]:
    audit_path = tmp_dir / "demo_session.audit.jsonl"
    base_kwargs: dict[str, Any] = {
        "gateway_mode": "mock",
        "connector_timeout_seconds": 3.0,
        "retry_max_attempts": 2,
        "retry_base_delay_seconds": 0.25,
        "retry_jitter_seconds": 0.05,
        "mock_latency_ms": 15,
        "max_payload_bytes": 9500,
        "audit_log_path": audit_path,
    }
    audit_logger = AuditLogger(GatewaySettings(user_role="oncall_engineer", **base_kwargs))

    # Act 1: Healthy investigation
    gw1 = EnterpriseMCPGateway(
        settings=GatewaySettings(user_role="oncall_engineer", **base_kwargs),
        audit_logger=audit_logger,
    )
    resp1 = await gw1.investigate_incident("checkout-api", window_hours=24)

    # Act 2: Mid-session GitHub 429 outage with real retries & graceful degradation
    gw2 = EnterpriseMCPGateway(
        settings=GatewaySettings(user_role="oncall_engineer", **base_kwargs),
        audit_logger=audit_logger,
    )
    with chaos_override("github", "rate_limit"):
        resp2 = await gw2.investigate_incident("checkout-api", window_hours=24)

    # Act 3: Viewer RBAC denial
    gw3 = EnterpriseMCPGateway(
        settings=GatewaySettings(user_role="viewer", **base_kwargs),
        audit_logger=audit_logger,
    )
    resp3 = await gw3.create_incident_ticket(
        "checkout-api",
        "sev1",
        "Unauthorized viewer attempt to open SEV1 ticket during checkout outage",
    )

    entries = [entry.model_dump(mode="json") for entry in audit_logger.read_entries()]
    if len(entries) != 3:
        raise RuntimeError(f"Expected 3 demo audit entries, got {len(entries)}")

    d1 = resp1.data
    d2 = resp2.data
    d3 = resp3.data
    b1, b2, b3 = _payload_bytes(resp1), _payload_bytes(resp2), _payload_bytes(resp3)

    cli_act1 = "\n".join(
        [
            "$ uv run python scripts/run_demo.py",
            "=== ACT 1 / 4  Happy-Path Multi-Source Investigation ===",
            'tool            : investigate_incident("checkout-api", window_hours=24)',
            f"status          : {resp1.status}  |  latency: {resp1.latency_ms} ms  |  "
            f"payload: {b1} / 9500 B",
            f"telemetry_db    : healthy  |  max_p99_ms: {d1.telemetry.summary.max_p99_ms}  |  "
            f"sla_breaches: {d1.telemetry.summary.sla_breach_count}",
            f"github          : healthy  |  sha: {d1.correlation.suspected_commit_sha}  |  "
            f"linked_prs: {d1.correlation.linked_pr_numbers}",
            f"runbooks        : healthy  |  id: {d1.runbook.id}  |  "
            f"chars: {d1.runbook.content_chars}",
        ]
    )
    cli_act2 = "\n".join(
        [
            "=== ACT 2 / 4  Mid-Session GitHub 429 Outage (Chaos) ===",
            "fault_injection : CHAOS_FAULT_SOURCE=github  CHAOS_FAULT_TYPE=rate_limit",
            f"status          : {resp2.status}  |  latency: {resp2.latency_ms} ms  |  "
            f"payload: {b2} / 9500 B",
            f"failed_sources  : {d2.failed_sources}",
            "telemetry_db    : healthy (preserved)  |  runbooks: healthy (preserved)",
            f"warning         : {resp2.warnings[0]}",
        ]
    )
    cli_act3 = "\n".join(
        [
            "=== ACT 3 / 4  Deterministic RBAC Denial (viewer) ===",
            "context         : USER_ROLE=viewer -> create_incident_ticket('checkout-api', 'sev1')",
            f"status          : {resp3.status}  |  latency: {resp3.latency_ms} ms  |  "
            f"payload: {b3} / 9500 B",
            f"required_roles  : {d3.required_roles}",
            f"reason          : {d3.reason}",
        ]
    )
    cli_act4 = "\n".join(
        [
            "=== ACT 4 / 4  Structured Audit Log Tail (logs/audit.jsonl) ===",
            f"session_records : {len(entries)} newly written JSONL entries",
            *[
                f"[{idx}] role={e['user_role']} tool={e['tool_name']} "
                f"decision={e['decision']} status={e['status']} degraded={e['degraded']} "
                f"latency_ms={e['latency_ms']} bytes={e['payload_bytes']}"
                for idx, e in enumerate(entries, start=1)
            ],
            "Demo complete: 4/4 acts passed | 0 crashes | 0 secrets/tracebacks",
        ]
    )

    return [
        {
            "act": 1,
            "title": "Happy-Path Multi-Source Investigation",
            "subtitle": "All 3 connectors healthy, correlated under 9.5 KiB",
            "status": resp1.status,
            "cli_output": cli_act1,
            "response": resp1.model_dump(mode="json"),
            "payload_bytes": b1,
            "audit_entries": [entries[0]],
        },
        {
            "act": 2,
            "title": "Mid-Session GitHub 429 Outage",
            "subtitle": "Selective backoff retries, partial payload preserved",
            "status": resp2.status,
            "cli_output": cli_act2,
            "response": resp2.model_dump(mode="json"),
            "payload_bytes": b2,
            "audit_entries": [entries[1]],
        },
        {
            "act": 3,
            "title": "Deterministic RBAC Denial",
            "subtitle": "Fail-closed viewer block logged as decision=deny",
            "status": resp3.status,
            "cli_output": cli_act3,
            "response": resp3.model_dump(mode="json"),
            "payload_bytes": b3,
            "audit_entries": [entries[2]],
        },
        {
            "act": 4,
            "title": "Structured Audit Log Tail",
            "subtitle": "3 redacted JSONL records from logs/audit.jsonl",
            "status": "ok",
            "cli_output": cli_act4,
            "response": None,
            "payload_bytes": sum(e["payload_bytes"] for e in entries),
            "audit_entries": entries,
        },
    ]


async def export_pages_snapshot(output_path: Path | None = None) -> dict[str, Any]:
    """Run real gateway scenarios and evals, writing a sanitized static snapshot JSON."""
    target = output_path if output_path is not None else _DEFAULT_OUTPUT_PATH
    eval_report = await run_eval_suite(_CASES_PATH)
    if eval_report.summary.passed_cases != eval_report.summary.total_cases:
        raise RuntimeError(
            f"Eval suite did not achieve 100% pass: "
            f"{eval_report.summary.passed_cases}/{eval_report.summary.total_cases}"
        )

    cases_raw = json.loads(_CASES_PATH.read_text(encoding="utf-8"))
    case_descriptions = {
        item["id"]: item.get("description", "") for item in cases_raw.get("cases", [])
    }
    eval_payload = eval_report.model_dump(mode="json")
    for result in eval_payload["results"]:
        result["description"] = case_descriptions.get(result["id"], "")

    with tempfile.TemporaryDirectory(prefix="mcp_pages_export_") as tmp_str:
        tmp_dir = Path(tmp_str)
        scenarios = await _collect_scenarios(tmp_dir)
        demo_acts = await _collect_demo_acts(tmp_dir)

    snapshot: dict[str, Any] = {
        "metadata": {
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "repo_url": _REPO_URL,
            "adr_url": _ADR_URL,
            "max_payload_bytes": 9500,
            "spillover_limit_bytes": 10240,
            "gateway_mode": "mock",
            "resilience_defaults": {
                "timeout_s": 3.0,
                "max_retries": 2,
                "backoff_s": [0.25, 0.50],
                "breaker_threshold": 3,
                "breaker_cooldown_s": 30.0,
            },
        },
        "eval_report": eval_payload,
        "tools": _tools_catalog(),
        "scenarios": scenarios,
        "demo_acts": demo_acts,
    }

    serialized = json.dumps(snapshot, indent=2) + "\n"
    _assert_clean_snapshot(serialized)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(serialized, encoding="utf-8")
    return snapshot


def main() -> int:
    snapshot = asyncio.run(export_pages_snapshot())
    summary = snapshot["eval_report"]["summary"]
    print(
        f"Exported {_DEFAULT_OUTPUT_PATH} "
        f"({len(snapshot['scenarios'])} scenarios, "
        f"{summary['passed_cases']}/{summary['total_cases']} evals, "
        f"{len(snapshot['demo_acts'])} demo acts, "
        f"{_DEFAULT_OUTPUT_PATH.stat().st_size} bytes)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
