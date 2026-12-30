"""FastMCP gateway server exposing all 6 Enterprise MCP Gateway tools."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, TypeVar
from uuid import uuid4

from fastmcp import FastMCP
from pydantic import ValidationError

from mcp_gateway.config import GatewaySettings, get_settings, redact_secrets
from mcp_gateway.connectors.base import ConnectorException, OpenCircuitError
from mcp_gateway.connectors.github_connector import GitHubConnector
from mcp_gateway.connectors.runbook_connector import RunbookConnector
from mcp_gateway.connectors.telemetry_db import TelemetryDBConnector
from mcp_gateway.governance.audit import AuditLogger
from mcp_gateway.governance.rbac import RBACPolicy
from mcp_gateway.models import (
    CircuitState,
    ConnectorHealthData,
    ConnectorHealthRecord,
    CreateIncidentTicketInput,
    DeniedData,
    FetchRunbookInput,
    GatewayResponse,
    GatewayStatus,
    GitHubSearchData,
    IncidentCorrelation,
    IncidentInvestigationResult,
    IncidentTicketData,
    InvestigateIncidentInput,
    IssueState,
    QueryIncidentMetricsInput,
    RunbookData,
    SearchGitHubIssuesInput,
    SourceStatus,
    TelemetryData,
    TicketSeverity,
)
from mcp_gateway.resilience import ResilientExecutor

SOURCE_TELEMETRY = "telemetry_db"
SOURCE_GITHUB = "github"
SOURCE_RUNBOOKS = "runbooks"
_ALL_SOURCES = (SOURCE_TELEMETRY, SOURCE_GITHUB, SOURCE_RUNBOOKS)
_MAX_ERROR_MESSAGE_CHARS = 280
_MAX_WARNING_CHARS = 240

T = TypeVar("T")


def _elapsed_ms(start: float) -> int:
    return max(0, int(round((time.perf_counter() - start) * 1000)))


def _payload_size_bytes(response: GatewayResponse) -> int:
    return len(response.model_dump_json().encode("utf-8"))


def _truncate_text(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return f"{text[: max_chars - 3].rstrip()}..."


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(item) for item in err.get("loc", ()))
        msg = str(err.get("msg", "Invalid value"))
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts) if parts else "Input validation failed."


class EnterpriseMCPGateway:
    """Multi-source MCP gateway with resilience, RBAC, audit logging, and guardrails."""

    def __init__(
        self,
        settings: GatewaySettings | None = None,
        telemetry: TelemetryDBConnector | None = None,
        github: GitHubConnector | None = None,
        runbooks: RunbookConnector | None = None,
        executor: ResilientExecutor | None = None,
        rbac: RBACPolicy | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.settings = settings if settings is not None else get_settings()
        self.telemetry = telemetry if telemetry is not None else TelemetryDBConnector(self.settings)
        self.github = github if github is not None else GitHubConnector(self.settings)
        self.runbooks = runbooks if runbooks is not None else RunbookConnector(self.settings)
        self.executor = executor if executor is not None else ResilientExecutor(self.settings)
        self.rbac = rbac if rbac is not None else RBACPolicy()
        self.audit_logger = audit_logger if audit_logger is not None else AuditLogger(self.settings)

    def _sanitize_message(self, text: str, max_chars: int = _MAX_ERROR_MESSAGE_CHARS) -> str:
        redacted = redact_secrets(text, self.settings)
        # Strip raw Python traceback frames so internal paths never reach the agent.
        cleaned_lines: list[str] = []
        for raw_line in redacted.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("Traceback (most recent call last)"):
                continue
            if line.startswith('File "') and ", line " in line:
                continue
            cleaned_lines.append(line)
        collapsed = " ".join(cleaned_lines) if cleaned_lines else "Unexpected error."
        return _truncate_text(collapsed, max_chars)

    def _classify_error(
        self,
        source: str,
        exc: BaseException,
        latency_ms: int,
    ) -> tuple[SourceStatus, str]:
        if isinstance(exc, OpenCircuitError):
            msg = self._sanitize_message(str(exc.message))
            status = SourceStatus(
                state="open_circuit",
                latency_ms=latency_ms,
                error_code=exc.error_code,
                message=msg,
            )
            warning = f"{source} circuit breaker is open; request failed fast ({msg})."
            return status, _truncate_text(warning, _MAX_WARNING_CHARS)

        if isinstance(exc, TimeoutError):
            timeout_s = self.settings.connector_timeout_seconds
            msg = f"{source} timed out after {timeout_s:.1f}s."
            status = SourceStatus(
                state="error",
                latency_ms=latency_ms,
                error_code="TIMEOUT",
                message=msg,
            )
            return status, _truncate_text(msg, _MAX_WARNING_CHARS)

        if isinstance(exc, ValidationError):
            msg = self._sanitize_message(_format_validation_error(exc))
            status = SourceStatus(
                state="error",
                latency_ms=latency_ms,
                error_code="VALIDATION_ERROR",
                message=msg,
            )
            return status, _truncate_text(f"{source} validation failed: {msg}", _MAX_WARNING_CHARS)

        if isinstance(exc, ConnectorException):
            msg = self._sanitize_message(str(exc.message))
            status = SourceStatus(
                state="error",
                latency_ms=latency_ms,
                error_code=exc.error_code,
                message=msg,
            )
            warning = f"{source} error ({exc.error_code}): {msg}"
            return status, _truncate_text(warning, _MAX_WARNING_CHARS)

        exc_name = type(exc).__name__
        detail = self._sanitize_message(str(exc))
        msg = f"{source} failed unexpectedly ({exc_name}): {detail}"
        msg = _truncate_text(msg, _MAX_ERROR_MESSAGE_CHARS)
        status = SourceStatus(
            state="error",
            latency_ms=latency_ms,
            error_code="INTERNAL_ERROR",
            message=msg,
        )
        return status, _truncate_text(msg, _MAX_WARNING_CHARS)

    async def _run_resilient_call(
        self,
        source: str,
        operation: Callable[[], Awaitable[T]],
    ) -> tuple[int, T | BaseException]:
        start = time.perf_counter()
        try:
            result = await self.executor.run(source, operation)
            return _elapsed_ms(start), result
        except Exception as exc:
            return _elapsed_ms(start), exc

    async def _run_health_probe(
        self,
        operation: Callable[[], Awaitable[ConnectorHealthRecord]],
    ) -> tuple[int, ConnectorHealthRecord | BaseException]:
        # Health checks observe connectors directly without tripping circuit breakers
        # or injecting chaos faults, while still enforcing the per-connector timeout.
        start = time.perf_counter()
        try:
            result = await asyncio.wait_for(
                operation(),
                timeout=self.settings.connector_timeout_seconds,
            )
            return _elapsed_ms(start), result
        except Exception as exc:
            return _elapsed_ms(start), exc

    def _finalize_response(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        response: GatewayResponse,
        decision: str = "allow",
        reason: str | None = None,
    ) -> GatewayResponse:
        bounded = self._enforce_payload_limit(response)
        audit_decision = "deny" if decision == "deny" else "allow"
        audit_reason = reason
        if audit_reason is None and bounded.status == "error" and bounded.warnings:
            audit_reason = bounded.warnings[0]
        self.audit_logger.log_tool_call(
            tool_name=tool_name,
            arguments=arguments,
            response=bounded,
            decision=audit_decision,
            reason=audit_reason,
        )
        return bounded

    def _check_rbac(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        start: float,
    ) -> GatewayResponse | None:
        decision = self.rbac.check(self.settings.user_role, tool_name)
        if decision.allowed:
            return None
        response = GatewayResponse(
            status="denied",
            latency_ms=_elapsed_ms(start),
            sources_queried=[],
            source_statuses={},
            data=DeniedData(
                reason=decision.reason,
                required_roles=decision.required_roles,
                current_role=decision.role,
                tool_name=tool_name,
            ),
            warnings=[_truncate_text(f"Access denied: {decision.reason}", _MAX_WARNING_CHARS)],
        )
        return self._finalize_response(
            tool_name=tool_name,
            arguments=arguments,
            response=response,
            decision="deny",
            reason=decision.reason,
        )

    def _validation_error_response(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        start: float,
        exc: ValidationError,
    ) -> GatewayResponse:
        msg = self._sanitize_message(_format_validation_error(exc))
        response = GatewayResponse(
            status="error",
            latency_ms=_elapsed_ms(start),
            sources_queried=[],
            source_statuses={},
            data=None,
            warnings=[_truncate_text(f"Invalid input: {msg}", _MAX_WARNING_CHARS)],
        )
        return self._finalize_response(
            tool_name=tool_name,
            arguments=arguments,
            response=response,
            decision="allow",
            reason=msg,
        )

    def _enforce_payload_limit(self, response: GatewayResponse) -> GatewayResponse:
        limit = self.settings.max_payload_bytes
        if _payload_size_bytes(response) <= limit:
            return response

        trimmed = response.model_copy(deep=True)
        notice = f"Response exceeded {limit} bytes; verbose fields were truncated."
        if notice not in trimmed.warnings:
            trimmed.warnings.append(notice)

        # Progressively shrink large fields until the serialized JSON fits within budget.
        for _ in range(256):
            if _payload_size_bytes(trimmed) <= limit:
                return trimmed
            if not self._trim_one_step(trimmed):
                break

        # Final safeguard for oversized warnings or status messages.
        if _payload_size_bytes(trimmed) > limit:
            trimmed.warnings = [_truncate_text(w, 100) for w in trimmed.warnings[:4]]
            for status_obj in trimmed.source_statuses.values():
                if status_obj.message:
                    status_obj.message = _truncate_text(status_obj.message, 80)

        while _payload_size_bytes(trimmed) > limit and len(trimmed.warnings) > 1:
            trimmed.warnings.pop()

        return trimmed

    def _trim_one_step(self, response: GatewayResponse) -> bool:
        data = response.data
        if isinstance(data, RunbookData):
            return self._trim_runbook(data)
        if isinstance(data, TelemetryData):
            return self._trim_telemetry(data)
        if isinstance(data, GitHubSearchData):
            return self._trim_github(data)
        if isinstance(data, IncidentInvestigationResult):
            # Preserve actionable rollback runbook steps and telemetry.summary:
            # trim raw telemetry rows and verbose GitHub payloads before runbook markdown.
            if data.telemetry is not None and self._clear_telemetry_notes(data.telemetry):
                return True
            if data.github is not None and self._trim_github_summaries(data.github):
                return True
            if data.telemetry is not None and self._drop_telemetry_tail(data.telemetry):
                return True
            if data.github is not None and self._drop_github_tail(data.github):
                return True
            if data.runbook is not None and self._trim_runbook(data.runbook):
                return True
            if data.correlation is not None and len(data.correlation.summary) > 120:
                data.correlation.summary = _truncate_text(data.correlation.summary, 120)
                return True
            return False
        if isinstance(data, ConnectorHealthData):
            changed = False
            for rec in data.connectors:
                if rec.last_error and len(rec.last_error) > 80:
                    rec.last_error = _truncate_text(rec.last_error, 80)
                    changed = True
            return changed
        if isinstance(data, IncidentTicketData) and len(data.summary) > 120:
            data.summary = _truncate_text(data.summary, 120)
            return True
        return False

    @staticmethod
    def _trim_runbook(runbook: RunbookData) -> bool:
        if not runbook.steps_markdown:
            return False
        current_len = len(runbook.steps_markdown)
        new_len = 0 if current_len <= 120 else max(100, current_len // 2)
        runbook.steps_markdown = _truncate_text(runbook.steps_markdown, new_len)
        runbook.content_chars = len(runbook.steps_markdown)
        runbook.truncated = True
        return True

    @staticmethod
    def _clear_telemetry_notes(telemetry: TelemetryData) -> bool:
        cleared_notes = False
        for metric in telemetry.metrics:
            if metric.notes:
                metric.notes = None
                cleared_notes = True
        if cleared_notes:
            telemetry.truncated = True
        return cleared_notes

    @staticmethod
    def _drop_telemetry_tail(telemetry: TelemetryData) -> bool:
        if not telemetry.metrics:
            return False
        drop = max(1, len(telemetry.metrics) // 2)
        telemetry.metrics = telemetry.metrics[:-drop] if drop < len(telemetry.metrics) else []
        telemetry.truncated = True
        return True

    @classmethod
    def _trim_telemetry(cls, telemetry: TelemetryData) -> bool:
        if cls._clear_telemetry_notes(telemetry):
            return True
        return cls._drop_telemetry_tail(telemetry)

    @staticmethod
    def _trim_github_summaries(github: GitHubSearchData) -> bool:
        changed = False
        for item in github.items:
            if len(item.summary) > 140:
                item.summary = _truncate_text(item.summary, 140)
                changed = True
        if changed:
            github.truncated = True
        return changed

    @staticmethod
    def _drop_github_tail(github: GitHubSearchData) -> bool:
        if not github.items:
            return False
        drop = max(1, len(github.items) // 2)
        github.items = github.items[:-drop] if drop < len(github.items) else []
        github.truncated = True
        return True

    @classmethod
    def _trim_github(cls, github: GitHubSearchData) -> bool:
        if cls._trim_github_summaries(github):
            return True
        return cls._drop_github_tail(github)

    def _build_correlation(
        self,
        service_name: str,
        telemetry: TelemetryData | None,
        github: GitHubSearchData | None,
        runbook: RunbookData | None,
        failed_sources: list[str],
    ) -> IncidentCorrelation:
        suspected_sha: str | None = None
        if telemetry is not None:
            suspected_sha = telemetry.summary.latest_deployment_sha
            if not suspected_sha:
                for metric in telemetry.metrics:
                    if metric.sla_breached and metric.deployment_sha:
                        suspected_sha = metric.deployment_sha
                        break
            if not suspected_sha:
                for metric in telemetry.metrics:
                    if metric.deployment_sha:
                        suspected_sha = metric.deployment_sha
                        break

        linked_pr_numbers: list[int] = []
        if suspected_sha and github is not None:
            sha_lower = suspected_sha.lower()
            for item in github.items:
                if item.kind != "pr":
                    continue
                item_sha = (item.commit_sha or "").lower()
                sha_match = bool(
                    item_sha
                    and (sha_lower == item_sha or sha_lower in item_sha or item_sha in sha_lower)
                )
                text_match = sha_lower in item.title.lower() or sha_lower in item.summary.lower()
                if (sha_match or text_match) and item.number not in linked_pr_numbers:
                    linked_pr_numbers.append(item.number)

        recommended_runbook_id = runbook.id if runbook is not None else None

        summary_parts: list[str] = [f"Investigation for '{service_name}':"]
        if telemetry is not None:
            max_p99 = telemetry.summary.max_p99_ms
            p99_txt = f"{max_p99:.1f}ms" if max_p99 is not None else "n/a"
            summary_parts.append(
                f"{telemetry.summary.record_count} metric record(s), "
                f"max p99 {p99_txt}, {telemetry.summary.sla_breach_count} SLA breach(es)"
                + (f", latest deploy {suspected_sha}." if suspected_sha else ".")
            )
        else:
            summary_parts.append("telemetry unavailable.")

        if github is not None:
            if linked_pr_numbers:
                pr_list = ", ".join(f"#{num}" for num in linked_pr_numbers)
                summary_parts.append(
                    f"Matched {len(github.items)} GitHub item(s); linked PR(s) {pr_list}."
                )
            else:
                summary_parts.append(f"Matched {len(github.items)} GitHub item(s).")
        else:
            summary_parts.append("GitHub context unavailable.")

        if runbook is not None:
            summary_parts.append(f"Recommended runbook: {runbook.id} ({runbook.title}).")
        else:
            summary_parts.append("No runbook available.")

        if failed_sources:
            summary_parts.append(f"Degraded sources: {', '.join(failed_sources)}.")

        return IncidentCorrelation(
            suspected_commit_sha=suspected_sha,
            linked_pr_numbers=linked_pr_numbers,
            recommended_runbook_id=recommended_runbook_id,
            summary=_truncate_text(" ".join(summary_parts), 500),
        )

    async def query_incident_metrics(
        self,
        service_name: str,
        window_hours: int = 24,
        limit: int = 20,
    ) -> GatewayResponse:
        start = time.perf_counter()
        raw_args = {
            "service_name": service_name,
            "window_hours": window_hours,
            "limit": limit,
        }
        denied = self._check_rbac(
            tool_name="query_incident_metrics",
            arguments=raw_args,
            start=start,
        )
        if denied is not None:
            return denied

        try:
            req = QueryIncidentMetricsInput(
                service_name=service_name,
                window_hours=window_hours,
                limit=limit,
            )
        except ValidationError as exc:
            return self._validation_error_response(
                tool_name="query_incident_metrics",
                arguments=raw_args,
                start=start,
                exc=exc,
            )

        call_ms, result = await self._run_resilient_call(
            SOURCE_TELEMETRY,
            lambda: self.telemetry.query_incident_metrics(req),
        )
        if isinstance(result, BaseException):
            status_obj, warning = self._classify_error(SOURCE_TELEMETRY, result, call_ms)
            response = GatewayResponse(
                status="error",
                latency_ms=_elapsed_ms(start),
                sources_queried=[SOURCE_TELEMETRY],
                source_statuses={SOURCE_TELEMETRY: status_obj},
                data=None,
                warnings=[warning],
            )
        else:
            response = GatewayResponse(
                status="ok",
                latency_ms=_elapsed_ms(start),
                sources_queried=[SOURCE_TELEMETRY],
                source_statuses={
                    SOURCE_TELEMETRY: SourceStatus(state="healthy", latency_ms=call_ms)
                },
                data=result,
                warnings=[],
            )
        return self._finalize_response(
            tool_name="query_incident_metrics",
            arguments=raw_args,
            response=response,
        )

    async def search_github_issues(
        self,
        query: str,
        state: IssueState = "all",
        limit: int = 10,
    ) -> GatewayResponse:
        start = time.perf_counter()
        raw_args = {"query": query, "state": state, "limit": limit}
        denied = self._check_rbac(
            tool_name="search_github_issues",
            arguments=raw_args,
            start=start,
        )
        if denied is not None:
            return denied

        try:
            req = SearchGitHubIssuesInput(query=query, state=state, limit=limit)
        except ValidationError as exc:
            return self._validation_error_response(
                tool_name="search_github_issues",
                arguments=raw_args,
                start=start,
                exc=exc,
            )

        call_ms, result = await self._run_resilient_call(
            SOURCE_GITHUB,
            lambda: self.github.search_issues(req),
        )
        if isinstance(result, BaseException):
            status_obj, warning = self._classify_error(SOURCE_GITHUB, result, call_ms)
            response = GatewayResponse(
                status="error",
                latency_ms=_elapsed_ms(start),
                sources_queried=[SOURCE_GITHUB],
                source_statuses={SOURCE_GITHUB: status_obj},
                data=None,
                warnings=[warning],
            )
        else:
            response = GatewayResponse(
                status="ok",
                latency_ms=_elapsed_ms(start),
                sources_queried=[SOURCE_GITHUB],
                source_statuses={SOURCE_GITHUB: SourceStatus(state="healthy", latency_ms=call_ms)},
                data=result,
                warnings=[],
            )
        return self._finalize_response(
            tool_name="search_github_issues",
            arguments=raw_args,
            response=response,
        )

    async def fetch_runbook(
        self,
        service_or_topic: str,
        max_chars: int = 2000,
    ) -> GatewayResponse:
        start = time.perf_counter()
        raw_args = {"service_or_topic": service_or_topic, "max_chars": max_chars}
        denied = self._check_rbac(
            tool_name="fetch_runbook",
            arguments=raw_args,
            start=start,
        )
        if denied is not None:
            return denied

        try:
            req = FetchRunbookInput(service_or_topic=service_or_topic, max_chars=max_chars)
        except ValidationError as exc:
            return self._validation_error_response(
                tool_name="fetch_runbook",
                arguments=raw_args,
                start=start,
                exc=exc,
            )

        call_ms, result = await self._run_resilient_call(
            SOURCE_RUNBOOKS,
            lambda: self.runbooks.fetch_runbook(req),
        )
        if isinstance(result, BaseException):
            status_obj, warning = self._classify_error(SOURCE_RUNBOOKS, result, call_ms)
            response = GatewayResponse(
                status="error",
                latency_ms=_elapsed_ms(start),
                sources_queried=[SOURCE_RUNBOOKS],
                source_statuses={SOURCE_RUNBOOKS: status_obj},
                data=None,
                warnings=[warning],
            )
        else:
            response = GatewayResponse(
                status="ok",
                latency_ms=_elapsed_ms(start),
                sources_queried=[SOURCE_RUNBOOKS],
                source_statuses={
                    SOURCE_RUNBOOKS: SourceStatus(state="healthy", latency_ms=call_ms)
                },
                data=result,
                warnings=[],
            )
        return self._finalize_response(
            tool_name="fetch_runbook",
            arguments=raw_args,
            response=response,
        )

    async def investigate_incident(
        self,
        service_name: str,
        window_hours: int = 24,
    ) -> GatewayResponse:
        start = time.perf_counter()
        raw_args = {"service_name": service_name, "window_hours": window_hours}
        denied = self._check_rbac(
            tool_name="investigate_incident",
            arguments=raw_args,
            start=start,
        )
        if denied is not None:
            return denied

        try:
            req = InvestigateIncidentInput(service_name=service_name, window_hours=window_hours)
        except ValidationError as exc:
            return self._validation_error_response(
                tool_name="investigate_incident",
                arguments=raw_args,
                start=start,
                exc=exc,
            )

        telemetry_req = QueryIncidentMetricsInput(
            service_name=req.service_name,
            window_hours=req.window_hours,
            limit=20,
        )
        github_req = SearchGitHubIssuesInput(query=req.service_name, state="all", limit=10)
        runbook_req = FetchRunbookInput(service_or_topic=req.service_name, max_chars=2000)

        results = await asyncio.gather(
            self._run_resilient_call(
                SOURCE_TELEMETRY,
                lambda: self.telemetry.query_incident_metrics(telemetry_req),
            ),
            self._run_resilient_call(
                SOURCE_GITHUB,
                lambda: self.github.search_issues(github_req),
            ),
            self._run_resilient_call(
                SOURCE_RUNBOOKS,
                lambda: self.runbooks.fetch_runbook(runbook_req),
            ),
            return_exceptions=True,
        )

        source_statuses: dict[str, SourceStatus] = {}
        warnings: list[str] = []
        failed_sources: list[str] = []

        telemetry_data: TelemetryData | None = None
        github_data: GitHubSearchData | None = None
        runbook_data: RunbookData | None = None

        for source, item in zip(_ALL_SOURCES, results, strict=True):
            if isinstance(item, BaseException):
                call_ms = _elapsed_ms(start)
                payload_or_exc: Any = item
            else:
                call_ms, payload_or_exc = item

            if isinstance(payload_or_exc, BaseException):
                status_obj, warning = self._classify_error(source, payload_or_exc, call_ms)
                source_statuses[source] = status_obj
                failed_sources.append(source)
                degraded_warning = _truncate_text(
                    f"failed_source: {source} — {warning}",
                    _MAX_WARNING_CHARS,
                )
                warnings.append(degraded_warning)
                continue

            source_statuses[source] = SourceStatus(state="healthy", latency_ms=call_ms)
            if source == SOURCE_TELEMETRY:
                telemetry_data = payload_or_exc
            elif source == SOURCE_GITHUB:
                github_data = payload_or_exc
            elif source == SOURCE_RUNBOOKS:
                runbook_data = payload_or_exc

        if not failed_sources:
            overall_status: GatewayStatus = "ok"
        elif len(failed_sources) < len(_ALL_SOURCES):
            overall_status = "degraded"
        else:
            overall_status = "error"

        correlation = self._build_correlation(
            service_name=req.service_name,
            telemetry=telemetry_data,
            github=github_data,
            runbook=runbook_data,
            failed_sources=failed_sources,
        )
        investigation = IncidentInvestigationResult(
            service_name=req.service_name,
            window_hours=req.window_hours,
            telemetry=telemetry_data,
            github=github_data,
            runbook=runbook_data,
            correlation=correlation,
            failed_sources=failed_sources,
        )

        response = GatewayResponse(
            status=overall_status,
            latency_ms=_elapsed_ms(start),
            sources_queried=list(_ALL_SOURCES),
            source_statuses=source_statuses,
            data=investigation,
            warnings=warnings,
        )
        return self._finalize_response(
            tool_name="investigate_incident",
            arguments=raw_args,
            response=response,
        )

    async def check_connector_health(self) -> GatewayResponse:
        start = time.perf_counter()
        raw_args: dict[str, Any] = {}
        denied = self._check_rbac(
            tool_name="check_connector_health",
            arguments=raw_args,
            start=start,
        )
        if denied is not None:
            return denied

        results = await asyncio.gather(
            self._run_health_probe(self.telemetry.health_check),
            self._run_health_probe(self.github.health_check),
            self._run_health_probe(self.runbooks.health_check),
            return_exceptions=True,
        )

        records: list[ConnectorHealthRecord] = []
        source_statuses: dict[str, SourceStatus] = {}
        warnings: list[str] = []
        unhealthy_count = 0

        for source, item in zip(_ALL_SOURCES, results, strict=True):
            breaker = self.executor.get_breaker(source)
            breaker_state = breaker.state
            breaker_failures = breaker.failure_count
            breaker_last_error = (
                self._sanitize_message(breaker.last_error) if breaker.last_error else None
            )

            if isinstance(item, BaseException):
                call_ms = _elapsed_ms(start)
                payload_or_exc: Any = item
            else:
                call_ms, payload_or_exc = item

            if isinstance(payload_or_exc, BaseException):
                status_obj, warning = self._classify_error(source, payload_or_exc, call_ms)
                circuit_state: CircuitState = (
                    "open"
                    if breaker_state == "open" or isinstance(payload_or_exc, OpenCircuitError)
                    else breaker_state
                )
                last_err = breaker_last_error or status_obj.message
                records.append(
                    ConnectorHealthRecord(
                        source=source,
                        mode=self.settings.gateway_mode,
                        healthy=False,
                        circuit_state=circuit_state,
                        recent_failure_count=max(1, breaker_failures),
                        last_error=last_err,
                        latency_ms=call_ms,
                    )
                )
                if circuit_state == "open":
                    status_obj = SourceStatus(
                        state="open_circuit",
                        latency_ms=call_ms,
                        error_code="OPEN_CIRCUIT",
                        message=last_err,
                    )
                source_statuses[source] = status_obj
                warnings.append(warning)
                unhealthy_count += 1
                continue

            record: ConnectorHealthRecord = payload_or_exc
            sanitized_record_error = (
                self._sanitize_message(record.last_error) if record.last_error else None
            )
            merged_state: CircuitState = breaker_state
            merged_failures = max(record.recent_failure_count, breaker_failures)
            merged_error = sanitized_record_error or breaker_last_error
            merged_healthy = record.healthy and merged_state != "open"
            record = record.model_copy(
                update={
                    "healthy": merged_healthy,
                    "circuit_state": merged_state,
                    "recent_failure_count": merged_failures,
                    "last_error": merged_error,
                }
            )
            records.append(record)

            if merged_state == "open":
                source_statuses[source] = SourceStatus(
                    state="open_circuit",
                    latency_ms=record.latency_ms or call_ms,
                    error_code="OPEN_CIRCUIT",
                    message=merged_error or f"{source} circuit breaker is open.",
                )
                warnings.append(f"{source} circuit breaker is open.")
                unhealthy_count += 1
            elif not merged_healthy:
                source_statuses[source] = SourceStatus(
                    state="error",
                    latency_ms=record.latency_ms or call_ms,
                    error_code="UNHEALTHY",
                    message=merged_error or f"{source} reported unhealthy status.",
                )
                warnings.append(
                    _truncate_text(
                        f"{source} is unhealthy: {merged_error or 'check failed.'}",
                        _MAX_WARNING_CHARS,
                    )
                )
                unhealthy_count += 1
            elif merged_state == "half_open":
                source_statuses[source] = SourceStatus(
                    state="degraded",
                    latency_ms=record.latency_ms or call_ms,
                    message=merged_error or f"{source} circuit breaker is half_open.",
                )
                warnings.append(f"{source} circuit breaker is half_open (awaiting recovery probe).")
                unhealthy_count += 1
            else:
                source_statuses[source] = SourceStatus(
                    state="healthy",
                    latency_ms=record.latency_ms or call_ms,
                )

        if unhealthy_count == 0:
            overall_status: GatewayStatus = "ok"
        elif unhealthy_count < len(_ALL_SOURCES):
            overall_status = "degraded"
        else:
            overall_status = "error"

        response = GatewayResponse(
            status=overall_status,
            latency_ms=_elapsed_ms(start),
            sources_queried=list(_ALL_SOURCES),
            source_statuses=source_statuses,
            data=ConnectorHealthData(
                gateway_mode=self.settings.gateway_mode,
                connectors=records,
            ),
            warnings=warnings,
        )
        return self._finalize_response(
            tool_name="check_connector_health",
            arguments=raw_args,
            response=response,
        )

    async def create_incident_ticket(
        self,
        service_name: str,
        severity: TicketSeverity,
        summary: str,
    ) -> GatewayResponse:
        start = time.perf_counter()
        raw_args = {
            "service_name": service_name,
            "severity": severity,
            "summary": summary,
        }
        denied = self._check_rbac(
            tool_name="create_incident_ticket",
            arguments=raw_args,
            start=start,
        )
        if denied is not None:
            return denied

        try:
            req = CreateIncidentTicketInput(
                service_name=service_name,
                severity=severity,
                summary=summary,
            )
        except ValidationError as exc:
            return self._validation_error_response(
                tool_name="create_incident_ticket",
                arguments=raw_args,
                start=start,
                exc=exc,
            )

        safe_summary = redact_secrets(req.summary, self.settings)
        ticket_status = "simulated" if self.settings.gateway_mode == "mock" else "created"
        ticket = IncidentTicketData(
            ticket_id=f"INC-{uuid4().hex[:6].upper()}",
            service_name=req.service_name,
            severity=req.severity,
            summary=safe_summary,
            created_by_role=self.settings.user_role,
            created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            status=ticket_status,
        )
        response = GatewayResponse(
            status="ok",
            latency_ms=_elapsed_ms(start),
            sources_queried=[],
            source_statuses={},
            data=ticket,
            warnings=[],
        )
        return self._finalize_response(
            tool_name="create_incident_ticket",
            arguments=raw_args,
            response=response,
        )


mcp = FastMCP("enterprise-mcp-gateway")

_default_gateway: EnterpriseMCPGateway | None = None


def get_gateway() -> EnterpriseMCPGateway:
    """Return the active EnterpriseMCPGateway instance, creating one if unset."""
    global _default_gateway
    if _default_gateway is None:
        _default_gateway = EnterpriseMCPGateway(settings=get_settings())
    return _default_gateway


def set_gateway(gateway: EnterpriseMCPGateway | None) -> None:
    """Override or clear the cached EnterpriseMCPGateway instance (used by tests)."""
    global _default_gateway
    _default_gateway = gateway


def reset_gateway() -> None:
    """Clear the cached EnterpriseMCPGateway instance so the next call rebuilds it."""
    set_gateway(None)


@mcp.tool()
async def query_incident_metrics(
    service_name: str,
    window_hours: int = 24,
    limit: int = 20,
) -> dict[str, Any]:
    """Query read-only incident latency, error rate, and SLA metrics for a service."""
    response = await get_gateway().query_incident_metrics(
        service_name=service_name,
        window_hours=window_hours,
        limit=limit,
    )
    return response.model_dump(mode="json")


@mcp.tool()
async def search_github_issues(
    query: str,
    state: IssueState = "all",
    limit: int = 10,
) -> dict[str, Any]:
    """Search allowlisted GitHub repository issues and pull requests."""
    response = await get_gateway().search_github_issues(
        query=query,
        state=state,
        limit=limit,
    )
    return response.model_dump(mode="json")


@mcp.tool()
async def fetch_runbook(
    service_or_topic: str,
    max_chars: int = 2000,
) -> dict[str, Any]:
    """Fetch an operational runbook with owner metadata and truncated steps."""
    response = await get_gateway().fetch_runbook(
        service_or_topic=service_or_topic,
        max_chars=max_chars,
    )
    return response.model_dump(mode="json")


@mcp.tool()
async def investigate_incident(
    service_name: str,
    window_hours: int = 24,
) -> dict[str, Any]:
    """Correlate telemetry, GitHub changes, and runbooks concurrently with partial degradation."""
    response = await get_gateway().investigate_incident(
        service_name=service_name,
        window_hours=window_hours,
    )
    return response.model_dump(mode="json")


@mcp.tool()
async def check_connector_health() -> dict[str, Any]:
    """Check mode, health status, and circuit-breaker state for all 3 connectors."""
    response = await get_gateway().check_connector_health()
    return response.model_dump(mode="json")


@mcp.tool()
async def create_incident_ticket(
    service_name: str,
    severity: TicketSeverity,
    summary: str,
) -> dict[str, Any]:
    """Create an incident ticket (requires oncall_engineer or admin; denied for viewer)."""
    response = await get_gateway().create_incident_ticket(
        service_name=service_name,
        severity=severity,
        summary=summary,
    )
    return response.model_dump(mode="json")


def main() -> None:
    """Run the Enterprise MCP Gateway over stdio transport."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
