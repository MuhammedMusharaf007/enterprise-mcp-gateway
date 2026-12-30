"""Pydantic v2 input/output contracts and response envelopes for Enterprise MCP Gateway."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

GatewayStatus = Literal["ok", "degraded", "error", "denied"]
SourceState = Literal["healthy", "degraded", "open_circuit", "error"]
CircuitState = Literal["closed", "open", "half_open"]
IssueState = Literal["open", "closed", "all"]
TicketSeverity = Literal["sev1", "sev2", "sev3"]


class ConnectorError(BaseModel):
    """Structured, sanitized error emitted by a connector."""

    source: str
    error_code: str
    message: str
    retryable: bool = False
    status_code: int | None = None


class SourceStatus(BaseModel):
    """Per-source health and execution summary inside GatewayResponse."""

    state: SourceState
    latency_ms: int
    error_code: str | None = None
    message: str | None = None


class QueryIncidentMetricsInput(BaseModel):
    """Validated inputs for query_incident_metrics."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    window_hours: int = Field(default=24, ge=1, le=168)
    limit: int = Field(default=20, ge=1, le=50)


class SearchGitHubIssuesInput(BaseModel):
    """Validated inputs for search_github_issues."""

    model_config = ConfigDict(extra="forbid")

    query: str
    state: IssueState = "all"
    limit: int = Field(default=10, ge=1, le=20)


class FetchRunbookInput(BaseModel):
    """Validated inputs for fetch_runbook."""

    model_config = ConfigDict(extra="forbid")

    service_or_topic: str
    max_chars: int = Field(default=2000, ge=500, le=4000)


class InvestigateIncidentInput(BaseModel):
    """Validated inputs for investigate_incident."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    window_hours: int = Field(default=24, ge=1, le=72)


class CreateIncidentTicketInput(BaseModel):
    """Validated inputs for create_incident_ticket."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    severity: TicketSeverity
    summary: str = Field(min_length=5, max_length=500)


class MetricRecord(BaseModel):
    """Single time-series telemetry row for a service."""

    id: int
    service_name: str
    recorded_at: str
    p50_ms: float
    p95_ms: float
    p99_ms: float
    error_rate_pct: float
    request_rate_rps: float
    sla_breached: bool
    region: str
    deployment_sha: str | None = None
    notes: str | None = None


class TelemetrySummary(BaseModel):
    """Aggregated summary metrics for a telemetry query window."""

    record_count: int
    max_p99_ms: float | None = None
    avg_error_rate_pct: float | None = None
    sla_breach_count: int = 0
    latest_deployment_sha: str | None = None


class TelemetryData(BaseModel):
    """Typed payload returned by query_incident_metrics."""

    service_name: str
    window_hours: int
    limit_applied: int
    truncated: bool = False
    summary: TelemetrySummary
    metrics: list[MetricRecord]


class GitHubIssueRecord(BaseModel):
    """Sanitized GitHub issue or pull request record."""

    number: int
    kind: Literal["issue", "pr"]
    title: str
    state: Literal["open", "closed"]
    repo: str
    author: str
    labels: list[str]
    created_at: str
    updated_at: str
    url: str
    commit_sha: str | None = None
    summary: str


class GitHubSearchData(BaseModel):
    """Typed payload returned by search_github_issues."""

    query: str
    repo: str
    state: IssueState
    total_matched: int
    truncated: bool = False
    items: list[GitHubIssueRecord]


class RunbookData(BaseModel):
    """Typed payload returned by fetch_runbook."""

    id: str
    title: str
    service: str
    owner: str
    escalation_channel: str
    last_updated: str
    tags: list[str]
    truncated: bool = False
    content_chars: int
    steps_markdown: str


class IncidentCorrelation(BaseModel):
    """Cross-source correlation synthesized from healthy connectors."""

    suspected_commit_sha: str | None = None
    linked_pr_numbers: list[int] = Field(default_factory=list)
    recommended_runbook_id: str | None = None
    summary: str


class IncidentInvestigationResult(BaseModel):
    """Typed payload returned by investigate_incident."""

    service_name: str
    window_hours: int
    telemetry: TelemetryData | None = None
    github: GitHubSearchData | None = None
    runbook: RunbookData | None = None
    correlation: IncidentCorrelation | None = None
    failed_sources: list[str] = Field(default_factory=list)


class ConnectorHealthRecord(BaseModel):
    """Health snapshot for a single connector."""

    source: str
    mode: Literal["mock", "live"]
    healthy: bool
    circuit_state: CircuitState = "closed"
    recent_failure_count: int = 0
    last_error: str | None = None
    latency_ms: int = 0


class ConnectorHealthData(BaseModel):
    """Typed payload returned by check_connector_health."""

    gateway_mode: Literal["mock", "live"]
    connectors: list[ConnectorHealthRecord]


class IncidentTicketData(BaseModel):
    """Typed payload returned by create_incident_ticket."""

    ticket_id: str
    service_name: str
    severity: TicketSeverity
    summary: str
    created_by_role: str
    created_at: str
    status: Literal["created", "simulated"]


class DeniedData(BaseModel):
    """Typed payload returned when RBAC or guardrails deny a request."""

    reason: str
    required_roles: list[str]
    current_role: str
    tool_name: str


PayloadData = (
    TelemetryData
    | GitHubSearchData
    | RunbookData
    | IncidentInvestigationResult
    | ConnectorHealthData
    | IncidentTicketData
    | DeniedData
    | None
)


class GatewayResponse(BaseModel):
    """Uniform structured JSON envelope returned by all MCP tools."""

    status: GatewayStatus
    latency_ms: int
    sources_queried: list[str] = Field(default_factory=list)
    source_statuses: dict[str, SourceStatus] = Field(default_factory=dict)
    data: PayloadData = None
    warnings: list[str] = Field(default_factory=list)
