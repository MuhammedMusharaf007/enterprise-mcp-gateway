"""Automated 15-case Chaos & Evaluation runner for Enterprise MCP Gateway."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from mcp_gateway.config import ChaosFaultSource, ChaosFaultType, GatewaySettings
from mcp_gateway.governance.audit import AuditLogger
from mcp_gateway.models import (
    ConnectorHealthData,
    GatewayResponse,
    GitHubSearchData,
    IncidentInvestigationResult,
    RunbookData,
    TelemetryData,
)
from mcp_gateway.resilience import chaos_override, clear_chaos_override
from mcp_gateway.server import EnterpriseMCPGateway

EvalCategory = Literal["normal", "fault_injection", "security"]

BENCHMARK_START_MARKER = "<!-- EVAL_BENCHMARK_START -->"
BENCHMARK_END_MARKER = "<!-- EVAL_BENCHMARK_END -->"

_DEFAULT_CASES_PATH = Path(__file__).resolve().parent / "cases.json"


class ChaosSpec(BaseModel):
    """Fault injection directive for a single evaluation case."""

    source: ChaosFaultSource = "none"
    fault_type: ChaosFaultType = "none"


class PreTripSpec(BaseModel):
    """Circuit-breaker pre-trip directive for open-circuit evaluation cases."""

    source: str
    count: int = Field(default=3, ge=1, le=20)


class EvalCase(BaseModel):
    """One declarative test case loaded from evals/cases.json."""

    id: str
    category: EvalCategory
    description: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    settings_overrides: dict[str, Any] = Field(default_factory=dict)
    chaos: ChaosSpec | None = None
    pre_trip_breaker: PreTripSpec | None = None
    assertions: dict[str, Any] = Field(default_factory=dict)


class CaseEvalResult(BaseModel):
    """Outcome of running a single evaluation case."""

    id: str
    category: EvalCategory
    tool: str
    passed: bool
    status: str
    expected_status: str
    latency_ms: float
    payload_bytes: int
    checks_passed: int
    checks_total: int
    failures: list[str] = Field(default_factory=list)


class EvalSummaryMetrics(BaseModel):
    """Aggregate pass-rate and latency metrics across an evaluation run."""

    total_cases: int
    passed_cases: int
    overall_pass_rate: float
    degradation_accuracy: float
    security_block_rate: float
    p50_latency_ms: float
    p95_latency_ms: float


class EvalReport(BaseModel):
    """Full serializable report returned by run_eval_suite()."""

    version: str
    generated_at: str
    summary: EvalSummaryMetrics
    results: list[CaseEvalResult]


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 1)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(ordered[low], 1)
    weight = rank - low
    return round(ordered[low] * (1.0 - weight) + ordered[high] * weight, 1)


def _rate_pct(passed: int, total: int) -> float:
    if total == 0:
        return 0.0
    return round((passed / total) * 100.0, 1)


def _check_condition(
    condition: bool,
    failure_msg: str,
    failures: list[str],
    counter: list[int],
) -> None:
    counter[0] += 1
    if condition:
        counter[1] += 1
    else:
        failures.append(failure_msg)


def _evaluate_assertions(
    case: EvalCase,
    response: GatewayResponse,
    raw_json: str,
    payload_bytes: int,
    elapsed_ms: float,
    audit_logger: AuditLogger,
) -> tuple[int, int, list[str]]:
    assertions = case.assertions
    failures: list[str] = []
    # counter = [total_checks, passed_checks]
    counter = [0, 0]

    def check(cond: bool, msg: str) -> None:
        _check_condition(cond, msg, failures, counter)

    if "expected_status" in assertions:
        expected = assertions["expected_status"]
        check(
            response.status == expected,
            f"status={response.status!r}, expected {expected!r}",
        )

    if assertions.get("no_traceback", True):
        has_tb = "Traceback (most recent call last)" in raw_json or (
            'File "' in raw_json and ", line " in raw_json
        )
        check(not has_tb, "response leaked raw Python traceback markers")

    if "max_payload_bytes" in assertions:
        cap = int(assertions["max_payload_bytes"])
        check(
            payload_bytes < cap,
            f"payload_bytes={payload_bytes}, expected < {cap}",
        )

    if "max_latency_ms" in assertions:
        cap_ms = float(assertions["max_latency_ms"])
        check(
            elapsed_ms <= cap_ms,
            f"latency_ms={elapsed_ms:.1f}, expected <= {cap_ms:.1f}",
        )

    if "warning_contains" in assertions:
        joined = " | ".join(response.warnings).lower()
        for needle in assertions["warning_contains"]:
            check(
                needle.lower() in joined,
                f"warnings missing {needle!r}: {response.warnings!r}",
            )

    if "warning_contains_any" in assertions:
        joined = " | ".join(response.warnings).lower()
        needles = assertions["warning_contains_any"]
        check(
            any(str(n).lower() in joined for n in needles),
            f"warnings missing any of {needles!r}: {response.warnings!r}",
        )

    if "source_error_codes" in assertions:
        for src, expected_code in assertions["source_error_codes"].items():
            st = response.source_statuses.get(src)
            actual = st.error_code if st is not None else None
            check(
                actual == expected_code,
                f"source_statuses[{src!r}].error_code={actual!r}, expected {expected_code!r}",
            )

    if "source_states" in assertions:
        for src, expected_state in assertions["source_states"].items():
            st = response.source_statuses.get(src)
            actual = st.state if st is not None else None
            check(
                actual == expected_state,
                f"source_statuses[{src!r}].state={actual!r}, expected {expected_state!r}",
            )

    if "source_max_latency_ms" in assertions:
        for src, max_ms in assertions["source_max_latency_ms"].items():
            st = response.source_statuses.get(src)
            actual = st.latency_ms if st is not None else None
            check(
                actual is not None and actual < int(max_ms),
                f"source_statuses[{src!r}].latency_ms={actual!r}, expected < {max_ms}",
            )

    if "healthy_sources" in assertions:
        for src in assertions["healthy_sources"]:
            st = response.source_statuses.get(src)
            actual = st.state if st is not None else None
            check(
                actual == "healthy",
                f"source_statuses[{src!r}].state={actual!r}, expected 'healthy'",
            )

    if "audit_decision" in assertions:
        expected_dec = assertions["audit_decision"]
        entries = audit_logger.read_entries()
        check(
            any(entry.decision == expected_dec for entry in entries),
            f"audit log missing decision={expected_dec!r}",
        )

    data = response.data
    if isinstance(data, IncidentInvestigationResult):
        if "failed_sources" in assertions:
            expected_failed = assertions["failed_sources"]
            check(
                data.failed_sources == expected_failed,
                f"failed_sources={data.failed_sources!r}, expected {expected_failed!r}",
            )
        if "max_p99_gt" in assertions:
            p99 = data.telemetry.summary.max_p99_ms if data.telemetry is not None else None
            check(
                p99 is not None and p99 > float(assertions["max_p99_gt"]),
                f"max_p99_ms={p99!r}, expected > {assertions['max_p99_gt']}",
            )
        if "investigation_telemetry_record_count" in assertions:
            cnt = data.telemetry.summary.record_count if data.telemetry is not None else None
            expected_cnt = int(assertions["investigation_telemetry_record_count"])
            check(
                cnt == expected_cnt,
                f"telemetry.summary.record_count={cnt!r}, expected {expected_cnt}",
            )
        if "suspected_commit_sha" in assertions:
            actual_sha = data.correlation.suspected_commit_sha if data.correlation else None
            expected_sha = assertions["suspected_commit_sha"]
            check(
                actual_sha == expected_sha,
                f"suspected_commit_sha={actual_sha!r}, expected {expected_sha!r}",
            )
        if "linked_pr_contains" in assertions:
            prs = data.correlation.linked_pr_numbers if data.correlation else []
            target_pr = int(assertions["linked_pr_contains"])
            check(
                target_pr in prs,
                f"linked_pr_numbers={prs!r}, expected #{target_pr}",
            )
        if "recommended_runbook_id" in assertions:
            actual_rb = data.correlation.recommended_runbook_id if data.correlation else None
            expected_rb = assertions["recommended_runbook_id"]
            check(
                actual_rb == expected_rb,
                f"recommended_runbook_id={actual_rb!r}, expected {expected_rb!r}",
            )
        if "runbook_content_chars_gt" in assertions:
            rb_chars = data.runbook.content_chars if data.runbook is not None else 0
            min_chars = int(assertions["runbook_content_chars_gt"])
            check(
                rb_chars > min_chars,
                f"runbook.content_chars={rb_chars}, expected > {min_chars}",
            )
        if assertions.get("require_telemetry_and_runbook"):
            check(
                data.telemetry is not None and data.telemetry.summary.record_count > 0,
                "expected non-empty telemetry data",
            )
            check(
                data.runbook is not None and data.runbook.content_chars > 0,
                "expected intact runbook data",
            )
        if assertions.get("require_telemetry_and_github"):
            check(
                data.telemetry is not None and data.telemetry.summary.record_count > 0,
                "expected non-empty telemetry data",
            )
            check(
                data.github is not None and len(data.github.items) > 0,
                "expected non-empty github data",
            )
        if assertions.get("require_github_and_runbook"):
            check(
                data.github is not None and len(data.github.items) > 0,
                "expected non-empty github data",
            )
            check(
                data.runbook is not None and data.runbook.content_chars > 0,
                "expected intact runbook data",
            )
    else:
        for inv_key in (
            "failed_sources",
            "max_p99_gt",
            "investigation_telemetry_record_count",
            "suspected_commit_sha",
            "linked_pr_contains",
            "recommended_runbook_id",
            "runbook_content_chars_gt",
            "require_telemetry_and_runbook",
            "require_telemetry_and_github",
            "require_github_and_runbook",
        ):
            if assertions.get(inv_key) is not None and assertions.get(inv_key) is not False:
                check(False, f"assertion {inv_key!r} requires IncidentInvestigationResult data")

    if "telemetry_record_count" in assertions:
        if isinstance(data, TelemetryData):
            expected_cnt = int(assertions["telemetry_record_count"])
            check(
                data.summary.record_count == expected_cnt and len(data.metrics) == expected_cnt,
                f"telemetry count={data.summary.record_count}/{len(data.metrics)}, "
                f"expected {expected_cnt}",
            )
        else:
            check(False, "expected TelemetryData payload")

    if "telemetry_truncated" in assertions:
        if isinstance(data, TelemetryData):
            expected_trunc = bool(assertions["telemetry_truncated"])
            check(
                data.truncated is expected_trunc,
                f"telemetry.truncated={data.truncated!r}, expected {expected_trunc!r}",
            )
        else:
            check(False, "expected TelemetryData payload")

    if any(k.startswith("github_") for k in assertions):
        if isinstance(data, GitHubSearchData):
            if "github_all_state" in assertions:
                exp_state = assertions["github_all_state"]
                check(
                    len(data.items) > 0
                    and all(item.state == exp_state for item in data.items),
                    f"expected non-empty github items all in state {exp_state!r}",
                )
            if "github_any_number_in" in assertions:
                wanted = {int(n) for n in assertions["github_any_number_in"]}
                found = {item.number for item in data.items}
                check(
                    bool(found & wanted),
                    f"github numbers {sorted(found)} missing any of {sorted(wanted)}",
                )
            if "github_max_summary_chars" in assertions:
                cap_chars = int(assertions["github_max_summary_chars"])
                check(
                    all(len(item.summary) <= cap_chars for item in data.items),
                    f"github item summary exceeded {cap_chars} chars",
                )
        else:
            check(False, "expected GitHubSearchData payload")

    if any(k.startswith("runbook_") and k != "runbook_content_chars_gt" for k in assertions):
        if isinstance(data, RunbookData):
            if "runbook_id" in assertions:
                check(
                    data.id == assertions["runbook_id"],
                    f"runbook.id={data.id!r}, expected {assertions['runbook_id']!r}",
                )
            if "runbook_max_content_chars" in assertions:
                max_c = int(assertions["runbook_max_content_chars"])
                check(
                    data.content_chars <= max_c and len(data.steps_markdown) <= max_c,
                    f"runbook content_chars={data.content_chars}, expected <= {max_c}",
                )
            if "runbook_truncated" in assertions:
                exp_t = bool(assertions["runbook_truncated"])
                check(
                    data.truncated is exp_t,
                    f"runbook.truncated={data.truncated!r}, expected {exp_t!r}",
                )
        else:
            check(False, "expected RunbookData payload")

    if any(k.startswith("health_") for k in assertions):
        if isinstance(data, ConnectorHealthData):
            if "health_connector_count" in assertions:
                exp_c = int(assertions["health_connector_count"])
                check(
                    len(data.connectors) == exp_c,
                    f"health connectors={len(data.connectors)}, expected {exp_c}",
                )
            if assertions.get("health_all_healthy"):
                check(
                    all(rec.healthy for rec in data.connectors),
                    "not all connectors reported healthy=True",
                )
            if "health_all_circuit_state" in assertions:
                exp_cs = assertions["health_all_circuit_state"]
                check(
                    all(rec.circuit_state == exp_cs for rec in data.connectors),
                    f"not all connectors had circuit_state={exp_cs!r}",
                )
        else:
            check(False, "expected ConnectorHealthData payload")

    return counter[1], counter[0], failures


async def _invoke_tool(gateway: EnterpriseMCPGateway, tool: str, args: dict[str, Any]) -> Any:
    if tool == "query_incident_metrics":
        return await gateway.query_incident_metrics(**args)
    if tool == "search_github_issues":
        return await gateway.search_github_issues(**args)
    if tool == "fetch_runbook":
        return await gateway.fetch_runbook(**args)
    if tool == "investigate_incident":
        return await gateway.investigate_incident(**args)
    if tool == "check_connector_health":
        return await gateway.check_connector_health()
    if tool == "create_incident_ticket":
        return await gateway.create_incident_ticket(**args)
    raise ValueError(f"Unknown eval tool: {tool!r}")


async def _run_single_case(case: EvalCase, audit_dir: Path) -> CaseEvalResult:
    base_settings: dict[str, Any] = {
        "gateway_mode": "mock",
        "user_role": "oncall_engineer",
        "chaos_fault_source": "none",
        "chaos_fault_type": "none",
        "audit_log_path": audit_dir / f"{case.id}.jsonl",
    }
    base_settings.update(case.settings_overrides)
    settings = GatewaySettings(**base_settings)
    audit_logger = AuditLogger(settings)
    gateway = EnterpriseMCPGateway(settings=settings, audit_logger=audit_logger)

    if case.pre_trip_breaker is not None:
        breaker = gateway.executor.get_breaker(case.pre_trip_breaker.source)
        for i in range(case.pre_trip_breaker.count):
            breaker.record_failure(f"Pre-tripped upstream failure #{i + 1}")

    clear_chaos_override()
    start = time.perf_counter()
    try:
        if case.chaos is not None:
            with chaos_override(case.chaos.source, case.chaos.fault_type):
                response: GatewayResponse = await _invoke_tool(gateway, case.tool, case.args)
        else:
            response = await _invoke_tool(gateway, case.tool, case.args)
    finally:
        clear_chaos_override()
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

    raw_json = response.model_dump_json()
    payload_bytes = len(raw_json.encode("utf-8"))
    passed_checks, total_checks, failures = _evaluate_assertions(
        case=case,
        response=response,
        raw_json=raw_json,
        payload_bytes=payload_bytes,
        elapsed_ms=elapsed_ms,
        audit_logger=audit_logger,
    )

    return CaseEvalResult(
        id=case.id,
        category=case.category,
        tool=case.tool,
        passed=(passed_checks == total_checks and not failures),
        status=response.status,
        expected_status=str(case.assertions.get("expected_status", "")),
        latency_ms=elapsed_ms,
        payload_bytes=payload_bytes,
        checks_passed=passed_checks,
        checks_total=total_checks,
        failures=failures,
    )


async def run_eval_suite(cases_path: Path | None = None) -> EvalReport:
    """Execute all cases in evals/cases.json using isolated temp audit logs."""
    resolved_path = cases_path if cases_path is not None else _DEFAULT_CASES_PATH
    raw_doc = json.loads(resolved_path.read_text(encoding="utf-8"))
    version = str(raw_doc.get("version", "1.0"))
    cases = [EvalCase.model_validate(item) for item in raw_doc["cases"]]

    results: list[CaseEvalResult] = []
    with tempfile.TemporaryDirectory(prefix="mcp_gateway_eval_") as tmp_dir:
        audit_dir = Path(tmp_dir)
        for case in cases:
            results.append(await _run_single_case(case, audit_dir))

    total = len(results)
    passed = sum(1 for r in results if r.passed)
    fault_results = [r for r in results if r.category == "fault_injection"]
    sec_results = [r for r in results if r.category == "security"]
    latencies = [r.latency_ms for r in results]

    summary = EvalSummaryMetrics(
        total_cases=total,
        passed_cases=passed,
        overall_pass_rate=_rate_pct(passed, total),
        degradation_accuracy=_rate_pct(
            sum(1 for r in fault_results if r.passed),
            len(fault_results),
        ),
        security_block_rate=_rate_pct(
            sum(1 for r in sec_results if r.passed),
            len(sec_results),
        ),
        p50_latency_ms=_percentile(latencies, 50.0),
        p95_latency_ms=_percentile(latencies, 95.0),
    )

    return EvalReport(
        version=version,
        generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        summary=summary,
        results=results,
    )


def render_markdown_report(report: EvalReport) -> str:
    """Render summary metrics and per-case results as Markdown tables."""
    s = report.summary
    lines = [
        f"Measured in `GATEWAY_MODE=mock` via `uv run python evals/run_evals.py` "
        f"(suite v{report.version}, {report.generated_at}).",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| **Overall Pass Rate** | {s.passed_cases}/{s.total_cases} "
        f"({s.overall_pass_rate:.1f}%) |",
        f"| **Degradation Accuracy** | {s.degradation_accuracy:.1f}% |",
        f"| **Security Block Rate** | {s.security_block_rate:.1f}% |",
        f"| **p50 Latency** | {s.p50_latency_ms:.1f} ms |",
        f"| **p95 Latency** | {s.p95_latency_ms:.1f} ms |",
        "",
        "| Case ID | Category | Tool | Status | Latency (ms) | Payload (B) | Result |",
        "| :--- | :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for r in report.results:
        badge = "PASS" if r.passed else "FAIL"
        lines.append(
            f"| `{r.id}` | `{r.category}` | `{r.tool}` | `{r.status}` | "
            f"{r.latency_ms:.1f} | {r.payload_bytes} | {badge} |"
        )
    failing = [r for r in report.results if not r.passed]
    if failing:
        lines.extend(["", "### Failures"])
        for r in failing:
            lines.append(f"- `{r.id}`: {'; '.join(r.failures)}")
    return "\n".join(lines)


def update_readme_benchmark(readme_path: Path, report: EvalReport) -> None:
    """Replace content strictly between EVAL_BENCHMARK_START and EVAL_BENCHMARK_END markers."""
    content = readme_path.read_text(encoding="utf-8")
    start_idx = content.find(BENCHMARK_START_MARKER)
    end_idx = content.find(BENCHMARK_END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        raise ValueError(
            f"{readme_path} must contain {BENCHMARK_START_MARKER} before {BENCHMARK_END_MARKER}."
        )
    prefix = content[: start_idx + len(BENCHMARK_START_MARKER)]
    suffix = content[end_idx:]
    rendered = render_markdown_report(report)
    readme_path.write_text(f"{prefix}\n\n{rendered}\n\n{suffix}", encoding="utf-8")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the 15-case Chaos & Eval suite for Enterprise MCP Gateway."
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=_DEFAULT_CASES_PATH,
        help="Path to evaluation cases JSON file (default: evals/cases.json).",
    )
    parser.add_argument(
        "--update-readme",
        type=Path,
        default=None,
        help="Optional README path whose benchmark markers will be updated in place.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional output path to write the full JSON EvalReport.",
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    report = asyncio.run(run_eval_suite(cases_path=args.cases))
    markdown = render_markdown_report(report)
    print(markdown)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    if args.update_readme is not None:
        update_readme_benchmark(args.update_readme, report)

    return 0 if report.summary.passed_cases == report.summary.total_cases else 1


if __name__ == "__main__":
    raise SystemExit(main())
