"""Reproducible 60-second CLI demo for Enterprise MCP Gateway.

Showcases:
  Act 1: Healthy multi-source incident investigation (mock mode).
  Act 2: Mid-session GitHub HTTP 429 outage with graceful degradation.
  Act 3: Deterministic RBAC denial for viewer role on write-adjacent tool.
  Act 4: Structured JSONL audit log tail for this demo session.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

from mcp_gateway.config import GatewaySettings, redact_secrets
from mcp_gateway.models import (
    DeniedData,
    GatewayResponse,
    IncidentInvestigationResult,
)
from mcp_gateway.resilience.chaos import chaos_override
from mcp_gateway.server import EnterpriseMCPGateway

_REPO_ROOT = Path(__file__).resolve().parents[1]
_WIDTH = 72
_DEFAULT_AUDIT_LOG = _REPO_ROOT / "logs" / "audit.jsonl"


def _banner(title: str, subtitle: str | None = None) -> None:
    print()
    print("=" * _WIDTH)
    print(f"  {title}")
    if subtitle:
        print(f"  {subtitle}")
    print("=" * _WIDTH)


def _pause(seconds: float, *, fast: bool) -> None:
    if not fast and seconds > 0:
        time.sleep(seconds)


def _payload_bytes(response: GatewayResponse) -> int:
    return len(response.model_dump_json().encode("utf-8"))


def _count_existing_lines(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8") as handle:
        return sum(1 for line in handle if line.strip())


def _read_new_lines(path: Path, start_line_count: int) -> list[str]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as handle:
        lines = [line.strip() for line in handle if line.strip()]
    return lines[start_line_count:]


def _print_source_table(response: GatewayResponse) -> None:
    print("  Sources:")
    for source in response.sources_queried:
        st = response.source_statuses.get(source)
        if st is None:
            continue
        detail = f" ({st.error_code})" if st.error_code else ""
        print(f"    - {source:<14} {st.state:<12} {st.latency_ms:>4} ms{detail}")


def _preview_runbook_steps(markdown: str, max_lines: int = 5) -> list[str]:
    lines = [line.strip() for line in markdown.splitlines() if line.strip()]
    return lines[:max_lines]


def _check_clean_output(text: str, settings: GatewaySettings) -> bool:
    forbidden = ["Traceback (most recent call last)", 'File "']
    for secret in (settings.github_token, settings.notion_api_key, settings.postgres_dsn):
        if secret and secret.strip():
            forbidden.append(secret.strip())
    return not any(token in text for token in forbidden)


def _format_audit_line(raw_line: str, index: int) -> str:
    entry = json.loads(raw_line)
    failed = ", ".join(entry.get("failed_sources") or []) or "none"
    return (
        f"  [{index}] {entry['timestamp']} | role={entry['user_role']} | "
        f"tool={entry['tool_name']}\n"
        f"      decision={entry['decision']} | status={entry['status']} | "
        f"degraded={entry['degraded']} | latency_ms={entry['latency_ms']} | "
        f"bytes={entry['payload_bytes']} | failed_sources=[{failed}]"
    )


async def run_demo(*, fast: bool = False, audit_log_path: Path | None = None) -> int:
    """Execute the 4-act Enterprise MCP Gateway demo and return process exit code."""
    target_audit_log = audit_log_path if audit_log_path is not None else _DEFAULT_AUDIT_LOG
    start_lines = _count_existing_lines(target_audit_log)

    oncall_settings = GatewaySettings(
        gateway_mode="mock",
        user_role="oncall_engineer",
        audit_log_path=target_audit_log,
        chaos_fault_source="none",
        chaos_fault_type="none",
    )
    viewer_settings = oncall_settings.model_copy(update={"user_role": "viewer"})

    oncall_gateway = EnterpriseMCPGateway(settings=oncall_settings)
    viewer_gateway = EnterpriseMCPGateway(settings=viewer_settings)

    _banner(
        "Enterprise MCP Gateway — Live Resilience & Governance Demo",
        f"mode=mock | audit_log={target_audit_log}",
    )
    _pause(1.5, fast=fast)

    # Act 1: Happy-path multi-source incident investigation.
    _banner(
        "ACT 1/4: Healthy Multi-Source Investigation (USER_ROLE=oncall_engineer)",
        'Tool: investigate_incident(service_name="checkout-api", window_hours=24)',
    )
    act1 = await oncall_gateway.investigate_incident(service_name="checkout-api", window_hours=24)
    act1_bytes = _payload_bytes(act1)
    print(f"  status        : {act1.status}")
    print(f"  latency_ms    : {act1.latency_ms} ms")
    print(f"  payload_bytes : {act1_bytes} / {oncall_settings.max_payload_bytes} B budget")
    _print_source_table(act1)

    if not isinstance(act1.data, IncidentInvestigationResult):
        print("  ERROR: Unexpected Act 1 payload type.", file=sys.stderr)
        return 1

    telemetry = act1.data.telemetry
    corr = act1.data.correlation
    runbook = act1.data.runbook
    max_p99 = telemetry.summary.max_p99_ms if telemetry else None
    sha = corr.suspected_commit_sha if corr else None
    prs = corr.linked_pr_numbers if corr else []
    rb_id = corr.recommended_runbook_id if corr else None

    print(f"  max_p99_ms    : {max_p99} ms")
    print(f"  suspected_sha : {sha}")
    print(f"  linked_prs    : {prs}")
    print(f"  runbook_id    : {rb_id} ({runbook.content_chars if runbook else 0} chars)")
    if runbook and runbook.steps_markdown:
        print("  Rollback preview:")
        for line in _preview_runbook_steps(runbook.steps_markdown, max_lines=5):
            print(f"    {line}")
    if act1.warnings:
        print(f"  warnings      : {redact_secrets(act1.warnings[0], oncall_settings)}")

    if (
        act1.status != "ok"
        or sha != "f9e8d7c"
        or 482 not in prs
        or rb_id != "rb-checkout-latency"
        or act1_bytes >= 10240
    ):
        print("  ERROR: Act 1 happy-path assertions failed.", file=sys.stderr)
        return 1

    _pause(6.0, fast=fast)

    # Act 2: Mid-session GitHub HTTP 429 outage with graceful degradation.
    _banner(
        "ACT 2/4: Mid-Session GitHub HTTP 429 Outage (Chaos Fault Injection)",
        'chaos_override("github", "rate_limit") -> investigate_incident("checkout-api")',
    )
    with chaos_override("github", "rate_limit"):
        act2 = await oncall_gateway.investigate_incident(
            service_name="checkout-api",
            window_hours=24,
        )
    act2_bytes = _payload_bytes(act2)
    print(f"  status        : {act2.status}")
    print(f"  latency_ms    : {act2.latency_ms} ms (includes selective backoff retries)")
    print(f"  payload_bytes : {act2_bytes} / {oncall_settings.max_payload_bytes} B budget")
    _print_source_table(act2)

    if not isinstance(act2.data, IncidentInvestigationResult):
        print("  ERROR: Unexpected Act 2 payload type.", file=sys.stderr)
        return 1

    print(f"  failed_sources: {act2.data.failed_sources}")
    print(f"  telemetry_ok  : {act2.data.telemetry is not None}")
    print(f"  runbook_ok    : {act2.data.runbook is not None}")
    for warning in act2.warnings:
        print(f"  warning       : {redact_secrets(warning, oncall_settings)}")

    if (
        act2.status != "degraded"
        or act2.data.failed_sources != ["github"]
        or act2.data.telemetry is None
        or act2.data.runbook is None
    ):
        print("  ERROR: Act 2 graceful-degradation assertions failed.", file=sys.stderr)
        return 1

    _pause(6.0, fast=fast)

    # Act 3: Deterministic RBAC denial for viewer role on write-adjacent tool.
    _banner(
        "ACT 3/4: Deterministic RBAC Enforcement (USER_ROLE=viewer)",
        'Tool: create_incident_ticket("checkout-api", "sev1", "Rollback PR #482")',
    )
    act3 = await viewer_gateway.create_incident_ticket(
        service_name="checkout-api",
        severity="sev1",
        summary="Rollback PR #482 to restore checkout-api p99 SLA",
    )
    print(f"  status        : {act3.status}")
    print(f"  latency_ms    : {act3.latency_ms} ms")
    if isinstance(act3.data, DeniedData):
        print(f"  current_role  : {act3.data.current_role}")
        print(f"  required_roles: {act3.data.required_roles}")
        print(f"  reason        : {redact_secrets(act3.data.reason, viewer_settings)}")
    else:
        print("  ERROR: Expected DeniedData for viewer role.", file=sys.stderr)
        return 1

    if act3.status != "denied":
        print("  ERROR: Act 3 RBAC denial assertion failed.", file=sys.stderr)
        return 1

    _pause(5.0, fast=fast)

    # Act 4: Tail only the JSONL audit records emitted by this demo run.
    _banner(
        "ACT 4/4: Structured Audit Log Tail (This Session Only)",
        f"Source: {target_audit_log}",
    )
    new_lines = _read_new_lines(target_audit_log, start_lines)
    if len(new_lines) != 3:
        print(
            f"  ERROR: Expected 3 new audit log entries, found {len(new_lines)}.",
            file=sys.stderr,
        )
        return 1

    for idx, line in enumerate(new_lines, start=1):
        if not _check_clean_output(line, oncall_settings):
            print("  ERROR: Secret or traceback detected in audit log output.", file=sys.stderr)
            return 1
        print(_format_audit_line(line, idx))

    combined_payloads = act1.model_dump_json() + act2.model_dump_json() + act3.model_dump_json()
    if not _check_clean_output(combined_payloads, oncall_settings):
        print("  ERROR: Secret or traceback detected in gateway response.", file=sys.stderr)
        return 1

    print()
    print("-" * _WIDTH)
    print("  Demo complete: 4/4 acts passed | 0 crashes | 0 secrets/tracebacks")
    print("-" * _WIDTH)
    return 0


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the 4-act Enterprise MCP Gateway resilience & governance demo.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Skip pauses between acts (for CI and automated verification).",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=None,
        help="Override audit JSONL log destination (default: logs/audit.jsonl).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = _parse_args(argv)
    return asyncio.run(run_demo(fast=args.fast, audit_log_path=args.audit_log))


if __name__ == "__main__":
    raise SystemExit(main())
