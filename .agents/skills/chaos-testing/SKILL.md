---
name: chaos-testing
description: Triggers deterministic chaos fault injection scenarios against Enterprise MCP Gateway connectors, runs chaos and governance integration tests, verifies graceful partial degradation and circuit breaker recovery, inspects audit logs, and validates ruff and pytest gates.
---

# Chaos Testing Skill

Use this skill to exercise fault isolation, retries, circuit breaker transitions, RBAC enforcement, and structured audit logging in Enterprise MCP Gateway without external API outages.

## 1. Environment Variables

Configure deterministic faults via environment variables (or test-only `chaos_override()` context manager in `mcp_gateway.resilience.chaos`):

- `GATEWAY_MODE`: Keep `mock` for deterministic sandbox execution.
- `CHAOS_FAULT_SOURCE`: Target connector — `none`, `telemetry_db`, `github`, or `runbooks`.
- `CHAOS_FAULT_TYPE`: Injected fault —
  - `rate_limit`: raises retryable HTTP 429 (`RATE_LIMIT`).
  - `timeout`: sleeps past `CONNECTOR_TIMEOUT_SECONDS` and raises `TimeoutError`.
  - `auth_error`: raises non-retryable HTTP 401 (`AUTH_ERROR`).
  - `server_error`: raises retryable HTTP 500 (`SERVER_ERROR`).
  - `slow_query`: sleeps `CHAOS_SLOW_QUERY_SECONDS` (default `0.35`) and succeeds.
- `CHAOS_SLOW_QUERY_SECONDS`: Delay for `slow_query` fault (default `0.35`).
- `RETRY_MAX_ATTEMPTS`: Max transient retries per call (default `2`; 3 total attempts).
- `RETRY_BASE_DELAY_SECONDS`: Exponential backoff base (default `0.25` → `0.25s`, `0.50s`).
- `RETRY_JITTER_SECONDS`: Max uniform jitter added per retry sleep (default `0.05`).
- `CIRCUIT_BREAKER_FAILURE_THRESHOLD`: Consecutive failures to open circuit (default `3`).
- `CIRCUIT_BREAKER_COOLDOWN_SECONDS`: Cooldown before `open -> half_open` probe (default `30.0`).
- `USER_ROLE`: RBAC role — `viewer`, `oncall_engineer`, or `admin`.

## 2. Running Chaos Scenarios

### Single-Source Graceful Degradation (Example: GitHub HTTP 429)
```bash
CHAOS_FAULT_SOURCE=github CHAOS_FAULT_TYPE=rate_limit \
  RETRY_BASE_DELAY_SECONDS=0.01 RETRY_JITTER_SECONDS=0.0 \
  uv run python -c '
import asyncio
from mcp_gateway.server import EnterpriseMCPGateway

async def main():
    resp = await EnterpriseMCPGateway().investigate_incident("checkout-api")
    print(resp.model_dump_json(indent=2))

asyncio.run(main())
'
```
Verify:
- `status == "degraded"` (never an unhandled exception).
- `data.telemetry` and `data.runbook` (`rb-checkout-latency`) are populated.
- `data.failed_sources == ["github"]` and `source_statuses["github"].state != "healthy"`.
- `warnings` clearly explains the degraded GitHub source without tracebacks or secrets.

### Circuit Breaker Opening & Recovery
1. Repeat failing calls against one connector until `CIRCUIT_BREAKER_FAILURE_THRESHOLD` (`3`) consecutive failures occur.
2. Confirm subsequent calls fail fast (`< 5 ms`) with `source_statuses[source].state == "open_circuit"` and `error_code == "OPEN_CIRCUIT"` without hammering the connector.
3. Clear the fault (`CHAOS_FAULT_SOURCE=none CHAOS_FAULT_TYPE=none`), wait for `CIRCUIT_BREAKER_COOLDOWN_SECONDS`, and verify the next probe transitions `open -> half_open -> closed`.

### RBAC Denial Check (`viewer` role)
```bash
USER_ROLE=viewer uv run python -c '
import asyncio
from mcp_gateway.server import EnterpriseMCPGateway

async def main():
    resp = await EnterpriseMCPGateway().create_incident_ticket(
        "checkout-api", "sev1", "Verify viewer denial path"
    )
    print(resp.model_dump_json(indent=2))

asyncio.run(main())
'
```
Verify `status == "denied"`, `data.current_role == "viewer"`, and `decision: "deny"` is appended to `logs/audit.jsonl`.

## 3. Running Chaos Integration Tests & Tail Audit Logs

```bash
uv run pytest tests/integration/ -v
tail -n 20 logs/audit.jsonl
```
Check each JSONL audit line includes timestamp, `user_role`, `tool_name`, sanitized args, `latency_ms`, `payload_bytes`, `source_statuses`, `degraded`, and `decision` (`allow`/`deny`) with zero secrets or raw Python tracebacks.

## 4. Mandatory Quality Gate

Before finishing any chaos or resilience change, run:
```bash
uv run ruff check . && uv run pytest
```
Confirm exit code `0` with zero lint errors and all unit/integration tests passing.
