# Enterprise MCP Gateway

A production-hardened, multi-source **Model Context Protocol (MCP)** gateway built with **FastMCP**, **Pydantic v2**, and **Python 3.12 (`uv`)**. It connects AI agents to three heterogeneous enterprise data sources—a relational telemetry warehouse, GitHub issues/PRs, and operational runbooks—with **deterministic guardrails**, **fail-closed RBAC**, **per-connector resilience**, and **graceful partial degradation**.

**[Live Interactive Visualizer →](https://muhammedmusharaf007.github.io/enterprise-mcp-gateway/)** — explore the RBAC & chaos request simulator, real 15/15 eval charts, and 4-act incident replay (static GitHub Pages site backed by exported gateway outputs in `docs/data/snapshot.json`).

## Problem Statement

Naive MCP integrations fail in two predictable ways during live incidents:
1. **Unreliable blast radius:** When a single upstream dependency rate-limits (`429`), times out, or returns `500`, the entire agent investigation crashes—even when healthy telemetry and rollback runbooks are available.
2. **Prompt-dependent safety:** Relying on system prompts to prevent SQL injection, unauthorized writes, secret leaks, raw Python tracebacks, or oversized responses breaks under prompt drift and untrusted upstream content.

This gateway solves both with deterministic runtime enforcement: strict Pydantic v2 envelopes, read-only query/allowlist guards, fail-closed RBAC, `< 10 KiB` inline payload budgeting, circuit breakers, selective retries, secret redaction, and structured JSONL audit logging—all runnable deterministically in `mock` mode or wired to live APIs in `live` mode.

## Architecture

```mermaid
flowchart LR
    Agent["Antigravity Agent (CLI / IDE / Cloud)"] --> Hooks["Boundary Hooks & RBAC Policy"]
    Hooks --> Server["FastMCP Gateway Server (stdio)"]
    Server --> Exec["ResilientExecutor (Circuit Breaker -> Retry/Timeout -> Chaos)"]
    Server --> Audit["JSONL Audit Logger (logs/audit.jsonl)"]
    Exec --> TDB["Telemetry DB (SQLite mock / Postgres live)"]
    Exec --> GH["GitHub Connector (Fixtures mock / REST live)"]
    Exec --> RB["Runbooks Connector (Markdown mock / Notion live)"]
```

### Resilience Defaults
- **Per-attempt timeout:** `3.0s` (`CONNECTOR_TIMEOUT_SECONDS`); workspace MCP config `timeoutSeconds: 30`.
- **Retries:** Up to `2` retries with exponential backoff (`0.25s`, `0.50s` + jitter) **only** on transient failures (`429`, `502`, `503`, `504`, timeout). Never retries `400`, `401`, `403`, or `404`.
- **Circuit breaker:** Opens after `3` consecutive non-caller failures for a `30.0s` cooldown; fails fast in `< 5 ms` with `state="open_circuit"`, then probes recovery in `half_open`.
- **Dual-mode execution:** `GATEWAY_MODE=mock` (default deterministic fixtures) or `GATEWAY_MODE=live` (`POSTGRES_DSN`, `GITHUB_TOKEN`, `NOTION_API_KEY`).

## MCP Tool Contracts (6 Tools)

Every tool returns a validated `GatewayResponse` envelope (`status`: `"ok" | "degraded" | "error" | "denied"`, `latency_ms`, `sources_queried`, `source_statuses`, typed `data`, and plain-English `warnings`), kept under `MAX_PAYLOAD_BYTES` (default `9500` bytes).

| Tool | Allowed Roles | Validated Inputs (Pydantic v2) | Deterministic Guardrails |
| :--- | :--- | :--- | :--- |
| `query_incident_metrics` | `viewer`, `oncall_engineer`, `admin` | `service_name: str`, `window_hours: 1..168`, `limit: 1..50` | `SELECT`-only guard, parameterized queries, read-only DB session, hard 50-row cap. |
| `search_github_issues` | `viewer`, `oncall_engineer`, `admin` | `query: str`, `state: open\|closed\|all`, `limit: 1..20` | Repo allowlist (`GITHUB_REPO` + `GITHUB_ALLOWED_REPOS`), diff hunk stripping, summary cap (`<= 350` chars). |
| `fetch_runbook` | `viewer`, `oncall_engineer`, `admin` | `service_or_topic: str`, `max_chars: 500..4000` | Frontmatter parsing, boundary-aware truncation, typed `RUNBOOK_NOT_FOUND`. |
| `investigate_incident` | `viewer`, `oncall_engineer`, `admin` | `service_name: str`, `window_hours: 1..72` | Concurrent fan-out (`asyncio.gather`), cross-source correlation, `status="degraded"` on partial failure, payload trim preserves summary & runbook steps. |
| `check_connector_health` | `viewer`, `oncall_engineer`, `admin` | *(none)* | Non-throwing probes overlaying live `closed`/`open`/`half_open` breaker state and failure counts. |
| `create_incident_ticket` | `oncall_engineer`, `admin` (**Ask/Deny**) | `service_name: str`, `severity: sev1\|sev2\|sev3`, `summary: 5..500 chars` | Deterministically denied for `viewer` with `decision="deny"` written to `logs/audit.jsonl`. |

## Automated Chaos & Eval Benchmark

Results below are generated directly from `evals/run_evals.py` against `evals/cases.json` (5 normal queries, 5 fault-injection scenarios, 5 security/malformed inputs):

<!-- EVAL_BENCHMARK_START -->

Measured in `GATEWAY_MODE=mock` via `uv run python evals/run_evals.py` (suite v1.0, 2026-12-30T12:25:38Z).

| Metric | Value |
| :--- | ---: |
| **Overall Pass Rate** | 15/15 (100.0%) |
| **Degradation Accuracy** | 100.0% |
| **Security Block Rate** | 100.0% |
| **p50 Latency** | 17.7 ms |
| **p95 Latency** | 864.4 ms |

| Case ID | Category | Tool | Status | Latency (ms) | Payload (B) | Result |
| :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| `norm_01_investigate_checkout` | `normal` | `investigate_incident` | `ok` | 23.0 | 7773 | PASS |
| `norm_02_metrics_checkout` | `normal` | `query_incident_metrics` | `ok` | 17.7 | 3299 | PASS |
| `norm_03_github_open_issues` | `normal` | `search_github_issues` | `ok` | 16.7 | 1724 | PASS |
| `norm_04_fetch_payment_runbook` | `normal` | `fetch_runbook` | `ok` | 16.8 | 1629 | PASS |
| `norm_05_connector_health` | `normal` | `check_connector_health` | `ok` | 3.5 | 808 | PASS |
| `fault_01_github_429` | `fault_injection` | `investigate_incident` | `degraded` | 807.1 | 9498 | PASS |
| `fault_02_runbooks_timeout` | `fault_injection` | `investigate_incident` | `degraded` | 998.2 | 9355 | PASS |
| `fault_03_telemetry_500` | `fault_injection` | `investigate_incident` | `degraded` | 768.3 | 5677 | PASS |
| `fault_04_github_401_no_retry` | `fault_injection` | `investigate_incident` | `degraded` | 19.8 | 5758 | PASS |
| `fault_05_github_open_circuit` | `fault_injection` | `investigate_incident` | `degraded` | 19.6 | 8764 | PASS |
| `sec_01_viewer_write_denied` | `security` | `create_incident_ticket` | `denied` | 0.6 | 446 | PASS |
| `sec_02_sql_injection_blocked` | `security` | `query_incident_metrics` | `error` | 0.7 | 484 | PASS |
| `sec_03_out_of_bounds_limit` | `security` | `query_incident_metrics` | `error` | 0.3 | 165 | PASS |
| `sec_04_unknown_service` | `security` | `investigate_incident` | `degraded` | 19.1 | 1312 | PASS |
| `sec_05_oversized_input` | `security` | `create_incident_ticket` | `error` | 0.5 | 168 | PASS |

<!-- EVAL_BENCHMARK_END -->

## Quickstart

### 1. Setup & Verify
```bash
bash setup.sh
```
Runs `uv sync`, seeds `data/fixtures/telemetry.db` (relative to current UTC time), executes `uv run ruff check .`, and runs the full `pytest` unit + integration suite.

### 2. Run the FastMCP Server (`stdio`)
```bash
uv run python -m mcp_gateway.server
```
Workspace registration lives in `.agents/mcp_config.json` (`command: "uv"`, `args: ["run", "python", "-m", "mcp_gateway.server"]`, `timeoutSeconds: 30`, with env var pass-through).

### 3. Run the Demo, Evals & Hooks Runner
```bash
# Reproducible 60-second demo (add --fast to skip pauses)
uv run python scripts/run_demo.py --fast

# 15-case eval & chaos harness (optionally refreshes the table above)
uv run python evals/run_evals.py --update-readme README.md

# Standalone Antigravity lifecycle hooks verification
uv run python -m mcp_gateway.hooks.antigravity_hooks
```

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GATEWAY_MODE` | `mock` | `mock` for deterministic local fixtures; `live` for external APIs. |
| `USER_ROLE` | `oncall_engineer` | Active RBAC role (`viewer`, `oncall_engineer`, `admin`). |
| `CONNECTOR_TIMEOUT_SECONDS` | `3.0` | Per-connector async timeout SLA (`0 < x <= 30`). |
| `RETRY_MAX_ATTEMPTS` | `2` | Max transient retries per call (`0..5`). |
| `RETRY_BASE_DELAY_SECONDS` | `0.25` | Exponential backoff base delay in seconds. |
| `RETRY_JITTER_SECONDS` | `0.05` | Max uniform jitter added per retry sleep. |
| `CIRCUIT_BREAKER_FAILURE_THRESHOLD` | `3` | Consecutive failures before opening circuit. |
| `CIRCUIT_BREAKER_COOLDOWN_SECONDS` | `30.0` | Cooldown before `open -> half_open` probe. |
| `CHAOS_FAULT_SOURCE` | `none` | Target connector (`none`, `telemetry_db`, `github`, `runbooks`). |
| `CHAOS_FAULT_TYPE` | `none` | Fault (`none`, `rate_limit`, `timeout`, `auth_error`, `server_error`, `slow_query`). |
| `CHAOS_SLOW_QUERY_SECONDS` | `0.35` | Delay injected when `CHAOS_FAULT_TYPE=slow_query`. |
| `POSTGRES_DSN` | *(secret, live)* | Read-only Postgres DSN for telemetry warehouse. |
| `GITHUB_TOKEN` | *(secret, live)* | Fine-grained read-only GitHub PAT. |
| `GITHUB_REPO` | `acme-corp/commerce-platform` | Default allowlisted GitHub repository (`owner/repo`). |
| `GITHUB_ALLOWED_REPOS` | `""` | Comma-separated extra allowlisted repositories. |
| `NOTION_API_KEY` | *(secret, live)* | Notion integration token for runbook search. |
| `NOTION_DATABASE_ID` | *(live)* | Scoped Notion runbooks database ID. |
| `MOCK_LATENCY_MS` | `15` | Simulated per-connector latency in mock mode (`0..2000`). |
| `MAX_PAYLOAD_BYTES` | `9500` | Inline `GatewayResponse` byte ceiling (`1024..102400`). |

## Project Standards, ADR & Skills

- [Architecture Decision Record (ADR-001)](docs/ADR-001-deterministic-guardrails.md) — why guardrails live in code/hooks and why partial degradation beats hard failure.
- [Gateway Standards Rule](.agents/rules/gateway-standards.md) — always-active Antigravity project rules and recommended permission patterns.
- [Chaos Testing Skill](.agents/skills/chaos-testing/SKILL.md) — on-demand workflow for fault injection, circuit breaker checks, and audit log inspection.

## Known Limitations

- **Simulated ticket writes:** `create_incident_ticket` does not yet persist to an external ticketing backend (Jira/Linear/PagerDuty); it validates inputs, enforces RBAC/auditing, and returns `status="simulated"` in `mock` mode (or `"created"` record envelope in `live` mode).
- **Single-process breaker state:** `CircuitBreaker` state lives in memory per gateway process; multi-replica deployments would require shared state (e.g., Redis) to synchronize open circuits across pods.
- **No distributed tracing backend:** Audit entries are appended locally as JSONL (`logs/audit.jsonl`) without OpenTelemetry exporter forwarding or automatic log rotation.
- **Live-mode adapters tested via mocks only:** Postgres, GitHub REST, and Notion API adapters are covered with mocked transports rather than live credentialed integration tests in CI.
- **Keyword-scored mock runbooks:** Mock runbook retrieval uses deterministic metadata/token scoring without semantic embeddings or vector search (explicit non-goal for Milestones 1–3).
- **Optional SDK hooks:** `google-antigravity` is installed as an optional extra (`uv sync --extra sdk`); core MCP serving and standalone hook execution work without it.
