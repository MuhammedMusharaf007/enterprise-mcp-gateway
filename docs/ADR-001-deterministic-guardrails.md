# ADR-001: Deterministic Guardrails & Graceful Partial Degradation

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** Enterprise MCP Gateway (`src/mcp_gateway/`)

## Context

Enterprise AI agents routinely orchestrate reads across heterogeneous, independently failing systems—relational telemetry warehouses, engineering issue trackers, and operational runbooks. Two recurring failure modes undermine naive MCP server implementations:

1. **Prompt-only safety breaks under adversarial or ambiguous inputs.** Relying on system instructions ("never run DROP TABLE", "do not call write tools as a viewer", "keep responses brief", "do not leak API keys") fails whenever user prompts, upstream issue text (indirect prompt injection), or tool-argument hallucinations bypass model intent.
2. **All-or-nothing error propagation turns partial outages into blind spots.** During an active SEV1 incident, if GitHub returns HTTP 429 while telemetry and runbooks remain healthy, crashing the entire `investigate_incident` call deprives on-call engineers of critical p99 metrics and rollback procedures. Returning raw Python tracebacks further causes agents to hallucinate root causes or leak credentials.

## Decision

### 1. Enforce Guardrails Deterministically in Code and Lifecycle Hooks
All security, schema, and context-budget invariants are implemented in typed Python code and Antigravity SDK lifecycle hooks rather than prompt instructions:

- **Strict Pydantic v2 Contracts (`models.py`):** Every tool input sets `ConfigDict(extra="forbid")` with hard bounds (`window_hours`, `limit`, `max_chars`, `summary` length). Every tool output returns a validated `GatewayResponse` envelope—never untyped upstream JSON dicts.
- **Fail-Closed RBAC (`governance/rbac.py` & `server.py`):** `RBACPolicy.check()` executes before every tool handler. Unknown roles or unknown tools are denied by default; `viewer` is deterministically blocked from `create_incident_ticket` and recorded with `decision="deny"` in `logs/audit.jsonl`.
- **Read-Only Data Controls (`connectors/` & `governance/rbac.py`):** Telemetry queries enforce `SELECT`-only regex validation, forbid DDL/DML/comment tokens, clamp `LIMIT <= 50`, and execute against read-only SQLite URIs (`?mode=ro`) or `SET TRANSACTION READ ONLY` Postgres transactions. GitHub queries enforce an explicit `owner/repo` allowlist.
- **Inline Payload Budget (`< 10 KiB`):** `EnterpriseMCPGateway` enforces `MAX_PAYLOAD_BYTES` (default `9500`) via progressive trimming that preserves `telemetry.summary` and actionable runbook rollback steps before dropping tail rows, while connectors strip diff hunks and cap runbook Markdown length.
- **Secret & Traceback Sanitization (`config.py`, `governance/audit.py`, `hooks/antigravity_hooks.py`):** `redact_secrets()` scrubs configured secret values (`POSTGRES_DSN`, `GITHUB_TOKEN`, `NOTION_API_KEY`) and token/DSN patterns from every error response, warning, and JSONL audit record. Raw Python tracebacks never cross the tool boundary.
- **Antigravity Boundary Hooks (`hooks/antigravity_hooks.py`):** Exposes `pre_tool_decision_hook`, `inspection_hook`, and `error_transform_hook`, plus optional SDK adapters (`build_sdk_hooks`, `build_sdk_policies`) matching `google.antigravity.hooks` so read tools run under `Allow` and write-adjacent tools stay under `Ask`/`Deny`.

### 2. Prefer Graceful Partial Degradation Over Hard Failure
Every downstream connector call executes through `ResilientExecutor` with strict layering:

1. **Circuit Breaker (outer, `resilience/circuit_breaker.py`):** Opens after `3` consecutive non-caller failures for a `30s` cooldown. Open circuits fail fast in `< 5 ms` with `state="open_circuit"` instead of piling onto a struggling upstream API. Caller errors (`400`, `404`) never trip the breaker.
2. **Per-Attempt Timeout & Selective Retry (middle, `resilience/retry.py`):** Enforces `CONNECTOR_TIMEOUT_SECONDS` (default `3.0s`) per attempt and retries up to `2` times with exponential backoff (`0.25s`, `0.50s` + jitter) **only** on transient failures (`429`, `502`, `503`, `504`, timeout). Auth (`401`/`403`), validation (`400`), and not-found (`404`) errors fail immediately on attempt 1.
3. **Fault Isolation (`server.py`):** `investigate_incident` runs all 3 connectors concurrently (`asyncio.gather(..., return_exceptions=True)`). One or two failures produce `status="degraded"`, intact data from healthy sources, populated `failed_sources`, and explicit plain-English `warnings` prefixed with `failed_source: <source> — ...`. Only total outage (3/3 failing) returns `status="error"`.

## Trade-offs & Consequences

| Decision | Benefit | Trade-off / Cost |
| :--- | :--- | :--- |
| Fail-closed RBAC & `extra="forbid"` | Blocks unauthorized writes and unexpected argument drift deterministically. | New tool parameters or roles require code/policy updates before clients can use them. |
| Retries on transient errors only | Avoids amplifying 401/400 storms while absorbing brief 429/5xx blips. | Worst-case latency on persistent 429/timeout adds ~0.75s+ backoff before opening the circuit. |
| Circuit breaker (`3` failures / `30s`) | Protects upstream APIs and cuts degraded latency to `< 5 ms` while open. | Up to `30s` of fast-fail before a single `half_open` probe tests recovery. |
| Progressive `< 9500`-byte trimming | Prevents inline spillover and preserves summary + rollback runbook steps. | Drops raw tail telemetry rows or older GitHub summaries during large multi-source investigations. |
| Dual-mode (`mock` / `live`) | Deterministic CI, chaos testing, and sandbox execution without external credentials. | Mock fixtures cannot catch upstream API schema drift or live OAuth token expiry nuances. |

## Verification Evidence

- **Unit & Integration Tests:** `bash setup.sh`, `uv run ruff check .`, and `uv run pytest -v` verify schema validation, SQL/repo guards, retry/backoff rules, circuit breaker state transitions (`closed -> open -> half_open -> closed`), chaos degradation across all 3 connectors, RBAC denials, and zero secret/traceback leakage across tool outputs and `logs/audit.jsonl`.
- **15-Case Automated Eval Suite:** `evals/run_evals.py` continuously measures `overall_pass_rate`, `degradation_accuracy`, `security_block_rate`, `p50_latency_ms`, and `p95_latency_ms` across normal, fault-injection, and security scenarios (see `README.md`).
- **Live Chaos Demo & Hooks Runner:** `scripts/run_demo.py` and `python -m mcp_gateway.hooks.antigravity_hooks` provide reproducible end-to-end verification of healthy investigations, mid-session GitHub 429 degradation, `viewer` denials, and structured JSONL auditing.
