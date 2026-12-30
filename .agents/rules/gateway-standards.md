# Enterprise MCP Gateway — Project Standards

These rules are always active for this repository.

## 1. Strict Schema Contracts
- Every MCP tool input and output MUST be validated using Pydantic v2 models in `src/mcp_gateway/models.py`.
- Tool input models MUST set `model_config = ConfigDict(extra="forbid")` and enforce explicit bounds (row limits, character limits, time windows, string lengths).
- Never return untyped raw upstream API dictionaries directly from a tool. Wrap every response in `GatewayResponse`.

## 2. Error Handling & Secret Protection
- Never expose raw Python tracebacks, SQL strings with secrets, DSN credentials, Bearer tokens, or API keys in tool responses, warnings, logs, or audit records.
- Always pass error messages and external failure details through `redact_secrets()`.
- Map upstream failures to typed `ConnectorException` subclasses (`TransientConnectorError`, `AuthConnectorError`, `ValidationConnectorError`, `NotFoundConnectorError`, `OpenCircuitError`) so partial degradation works deterministically.

## 3. Payload Budget (< 10 KiB)
- Keep inline `GatewayResponse` JSON payloads cleanly under `MAX_PAYLOAD_BYTES` (default `9500` bytes, strictly under Antigravity's 10 KiB inline spillover limit).
- Enforce `LIMIT` clamping in SQL queries (max 50 rows), strip oversized GitHub diff/patch blocks from issue/PR bodies, and truncate runbook Markdown to `max_chars` (500–4000).

## 4. Antigravity Permission Rules (Recommended)
- Read-only tools eligible for **Allow**:
  - `query_incident_metrics`
  - `search_github_issues`
  - `fetch_runbook`
  - `investigate_incident`
  - `check_connector_health`
- Write-adjacent tool kept in **Ask** (or **Deny** in read-only audits):
  - `create_incident_ticket` (also deterministically denied in code when `USER_ROLE=viewer`)

## 5. Verification Gate
- Before finishing any task or milestone, run both checks and report exact output:
  - `uv run ruff check .`
  - `uv run pytest`
- Do not hardcode credentials, tokens, or live connection strings in code, fixtures, or tests.
