---
id: rb-payment-timeout
title: Payment Service Upstream Timeout Triage
service: payment-service
owner: payments-reliability
escalation_channel: #inc-payments-oncall
last_updated: 2026-12-29
tags: payment-service, timeout, 504, retry-storm, idempotency
---

# Payment Service Upstream Timeout Triage

## Scope & Symptoms
Follow this runbook when `payment-service` reports elevated `504 Gateway Timeout` responses, `p99 > 600ms`, or processor webhook reconciliation lag. Primary risk is double-charging customers or exhausting worker threads via unbounded synchronous retries.

## 1. Initial Diagnosis (First 5 Minutes)
1. Query recent metrics with `query_incident_metrics(service_name="payment-service", window_hours=6)`.
2. Inspect whether latency and error spikes are isolated to a single region (`us-east-1` vs `eu-west-1`) or affect both regions equally (indicating a processor-side incident).
3. Search `search_github_issues(query="payment-service")` for recent retry policy, timeout budget, or idempotency header changes.
4. Check downstream acquirer status dashboards (primary and secondary card processors) and compare against internal egress timeout metrics.
5. Verify retry queue depth and confirm the active retry policy is capped at 2 attempts with jittered exponential backoff (`0.25s`, `0.5s`).

## 2. Containment Steps
1. If retry amplification is detected, immediately verify circuit breakers for the degraded processor route are in `open` state so requests fail over to the secondary acquirer cleanly.
2. Confirm every outbound charge capture request carries a deterministic `Idempotency-Key` header derived from `order_id + attempt_generation`.
3. Never disable idempotency validation or increase synchronous client timeouts past `5s` under active load—doing so ties up upstream checkout workers.
4. Temporarily cap non-critical background settlement reconciliations so live customer authorization traffic retains full egress connection budget.
5. Post a concise status update every 15 minutes in `#inc-payments-oncall` including current error rate, affected card networks, and failover status.

## 3. Recovery & Reconciliation Checklist
- `payment-service` `p99_ms` stabilizes below `350ms` and `error_rate_pct` drops under `0.5%` for 20 minutes.
- Processor circuit breakers transition cleanly from `half_open` back to `closed` without re-tripping.
- Re-enable deferred settlement reconciliation jobs in throttled batches (max 25% concurrency initially).
- Run the duplicate-capture audit report covering the incident window and verify zero double-settled ledger entries.

## 4. Escalation Contacts & Follow-Up
- Escalate to `@payments-principal` and `@risk-ops` if reconciliation discrepancies exceed `$500` or persist more than 30 minutes after recovery.
- File a follow-up ticket via `create_incident_ticket` if failover remained active longer than 10 minutes.
- Document processor SLA breaches in the vendor incident tracker and confirm synthetic failover tests run during the next weekly game day.
