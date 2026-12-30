---
id: rb-checkout-latency
title: Checkout API Latency Spike & Emergency Rollback
service: checkout-api
owner: checkout-platform-sre
escalation_channel: #inc-checkout-oncall
last_updated: 2026-12-30
tags: checkout-api, latency, p99, rollback, db-pool, sev1
---

# Checkout API Latency Spike & Emergency Rollback

## Scope & Alert Triggers
Use this runbook when `checkout-api` breaches the latency SLA (`p99 > 400ms` sustained for 10 minutes) or triggers `CheckoutApiP99LatencyCritical` (`p99 > 1800ms` or `error_rate_pct > 2.5%`). Primary customer impact is stalled cart finalization and abandoned checkouts across `us-east-1` and `eu-west-1`.

## 1. Immediate Triage (First 5 Minutes)
1. Confirm scope across regions using `query_incident_metrics(service_name="checkout-api", window_hours=2)`.
2. Record the `latest_deployment_sha` attached to the SLA breach rows and verify whether latency stepped up within 30 minutes of a rollout.
3. Cross-check recent closed PRs and open SEV1 issues using `search_github_issues(query="checkout-api")`.
4. Verify database pool saturation on the primary PostgreSQL writer:
   - Check `pg_stat_activity` wait events (`Lock`, `ClientRead`, pool acquire queue depth).
   - Check whether connection pool waiter counts correlate with multi-SKU cart sizes.
5. Check Redis cache hit ratio for `tax:*` keys. A sudden drop to `0%` strongly indicates a regression that bypassed regional tax memoization.

## 2. Emergency Mitigation & Rollback Procedure
When the breach correlates directly with a recent deployment SHA (for example `f9e8d7c` from PR #482):
1. Declare or confirm SEV1 status in `#inc-checkout-oncall` and assign an Incident Commander (IC) plus Communications Lead.
2. Verify an active revert PR exists (or open one against `main` reverting the suspect commit SHA).
3. Approve and merge the revert PR after confirming CI unit tests pass and only the offending change is reverted.
4. Roll back the production deployment cluster-by-cluster:
   - Start with the region showing the highest `error_rate_pct` (`us-east-1` canary first, then 100% traffic shift).
   - Confirm deployment controller reports all pods healthy on the prior stable SHA (`a1b2c3d`).
   - Repeat rollout in `eu-west-1` once `us-east-1` stabilizes for 5 minutes.
5. Do **not** manually flush the Redis cache or restart primary database writers during peak retry storms; doing so amplifies checkout timeouts.

## 3. Recovery Verification Checklist
- `p99_ms` returns below `350ms` in both `us-east-1` and `eu-west-1` for 15 consecutive minutes.
- `error_rate_pct` falls below `0.5%` and `sla_breached` stops firing.
- DB connection pool waiters drop below `5` per pod and average checkout CPU returns below `55%`.
- Synthetic smoke test succeeds for a 1-SKU and 20-SKU cart order.

## 4. Escalation & Post-Incident Actions
- Page `@checkout-platform-lead` if latency stays above `1000ms` 15 minutes after rollback completes.
- Escalate to `@dba-oncall` if connection pool wait events persist despite rolling back application code.
- Create an incident tracking ticket (`create_incident_ticket`) summarizing affected regions, suspect SHA, rollback PR, and customer impact duration.
- Before re-deploying the reverted optimization, require a staging load benchmark covering 20-SKU carts, cache-miss storms, and database connection saturation limits.
