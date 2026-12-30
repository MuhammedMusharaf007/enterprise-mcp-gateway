---
id: rb-auth-token-outage
title: Auth Service Token Validation & JWKS Outage Response
service: auth-service
owner: identity-platform
escalation_channel: #inc-identity-security
last_updated: 2026-12-29
tags: auth-service, oauth, jwks, token, 401, outage
---

# Auth Service Token Validation & JWKS Outage Response

## Scope & Alert Criteria
Invoke this runbook when `auth-service` experiences elevated `401`/`403` authentication failures, JWT signature validation errors, or JWKS cache refresh latency above `500ms`. Authentication degradation cascades rapidly across checkout, payments, and internal admin APIs.

## 1. Triage Checklist (First 5 Minutes)
1. Retrieve latency and error trends with `query_incident_metrics(service_name="auth-service", window_hours=6)`.
2. Check GitHub context via `search_github_issues(query="auth-service")` for recent key-rotation jobs, JWKS cache TTL changes, or issuer configuration updates.
3. Verify current signing key `kid` values returned by the JWKS endpoint match the active keys advertised by the identity provider.
4. Inspect cache hit rate (`jwks_cache_hit_ratio`). Healthy steady state is `>= 99%`. Sudden misses across all pods point to premature TTL expiry or malformed `Cache-Control` headers.
5. Separate systemic clock-skew failures (check NTP drift on worker nodes) from true signature mismatches caused by missing rotation keys.

## 2. Mitigation & Key Rotation Rollback
1. If a newly rotated signing key is missing from edge verifier caches, re-publish the previous active key alongside the new key in the JWKS bundle immediately—do **not** remove the prior key until all issued tokens expire.
2. Enable stale-while-revalidate serving on the local JWKS cache so temporary identity-provider slowness does not block live token validation requests.
3. Never bypass JWT signature verification, issuer (`iss`), audience (`aud`), or expiration (`exp`) checks during an outage.
4. Avoid forcing global session revocation unless a confirmed credential compromise has been declared by Security Engineering.
5. If a single region cannot reach the IdP token endpoint, verify egress NAT health and DNS resolution before restarting `auth-service` pods.

## 3. Recovery Verification
- `401` and `403` rates return to baseline (`< 0.2%`) and `p99_ms` stays under `150ms` across both `us-east-1` and `eu-west-1`.
- All edge gateways report the identical active `kid` set and `jwks_cache_hit_ratio >= 99%`.
- End-to-end synthetic OAuth login, token refresh, and protected API verification succeed cleanly.

## 4. Escalation & Post-Incident Review
- Page `@identity-oncall-lead` and `@security-incident-commander` immediately if suspected secret exposure or unauthorized token minting is observed.
- Record all outage metadata via `create_incident_ticket` and attach redacted timeline logs (never paste raw JWTs, client secrets, or session cookies).
- Add automated standby-key pre-warming 15 minutes before scheduled rotations and retain dual-key validation coverage in integration tests.
