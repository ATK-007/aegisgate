# AegisGate API Reference (Contract Specification)

Base Path: `/api/v1` (Health & Metrics at root: `/health/live`, `/health/ready`, `/metrics`)

> **Note:** This document defines the Phase 1 contract baseline established in Step 2. Endpoints are implemented incrementally in Steps 3–13.

## 1. Standard Response Envelopes

### Success Envelope
```json
{
  "status": "ok",
  "request_id": "req_01J...",
  "data": {},
  "meta": {
    "timestamp": "2026-12-12T12:00:00Z"
  }
}
```

### Error Envelope
```json
{
  "status": "error",
  "request_id": "req_01J...",
  "error": {
    "code": "RATE_LIMIT_EXCEEDED",
    "message": "Rate limit exceeded for policy 'auth_login_strict'.",
    "details": {
      "retry_after": 12,
      "limit": 5,
      "remaining": 0,
      "policy": "auth_login_strict"
    }
  }
}
```

## 2. Standard Security & Rate-Limit Response Headers

- `X-Request-ID`: Correlation ID generated or propagated safely
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Cache-Control: no-store` (on sensitive endpoints)
- `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`
- `Retry-After` (returned on HTTP `429`)

## 3. Endpoint Contracts by Domain

| Domain | Method & Path | Auth / Role | Purpose |
| --- | --- | --- | --- |
| Health | `GET /health/live` | Public (Exempt) | Liveness probe returning process uptime |
| Health | `GET /health/ready` | Public (Exempt) | Readiness probe reporting Redis & PostgreSQL state |
| Metrics | `GET /metrics` | Internal / Token | Prometheus exposition format |
| Auth | `POST /api/v1/auth/register` | Public (Strict Rate Limit) | Register user in tenant organization |
| Auth | `POST /api/v1/auth/login` | Public (Brute-Force Protected) | Issue JWT access & refresh tokens |
| Auth | `POST /api/v1/auth/refresh` | Refresh Token | Rotate access token |
| Auth | `GET /api/v1/auth/me` | JWT | Current authenticated user & tenant profile |
| Demo | `GET /api/v1/demo/data` | Optional / Key | Standard protected resource retrieval |
| Demo | `GET /api/v1/demo/search` | Optional / Key | Weighted search endpoint (medium cost) |
| Demo | `POST /api/v1/demo/heavy-compute` | JWT / Key | High-weight resource-intensive endpoint |
| API Keys | `GET /api/v1/api-keys` | JWT (`readonly`+) | List tenant API keys (masked prefixes only) |
| API Keys | `POST /api/v1/api-keys` | JWT (`admin`) | Create key (raw secret returned once) |
| API Keys | `DELETE /api/v1/api-keys/{id}` | JWT (`admin`) | Revoke API key immediately |
| Policies | `GET /api/v1/policies` | JWT (`readonly`+) | List tenant rate-limit & adaptive policies |
| Policies | `POST /api/v1/policies` | JWT (`admin`) | Create versioned policy |
| Policies | `PATCH /api/v1/policies/{id}` | JWT (`admin`) | Update policy (creates new `PolicyVersion`) |
| Policies | `POST /api/v1/policies/{id}/rollback` | JWT (`admin`) | Roll back to prior version |
| Policies | `POST /api/v1/policies/simulate` | JWT (`analyst`+) | Evaluate shadow/proposed policy impact |
| Simulator | `POST /api/v1/simulator/run` | JWT (`readonly`+) | Isolated deterministic algorithm lab run |
| SOC | `GET /api/v1/dashboard/overview` | JWT (`readonly`+) | KPIs, traffic series, top endpoints, health |
| SOC | `GET /api/v1/traffic/live` | JWT (`readonly`+) | Recent request telemetry |
| SOC | `GET /api/v1/threats` | JWT (`readonly`+) | Threat intelligence & risk score breakdown |
| SOC | `GET /api/v1/incidents` | JWT (`readonly`+) | Security incident timeline & mitigation history |
| Clients | `GET /api/v1/clients` | JWT (`readonly`+) | Pseudonymous client profiles & risk scores |
| Clients | `POST /api/v1/clients/{id}/block` | JWT (`analyst`+) | Manual temporary block override |
| Clients | `POST /api/v1/clients/{id}/unblock` | JWT (`analyst`+) | Lift block / reset override |
| Alerts | `GET/POST /api/v1/alerts` | JWT (`analyst`+) | Alert rules & triggered alert history |
| Alerts | `POST /api/v1/alerts/{id}/acknowledge` | JWT (`analyst`+) | Acknowledge / resolve alert |
| Audits | `GET /api/v1/audit-logs` | JWT (`analyst`+) | Tamper-evident audit records |
| Audits | `GET /api/v1/audit-logs/verify` | JWT (`admin`) | Verify hash-chain integrity |
| Reports | `GET /api/v1/reports/export` | JWT (`analyst`+) | Generate PDF or CSV security report |
| Stream | `WS /api/v1/ws/events` | Authenticated Token | Real-time security & traffic event stream |
