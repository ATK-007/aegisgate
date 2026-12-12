# AegisGate System Architecture

**Tagline:** Intelligent Protection. Adaptive Control. Secure APIs.

## 1. Architectural Overview

AegisGate is an API security gateway, distributed rate-limiting platform, and Security Operations Center (SOC) built with an asynchronous Python/FastAPI core, Redis-backed atomic enforcement, bounded in-memory fault tolerance, PostgreSQL persistent telemetry, and a React/TypeScript management plane.

### Design Principles
- **Defense in Depth:** Security headers, payload limits, proxy validation, authentication, fingerprinting, rate limiting, threat detection, and adaptive throttling operate as composable, non-bypassable stages.
- **Hot-Path Performance:** Request enforcement uses Redis atomic Lua scripts (or lock-safe bounded memory on fallback) and avoids synchronous PostgreSQL writes on every request. Security events and metrics are persisted asynchronously.
- **Fail-Safe Defaults:** Sensitive endpoints (`/auth/login`, `/auth/token`, administrative mutations) default to stricter failure policies (`fail_closed`) than general read endpoints (`local_fallback`).
- **Tenant Isolation:** Every organization/tenant has isolated policies, API keys, client profiles, risk scores, security events, and audit logs enforced at both service and query layers.
- **Explainable Decisions:** Rate-limit rejections, risk score increments, and adaptive quota adjustments always produce structured reason codes and human-readable explanations.

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    Client["API Clients and Browsers"] -->|"HTTPS / TLS"| Nginx["Nginx Reverse Proxy"]
    Nginx -->|"Trusted X-Forwarded-For"| Gateway["FastAPI Security Gateway"]

    subgraph Backend["AegisGate FastAPI Core"]
        Gateway --> RequestMW["Security Headers, Body Limit and Request ID Middleware"]
        RequestMW --> AuthFP["Authentication and Client Fingerprinting"]
        AuthFP --> BlockCheck["Temporary Block and Allowlist Gate"]
        BlockCheck --> PolicyEngine["Policy Resolution and Adaptive Limiter"]
        PolicyEngine --> Algorithms["Algorithms (Fixed Window, Sliding Window, Token Bucket)"]
        Algorithms --> ThreatEngine["Rule-Based Threat Detector and Risk Scorer"]
        ThreatEngine --> Routes["Versioned API Routes and Admin APIs"]
        ThreatEngine --> EventBus["Async Security Event and Metric Dispatcher"]
    end

    subgraph Storage["Distributed and Persistent State"]
        Algorithms -->|"Atomic Lua Scripts"| Redis[("Redis Primary Store")]
        Algorithms -->|"Circuit Breaker Fallback"| MemStore["Bounded In-Memory Store (LRU + TTL)"]
        EventBus -->|"Async Batched Writes"| Postgres[("PostgreSQL Database")]
        Routes -->|"SQLAlchemy Async"| Postgres
    end

    subgraph Observability["Monitoring and Real-Time SOC"]
        Backend -->|"/metrics"| Prometheus["Prometheus"]
        Prometheus --> Grafana["Grafana Dashboards"]
        Backend -->|"OTLP Traces"| OTel["OpenTelemetry Collector"]
        EventBus -->|"WebSocket / SSE"| Dashboard["React + TypeScript SOC Dashboard"]
        EventBus -->|"Deduped Alerts"| Notifier["Webhook and Email Alerter"]
    end
```

---

## 3. Client Request Lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant N as Nginx Proxy
    participant M as Security Middleware
    participant A as Auth and Fingerprinter
    participant B as Blocklist Gate
    participant P as Policy + Adaptive Engine
    participant R as Redis / Fallback Store
    participant T as Threat Detector
    participant H as Route Handler
    participant E as Async Event/Audit Bus

    C->>N: HTTP Request
    N->>M: Forward with trusted proxy IP
    M->>M: Assign X-Request-ID, check body size and timeout
    M->>A: Extract JWT / API Key and HMAC-SHA256 fingerprint
    A-->>M: IdentityContext (tenant_id, user_id, key_id, fp_hash)
    M->>B: Check active temporary block or allowlist
    alt Client Temporarily Blocked
        B-->>C: 403 / 429 Blocked with Retry-After and Incident Ref
        B->>E: Emit blocked-attempt security event
    else Not Blocked
        B->>P: Resolve stacked policies (Global, Tenant, Group, Endpoint, Key/User)
        P->>P: Apply adaptive risk multiplier and endpoint sensitivity
        P->>R: Execute atomic check-and-consume (with request weight)
        alt Quota Exceeded
            R-->>P: Denied (remaining=0, reset_at, retry_after)
            P->>T: Record quota_violation signal
            T->>E: Update risk score and emit security event
            P-->>C: 429 Too Many Requests + RateLimit-* headers
        else Quota Allowed
            R-->>P: Allowed (limit, remaining, reset_at)
            P->>H: Execute endpoint handler
            H-->>T: Response status + latency + route sensitivity
            T->>E: Evaluate rules (auth failure, spike, 404 scan, anomaly)
            E-->>C: Response with X-Request-ID, Security Headers, RateLimit-* Headers
        end
    end
```

---

## 4. Database Entity-Relationship Diagram

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ USERS : employs
    ORGANIZATIONS ||--o{ API_KEYS : issues
    ORGANIZATIONS ||--o{ RATE_LIMIT_POLICIES : owns
    ORGANIZATIONS ||--o{ CLIENT_PROFILES : tracks
    ORGANIZATIONS ||--o{ SECURITY_EVENTS : records
    ORGANIZATIONS ||--o{ ALERT_CONFIGS : configures
    ORGANIZATIONS ||--o{ AUDIT_LOGS : logs

    ROLES ||--o{ USERS : assigns
    USERS ||--o{ API_KEYS : owns

    RATE_LIMIT_POLICIES ||--o{ POLICY_VERSIONS : versions
    CLIENT_PROFILES ||--o{ RISK_SCORE_HISTORY : accumulates
    CLIENT_PROFILES ||--o{ BLOCKED_CLIENTS : receives
    CLIENT_PROFILES ||--o{ SECURITY_EVENTS : triggers

    ORGANIZATIONS {
        uuid id PK
        string name
        string slug UK
        string status
        jsonb settings
        timestamp created_at
    }

    ROLES {
        uuid id PK
        string name UK
        jsonb permissions
    }

    USERS {
        uuid id PK
        uuid organization_id FK
        uuid role_id FK
        string email UK
        string password_hash
        boolean is_active
        timestamp created_at
    }

    API_KEYS {
        uuid id PK
        uuid organization_id FK
        uuid user_id FK
        string name
        string key_prefix
        string key_hash UK
        int custom_quota
        int custom_window_seconds
        timestamp expires_at
        timestamp revoked_at
    }

    RATE_LIMIT_POLICIES {
        uuid id PK
        uuid organization_id FK
        string name
        string scope_type
        string scope_target
        string algorithm
        int quota
        int window_seconds
        int request_weight
        boolean shadow_mode
        boolean is_active
        int current_version
    }

    POLICY_VERSIONS {
        uuid id PK
        uuid policy_id FK
        int version_number
        jsonb snapshot
        uuid changed_by FK
        string change_reason
        timestamp created_at
    }

    CLIENT_PROFILES {
        uuid id PK
        uuid organization_id FK
        string identifier_hash
        string identifier_type
        string fingerprint_level
        float current_risk_score
        float adaptive_multiplier
        boolean is_allowlisted
        timestamp last_seen_at
    }

    RISK_SCORE_HISTORY {
        uuid id PK
        uuid client_profile_id FK
        float previous_score
        float new_score
        string reason_code
        jsonb signal_breakdown
        timestamp recorded_at
    }

    BLOCKED_CLIENTS {
        uuid id PK
        uuid organization_id FK
        uuid client_profile_id FK
        string reason
        string blocked_by
        timestamp expires_at
        timestamp lifted_at
    }

    SECURITY_EVENTS {
        uuid id PK
        uuid organization_id FK
        uuid client_profile_id FK
        string request_id
        string endpoint
        string event_type
        string severity
        float risk_score
        string mitigation_action
        jsonb details
        timestamp occurred_at
    }

    TRAFFIC_METRICS {
        uuid id PK
        uuid organization_id FK
        timestamp bucket_start
        string endpoint
        int total_requests
        int allowed_requests
        int blocked_requests
        float p95_latency_ms
    }

    ALERT_CONFIGS {
        uuid id PK
        uuid organization_id FK
        string name
        string trigger_type
        string destination_type
        string destination_target
        int cooldown_seconds
        boolean is_enabled
    }

    AUDIT_LOGS {
        uuid id PK
        uuid organization_id FK
        uuid actor_id FK
        string action
        string resource_type
        string resource_id
        string prev_hash
        string record_hash
        jsonb metadata
        timestamp created_at
    }
```

---

## 5. Component Interaction Diagram

```mermaid
flowchart LR
    subgraph MiddlewareLayer["Middleware and Dependencies"]
        RLM["RateLimitMiddleware"]
        DEP["RateLimitDependency / Decorator"]
    end

    subgraph PolicyLayer["Policy and Adaptive Layer"]
        PRE["PolicyResolver"]
        ADP["AdaptiveLimiter"]
        SIM["PolicySimulator"]
    end

    subgraph EngineLayer["Rate Limiting Engine"]
        ENG["RateLimiterEngine"]
        FW["FixedWindow"]
        SW["SlidingWindow"]
        TB["TokenBucket"]
    end

    subgraph StorageLayer["Storage Abstraction"]
        ABS["RateLimitStore Interface"]
        RED["RedisStore (Lua + CircuitBreaker)"]
        MEM["MemoryStore (Bounded LRU + TTL)"]
    end

    subgraph SecurityLayer["Threat and Identity Layer"]
        IDN["Auth + RBAC + APIKeys"]
        FPR["ClientFingerprinter"]
        DET["ThreatDetector"]
        RSK["RiskScoreEngine"]
    end

    RLM --> PRE
    DEP --> PRE
    PRE --> ADP
    ADP --> ENG
    SIM --> ENG
    ENG --> FW
    ENG --> SW
    ENG --> TB
    FW --> ABS
    SW --> ABS
    TB --> ABS
    ABS --> RED
    ABS --> MEM
    RLM --> IDN
    RLM --> FPR
    RLM --> DET
    DET --> RSK
    RSK --> ADP
```

---

## 6. Module Responsibilities

| Package / Directory | Responsibility |
| --- | --- |
| `backend/main.py` | FastAPI application factory, lifecycle hooks, middleware registration, router mounting |
| `backend/config.py` | Pydantic Settings configuration, secret validation, environment-aware defaults |
| `backend/algorithms/` | Stateless/storage-backed implementations of Fixed Window, Sliding Window, and Token Bucket |
| `backend/storage/` | `RateLimitStore` abstract interface, atomic Redis Lua store, circuit breaker, bounded in-memory fallback |
| `backend/middleware/` | Request ID injection, security headers, body size & timeout guards, global rate-limiting middleware |
| `backend/security/` | JWT auth, Argon2id hashing, API key verification, HMAC-SHA256 fingerprinting, rule-based threat detector, risk scoring, adaptive limiter |
| `backend/policies/` | Policy resolution (stacked rules, most-restrictive win), policy versioning, rollback, shadow mode, simulation |
| `backend/tenants/` | Multi-tenant context resolution, tenant quota defaults, strict tenant isolation guards |
| `backend/database/` | Async SQLAlchemy engine, session management, ORM models, retention cleanup jobs |
| `backend/routes/` | Versioned API endpoints (`/api/v1/...`), auth, protected demo endpoints, SOC admin APIs, health checks, WebSocket/SSE streams |
| `backend/services/` | Business logic orchestration separated from HTTP transport and DB repositories |
| `backend/monitoring/` | Prometheus collectors (low-cardinality labels), OpenTelemetry instrumentation, health probes |
| `backend/alerts/` | Alert rule evaluation, deduplication, cooldowns, safe webhook/email delivery, ack/resolve workflows |
| `backend/reports/` | PDF (ReportLab) and CSV report generators, tamper-evident hash-chained audit verification |
| `backend/schemas/` | Pydantic v2 request/response DTOs and standardized error envelopes |
| `frontend/src/` | React + TypeScript SOC UI (14 pages), centralized API client, auth/RBAC context, live WS/SSE hooks, Algorithm Lab |

---

## 7. Trust Boundaries & Data Flows

1. **Untrusted Edge -> Nginx Reverse Proxy (Boundary 1):**
   - Untrusted clients can forge `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, and `User-Agent`.
   - Nginx strips client-supplied forwarding headers and appends the verified socket address before forwarding to FastAPI.
2. **Nginx -> FastAPI Gateway (Boundary 2):**
   - FastAPI only trusts forwarding headers when `request.client.host` is inside `AEGIS_TRUSTED_PROXIES` (CIDR/IP list). Otherwise, socket peer IP is used exclusively.
3. **Gateway -> Redis / Memory Store (Boundary 3):**
   - Keys are prefixed by `aegis:{tenant_id}:{policy_id}:{subject_hash}` to prevent cross-tenant key collision and ensure Redis Cluster hash-tag compatibility (`{tenant_id}` slot grouping where needed).
   - No raw API keys, emails, or IP addresses are stored unhashed in rate-limit keys or application logs.
4. **Admin APIs -> PostgreSQL (Boundary 4):**
   - Every administrative route enforces JWT authentication, RBAC role checks (`admin`, `analyst`, `readonly`), and `organization_id` tenant scoping.
5. **Alert Notifier -> External Webhooks (Boundary 5):**
   - Outbound webhook URLs are validated against private/loopback/link-local IP ranges (SSRF protection) and restricted to `https://` (or explicit allowlist in dev).

---

## 8. Major API Contracts (Target Baseline)

All API endpoints live under `/api/v1` (except health probes `/health/live`, `/health/ready`, and `/metrics` for Prometheus scraping).

### Standardized Response Envelope
- **Success:** `{ "status": "ok", "request_id": "<uuid>", "data": { ... }, "meta": { ... } }`
- **Error:** `{ "status": "error", "request_id": "<uuid>", "error": { "code": "RATE_LIMIT_EXCEEDED", "message": "...", "details": { ... } } }`

### Rate-Limit Headers
Every rate-limited response includes standard headers:
- `RateLimit-Limit`: Effective quota after adaptive adjustment
- `RateLimit-Remaining`: Remaining quota units in current window/bucket
- `RateLimit-Reset`: Seconds until quota reset / full refill
- `Retry-After`: Present on HTTP `429` responses (seconds to wait)
- `X-AegisGate-Policy`: Applied policy identifier (most restrictive)
- `X-Request-ID`: Unique correlation identifier

### Primary Endpoint Groups
- **Health & Observability:** `GET /health/live`, `GET /health/ready`, `GET /metrics`
- **Auth & API Keys:** `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `GET /api/v1/auth/me`, `GET/POST/DELETE /api/v1/api-keys`
- **Demo Protected APIs:** `GET /api/v1/demo/data`, `GET /api/v1/demo/search`, `POST /api/v1/demo/heavy-compute`
- **Policies & Simulation:** `GET/POST/PATCH /api/v1/policies`, `POST /api/v1/policies/{id}/rollback`, `POST /api/v1/policies/simulate`, `POST /api/v1/simulator/run`
- **SOC & Threat Intelligence:** `GET /api/v1/dashboard/overview`, `GET /api/v1/traffic/live`, `GET /api/v1/threats`, `GET /api/v1/incidents`, `GET/POST /api/v1/clients`, `POST /api/v1/clients/{id}/block`, `POST /api/v1/clients/{id}/unblock`
- **Alerts, Audits & Reports:** `GET/POST /api/v1/alerts`, `POST /api/v1/alerts/{id}/acknowledge`, `GET /api/v1/audit-logs`, `GET /api/v1/audit-logs/verify`, `GET /api/v1/reports/export`
- **Real-time Stream:** `WS /api/v1/ws/events` (authenticated)

---

## 9. Distributed Storage, Failure Modes & Consistency Notes

- **Redis Atomicity & Clock Consistency:** Fixed Window, Sliding Window Log, and Token Bucket execute inside single-key Redis Lua scripts (`backend/storage/redis_store.py`). By default, Lua scripts read Redis `TIME` directly so distributed FastAPI workers do not suffer wall-clock skew.
- **Redis Cluster Compatibility & Key Placement:** Every Lua script touches exactly one key (`KEYS[1]`), eliminating `CROSSSLOT` errors in Redis Cluster. Keys are formatted `aegis:{tenant_id}:<policy_id>:<actor>` using `{tenant_id}` hash tags so a tenant's rate-limit keys colocate on the same hash slot if multi-key tenant operations are added later. Note that `FLUSHDB` in `clear()` is strictly for single-node dev/test environments and is not used on production clusters.
- **Circuit Breaker & Failure Policies:** `ResilientRateLimitStore` wraps `RedisRateLimitStore` with a `CircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`). Configurable failure policies apply per route sensitivity:
  - General endpoints default to `local_fallback` (bounded LRU+TTL `MemoryRateLimitStore`, emitting `X-AegisGate-Storage-Mode: degraded`).
  - Sensitive endpoints (`/api/v1/auth`, `/api/v1/api-keys`, `/api/v1/policies`, `/api/v1/clients`) default to `fail_closed` (returning HTTP `503 SERVICE_UNAVAILABLE` with `Retry-After`) to prevent distributed brute-force bypass during Redis outages.
- **Quota Behavior During Failure & Recovery:** When the circuit opens into `local_fallback`, each FastAPI instance tracks fresh local counters starting from 0; across $N$ independent workers, total admitted traffic can temporarily reach up to $N \times \text{quota}$ until Redis recovers. Once `recovery_seconds` elapses (`HALF_OPEN`) and a Redis operation or health probe succeeds, the breaker closes and enforcement immediately resumes on authoritative Redis counters (which continue aging via `EXPIRE`).
- **Policy Evaluation Ordering:** Stacked policies are sorted deterministically by scope specificity and checked via dry-run/atomic pre-check or rollback-safe accounting so rejected requests do not double-charge or partially corrupt downstream policy counters.

---

## 10. Rate-Limiting Algorithm Complexity & Quota Accounting Policy

### Rejected Request Policy
Across all three algorithms (`fixed_window`, `sliding_window`, `token_bucket`), **rejected requests do not consume quota**. This guarantees exact `Retry-After` recovery semantics and prevents sustained abusive traffic from permanently extending block windows for legitimate clients. When stacked policies are evaluated, AegisGate performs a non-mutating check pass followed by a race-safe commit/rollback pass so that a stricter policy rejection never partially consumes looser policies.

### Algorithm Complexity Summary

| Algorithm | Time Complexity | Space Complexity | Behavioral Characteristics |
| --- | --- | --- | --- |
| **Fixed Window** | $O(1)$ per request | $O(1)$ per active client-policy key | Minimal state; resets cleanly at window boundaries; allows up to 2x boundary bursts |
| **Sliding Window Log** | $O(m)$ amortized $O(1)$ in memory; $O(m + \log K)$ in Redis | $O(K)$ per active key ($K \le \text{quota}$) | Exact rolling window with weighted cost tracking; eliminates boundary bursts |
| **Token Bucket** | $O(1)$ per request | $O(1)$ per active client-policy key | Lazy continuous token refill; absorbs controlled bursts up to `burst_capacity` |
