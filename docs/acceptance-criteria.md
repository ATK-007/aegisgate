# AegisGate Measurable Acceptance Criteria

Each development phase is only marked complete when all measurable criteria below are verified by actual execution.

## Phase 1 – Foundation (Steps 1–3)
- **Step 2 (Architecture & Scaffolding):**
  - All target directories exist and match the architectural layout.
  - Architecture, sequence, ER, component diagrams, threat model, and API contracts are documented.
  - `requirements.txt`, `requirements-dev.txt`, `pyproject.toml`, `frontend/package.json`, `.env.example`, `.gitignore`, `LICENSE`, `PROJECT_STATUS.md`, and `README.md` are present with zero hardcoded secrets.
  - Local Git repository initialized on `main` with initial verified commit.
- **Step 3 (Foundational Backend):**
  - FastAPI starts cleanly and serves `/health/live`, `/health/ready`, `/openapi.json`, and `/api/v1/demo/*`.
  - Structured JSON logs include `request_id` and redact auth headers/secrets.
  - Request body size limits (`413`), request timeouts (`504`), and HTTP security headers are verified by automated Pytest tests (100% pass).

## Phase 2 – Core Cybersecurity Engine (Steps 4–9)
- **Step 4 (Rate-Limiting Engine):**
  - Fixed Window, Sliding Window, and Token Bucket pass deterministic boundary, burst, replenishment, weighted cost, stacked policy, and concurrency tests.
  - Global middleware, decorator, and FastAPI dependency injection all enforce identical `RateLimit-*` and `429 Retry-After` contracts.
- **Step 5 (Redis Distributed Limiting):**
  - Atomic Lua scripts execute across concurrent requests and multiple app instances with >=99% quota accuracy in integration tests.
  - Circuit breaker trips after configured Redis failures, activates bounded `MemoryStore` fallback (or `fail_closed` on sensitive routes), and recovers automatically when Redis returns.
- **Step 6 (PostgreSQL Persistence):**
  - Clean `alembic upgrade head` creates all 13 normalized tables with indexes and foreign keys.
  - Multi-tenant isolation, pagination/filtering, retention cleanup, and async non-blocking event writes pass DB integration tests.
- **Step 7 (Auth & Fingerprinting):**
  - Argon2id password hashing, JWT access/refresh tokens, API key hashing/revocation/expiry, RBAC (`admin`, `analyst`, `readonly`), and 3 fingerprinting levels (`RELAXED`, `NORMAL`, `STRICT`) pass automated tests.
  - Spoofed `X-Forwarded-For` headers from untrusted peers are rejected/ignored in tests.
- **Step 8 (Threat Detection & Risk Scoring):**
  - Rule-based detector scores 0–100 across auth brute-force, frequency spikes, quota violations, bot patterns, invalid endpoints, and heavy endpoint abuse.
  - Events include human-readable explanations, deduplication, risk decay, and temporary blocks with auto-expiry.
- **Step 9 (Adaptive Rate Limiting):**
  - Dynamic multipliers scale quotas cleanly with cooldowns and oscillation damping; shadow mode logs simulated decisions without blocking; policy simulator returns impact previews.

## Phase 3 – Professional Frontend & Experience (Steps 10–12)
- **Step 10 (Cybersecurity SOC Dashboard):**
  - All 14 navigation pages connect to live backend APIs with role-based UI controls, dark/light themes, loading/empty/error states, and responsive layouts.
  - `npm run build` succeeds with zero TypeScript errors.
- **Step 11 (Interactive Algorithm Simulator):**
  - Fixed Window, Sliding Window, and Token Bucket run deterministically side-by-side with start/pause/reset/step/speed controls, live charts, explanations, and JSON/CSV export.
- **Step 12 (Monitoring & Alerts):**
  - Prometheus `/metrics` (low-cardinality), OpenTelemetry tracing, Grafana JSON dashboards, WebSocket/SSE live feeds, and SSRF-safe webhook/email alerting work end-to-end.

## Phase 4 – Enterprise Enhancements (Step 13)
- Multi-tenant quotas, weighted operations, policy versioning/rollback/approvals, explainable incident timelines, tamper-evident hash-chained audit logs (`verify` passes & detects tampering), PDF/CSV exports, and optional Isolation Forest anomaly module benchmarked against rule-based baseline.

## Phase 5 – QA & Deployment (Steps 14–16)
- **Step 14 (Testing & Benchmarking):**
  - Pytest suite (unit, integration, security), Playwright E2E tests, Locust load benchmarks (with vs. without rate limiting), OWASP ZAP scan, and dependency/secret scans executed with real measured outputs documented.
- **Step 15 (Docker & CI/CD):**
  - Multi-stage Dockerfiles, non-root containers, Docker Compose (`backend`, `frontend`, `redis`, `postgres`, `prometheus`, `grafana`, `nginx`) boot cleanly from `.env.example` with health checks and migrations.
  - GitHub Actions CI workflow passes lint, type-check, tests, build, and security scans.
- **Step 16 (Independent Audit):**
  - Full audit verifies zero critical/high unresolved defects, zero broken UI actions, and complete module integration.

## Phases 6 & 7 – Publishing & Portfolio (Steps 17–19)
- **Step 17 (README & Docs):** Complete `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, SVG logo/banner, and real screenshots from the running app.
- **Step 18 (GitHub Publish):** Secret/history scan clean, repo created and pushed on `main` with user confirmation, CI passing, release tagged.
- **Step 19 (Career Materials):** Verified resumes, LinkedIn post, 50 technical Q&A, and 3–5 min demo script grounded strictly in verified capabilities.
