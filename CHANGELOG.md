# Changelog

All notable changes to AegisGate are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added

- **Step 1:** Master project instruction, requirements review, OWASP API Security Top 10 alignment, MIT license decision
- **Step 2:** System architecture & project scaffolding (directory structure, docs, config files, LICENSE, git init)
- **Step 3:** Foundational FastAPI backend (app factory, middlewares, structured logging, demo endpoints with Argon2id)
- **Step 4:** Advanced rate-limiting engine (Fixed Window, Sliding Window Log, Token Bucket; stacked policies; middleware/decorator/DI integrations)
- **Step 5:** Redis distributed rate limiting (atomic Lua scripts, circuit breaker, resilient fallback store, Docker Compose for Redis)
- **Step 6:** PostgreSQL database & persistent storage (13 SQLAlchemy ORM models, async DatabaseManager, tenant repositories, event dispatcher, retention, seed, Alembic migrations)
- **Step 7:** Authentication & client fingerprinting (JWT access/refresh tokens, Argon2id, API key hashing/revocation, RBAC admin/analyst/readonly, HMAC-SHA256 fingerprinting at RELAXED/NORMAL/STRICT, trusted-proxy anti-spoofing)
- **Step 8:** Intelligent threat detection & explainable risk scoring (6 detection rules, 0–100 risk scoring with decay, temporary blocks with auto-expiry, SOC routes)
- **Step 9:** Adaptive rate limiting, shadow mode, and policy simulation (risk-driven quota multipliers with cooldown/damping, shadow mode wrapper, policy simulator with impact preview)
- **Step 10:** React + TypeScript SOC dashboard (14 pages: overview, traffic, threats, incidents, clients, API keys, policies, simulator, auth, alerts, audit logs, reports, health)
- **Step 11:** Interactive algorithm simulator (side-by-side Fixed Window/Sliding Window/Token Bucket with live charts, traffic patterns, export)
- **Step 12:** Prometheus, OpenTelemetry, WebSockets/SSE, and alerting (Prometheus metrics, OTLP tracing, WebSocket/SSE event streaming, AlertManager with SSRF-safe webhooks, SMTP email)
- **Step 13:** Enterprise enhancements (tamper-evident hash-chained audit logs with verification, PDF/CSV reports, policy approval workflow, optional Isolation Forest anomaly detection)
- **Step 14:** Security, load, and E2E testing (security tests, load/performance tests, Playwright E2E, Locust load tests, OWASP ZAP, bandit SAST, pip-audit, secret scanning)
- **Step 15:** Docker, Docker Compose, Nginx, and GitHub Actions CI/CD (multi-stage Dockerfiles, full-stack Compose, Nginx reverse proxy, CI workflow)

### Changed

- Demo auth endpoints replaced with JWT-backed, PostgreSQL-persisted versions at the same paths

### Security

- All secrets loaded from environment variables (no hardcoded secrets)
- JWT secret validation (32+ chars in staging/production)
- CORS wildcard disallowed in production
- Trusted proxy validation to prevent IP spoofing
- SSRF-safe webhook delivery
- Password hashing with Argon2id
- API keys stored as Argon2id hashes only

### Security

- All secrets loaded from environment variables (no hardcoded secrets)
- JWT secret validation (32+ chars in staging/production)
- CORS wildcard disallowed in production
- Trusted proxy validation to prevent IP spoofing
- SSRF-safe webhook delivery
- Password hashing with Argon2id
- API keys stored as Argon2id hashes only

[0.1.0]: https://github.com/adityaatmakuri/aegisgate/releases/tag/v0.1.0
