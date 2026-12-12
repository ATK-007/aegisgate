# AegisGate

**Intelligent Protection. Adaptive Control. Secure APIs.**

AegisGate is an API security gateway, distributed rate-limiting platform, and Security Operations Center (SOC) built with Python, FastAPI, Redis, PostgreSQL, and React/TypeScript.

> **Current Build Status:** Step 2 (System Architecture & Project Scaffolding) complete. Core backend, rate-limiting engine, dashboard, and Docker deployment are scheduled in subsequent development steps. See [PROJECT_STATUS.md](PROJECT_STATUS.md) for verified progress.

## Planned Core Capabilities
- **Rate-Limiting Engine:** Fixed Window, Sliding Window, and Token Bucket via middleware, route decorators, and FastAPI dependencies with stacked, scoped, and weighted policies.
- **Distributed Enforcement & Resilience:** Atomic Redis Lua execution with circuit breaker, bounded LRU/TTL in-memory fallback, and per-endpoint failure policies.
- **Authentication & Fingerprinting:** Argon2id, JWT access/refresh tokens, hashed API keys, RBAC, tenant isolation, and HMAC-SHA256 `RELAXED`/`NORMAL`/`STRICT` fingerprinting with trusted-proxy anti-spoofing.
- **Threat Detection & Adaptive Control:** Explainable 0–100 risk scoring, brute-force/spike/bot detection, dynamic quota scaling, cooldowns, shadow mode, and temporary auto-expiring blocks.
- **SOC Dashboard & Observability:** 14-page React/TypeScript dashboard, interactive Algorithm Lab, Prometheus/Grafana/OpenTelemetry instrumentation, WebSocket live feeds, hash-chained audit logs, and PDF/CSV security reports.

## Documentation
- [System Architecture & Diagrams](docs/architecture.md)
- [Threat Model & OWASP Mapping](docs/security-model.md)
- [API Contract Reference](docs/api-reference.md)
- [Phase Acceptance Criteria](docs/acceptance-criteria.md)
- [Project Status](PROJECT_STATUS.md)

## Attribution & License
Conceptual inspiration drawn from standard API rate-limiting patterns including [`CarterPerez-dev/Cybersecurity-Projects`](https://github.com/CarterPerez-dev/Cybersecurity-Projects) (AGPL-3.0). All code in AegisGate is written cleanly from scratch and released under the [MIT License](LICENSE).
