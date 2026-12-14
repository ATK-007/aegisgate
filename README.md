# AegisGate

**Intelligent Protection. Adaptive Control. Secure APIs.**

AegisGate is an API security gateway, distributed rate-limiting platform, and Security Operations Center (SOC) built with Python, FastAPI, Redis, PostgreSQL, and React/TypeScript.

[![CI/CD Pipeline](https://github.com/adityaatmakuri/aegisgate/actions/workflows/ci.yml/badge.svg)](https://github.com/adityaatmakuri/aegisgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![Docker](https://img.shields.io/badge/Docker-Ready-blue.svg)](https://docker.com)

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [API Documentation](#api-documentation)
- [Docker Deployment](#docker-deployment)
- [SOC Dashboard](#soc-dashboard)
- [Algorithm Lab](#algorithm-lab)
- [Monitoring & Alerting](#monitoring--alerting)
- [Testing](#testing)
- [Security](#security)
- [Contributing](#contributing)
- [License](#license)
- [Acknowledgments](#acknowledgments)

---

## Overview

AegisGate is a comprehensive API security platform that provides distributed rate limiting, authentication, threat detection, adaptive protection, and SOC dashboard capabilities.

### Core Capabilities

| Capability | Description |
|------------|-------------|
| **Distributed Rate Limiting** | Fixed Window, Sliding Window Log, and Token Bucket algorithms with atomic Redis Lua scripts |
| **Stacked Policies** | Global, tenant, endpoint group, endpoint, user, and API key scoped policies with most-restrictive enforcement |
| **Authentication** | JWT access/refresh tokens, Argon2id password hashing, API key management, RBAC (admin/analyst/readonly) |
| **Client Fingerprinting** | HMAC-SHA256 fingerprinting at RELAXED/NORMAL/STRICT levels with trusted-proxy anti-spoofing |
| **Threat Detection** | Rule-based detection: brute-force, frequency spikes, quota violations, bot patterns, invalid endpoints, heavy endpoint abuse |
| **Risk Scoring** | Explainable 0–100 risk scoring with exponential decay and signal breakdown |
| **Adaptive Rate Limiting** | Risk-driven quota multipliers with cooldown and oscillation damping |
| **Shadow Mode** | Log simulated decisions without enforcing |
| **Policy Simulation** | Preview impact of policy changes before deployment |
| **Temporary Blocking** | Auto-expiring client blocks with manual override |
| **SOC Dashboard** | 14-page React/TypeScript management plane |
| **Algorithm Lab** | Interactive algorithm simulator with live charts |
| **Monitoring** | Prometheus metrics, OpenTelemetry tracing, WebSocket/SSE event streaming |
| **Alerting** | Rule-based alerts with SSRF-safe webhook and email delivery |
| **Audit Logs** | Tamper-evident hash-chained audit logs with verification |
| **Reports** | PDF and CSV security report generation |

---

## Architecture

```
Client → Nginx → FastAPI Gateway → [Rate Limiting → Threat Detection → Adaptive Control] → Routes
                                                     ↓
                                              Redis (atomic) + PostgreSQL (persistent)
                                                     ↓
                                              Prometheus → Grafana → SOC Dashboard
```

### Request Lifecycle

1. **Security Middleware** – Request ID, security headers, body size, timeout
2. **Authentication & Fingerprinting** – JWT/API key verification, HMAC-SHA256 fingerprint
3. **Blocklist Gate** – Check active temporary blocks
4. **Policy Engine** – Resolve stacked policies, apply adaptive risk multiplier
5. **Rate Limiting** – Atomic check-and-consume in Redis (or memory fallback)
6. **Threat Detection** – Rule-based detection and risk scoring
7. **Route Handler** – Execute endpoint
8. **Event Dispatcher** – Async batched writes to PostgreSQL

---

## Quick Start

### Prerequisites

- Python 3.9+
- Docker & Docker Compose (recommended)
- Node.js 18+ (for frontend development)

### Option 1: Docker Compose (Recommended)

```bash
# Clone the repository
git clone https://github.com/adityaatmakuri/aegisgate.git
cd aegisgate

# Copy environment template
cp .env.example .env
# Edit .env with your secrets (JWT_SECRET_KEY, etc.)

# Start all services
docker-compose up -d

# Verify health
curl http://localhost:8000/health/live
curl http://localhost:8000/health/ready

# Access the SOC Dashboard
open http://localhost:5173

# Access Prometheus metrics
open http://localhost:8000/metrics

# Access Grafana (admin/admin)
open http://localhost:3000
```

### Option 2: Local Development

```bash
# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt -r requirements-dev.txt

# Copy environment
cp .env.example .env
# Edit .env with your configuration

# Run Alembic migrations
alembic upgrade head

# Start the backend
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload

# Start the frontend (separate terminal)
cd frontend
npm install
npm run dev
```

---

## Configuration

All configuration is via environment variables with `AEGIS_` prefix:

| Variable | Default | Description |
|----------|---------|-------------|
| `AEGIS_ENV` | development | Environment (development/test/staging/production) |
| `AEGIS_JWT_SECRET_KEY` | required | JWT signing secret (32+ chars in production) |
| `AEGIS_FINGERPRINT_HMAC_SECRET` | required | Fingerprint HMAC secret (32+ chars) |
| `AEGIS_DATABASE_URL` | required | PostgreSQL connection URL |
| `AEGIS_REDIS_URL` | redis://localhost:6379/0 | Redis connection URL |
| `AEGIS_DEFAULT_QUOTA` | 100 | Default rate limit quota |
| `AEGIS_DEFAULT_WINDOW_SECONDS` | 60 | Default rate limit window (seconds) |
| `AEGIS_FAILURE_POLICY` | local_fallback | fail_open/fail_closed/local_fallback |
| `AEGIS_SENSITIVE_FAILURE_POLICY` | fail_closed | Sensitive endpoint failure policy |
| `AEGIS_FINGERPRINT_LEVEL` | NORMAL | RELAXED/NORMAL/STRICT fingerprinting |
| `AEGIS_PROMETHEUS_ENABLED` | true | Enable Prometheus metrics |
| `AEGIS_OTEL_ENABLED` | false | Enable OpenTelemetry tracing |

See `.env.example` for the complete list.

---

## API Documentation

All API endpoints are documented with OpenAPI/Swagger:

- **Swagger UI:** `http://localhost:8000/docs`
- **ReDoc:** `http://localhost:8000/redoc`
- **OpenAPI Spec:** `http://localhost:8000/openapi.json`

### Key Endpoint Groups

| Group | Endpoints | Auth |
|-------|-----------|------|
| Health | `GET /health/live`, `GET /health/ready` | Public |
| Metrics | `GET /metrics` | Internal |
| Auth | `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `GET /auth/me` | Public/JWT |
| API Keys | `GET/POST/DELETE /api-keys` | JWT (analyst+) |
| Policies | `GET/POST/PATCH /policies`, `POST /policies/{id}/rollback` | JWT (admin+) |
| Simulation | `POST /policies/simulate`, `POST /simulator/run` | JWT (analyst+) |
| Threats | `GET /threats/events`, `GET /threats/incidents` | JWT (analyst+) |
| Clients | `GET /clients`, `POST /clients/{id}/block` | JWT (analyst+) |
| Alerts | `GET/POST /alerts`, `POST /alerts/{id}/acknowledge` | JWT (analyst+) |
| Audit Logs | `GET /audit-logs`, `GET /audit-logs/verify` | JWT (admin+) |
| Reports | `GET /reports/export` | JWT (analyst+) |
| Events Stream | `WS /api/v1/ws/events`, `GET /api/v1/events/stream` | JWT |

---

## Docker Deployment

### Docker Compose

```bash
# Start all services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop all services
docker-compose down

# Rebuild and restart
docker-compose up -d --build
```

### Individual Docker Images

```bash
# Build backend image
docker build -t aegisgate-backend -f Dockerfile.backend ..

# Build frontend image
docker build -t aegisgate-frontend -f Dockerfile.frontend ..

# Run backend
docker run -p 8000:8000 --env-file .env aegisgate-backend
```

### Nginx Reverse Proxy

Nginx is configured as a reverse proxy with:
- TLS termination (SSL certificates in `nginx/ssl/`)
- Rate limiting per IP
- WebSocket support for event streaming
- Security headers (HSTS, CSP, etc.)
- HTTP to HTTPS redirect

---

## SOC Dashboard

The React/TypeScript SOC dashboard provides 14 management pages:

| Page | Path | Role |
|------|------|------|
| Dashboard Overview | `/` | readonly+ |
| Live Traffic | `/traffic` | readonly+ |
| Threat Detection | `/threats` | readonly+ |
| Security Incidents | `/incidents` | readonly+ |
| Client Management | `/clients` | readonly+ |
| Client Block/Unblock | `/clients/:id/block` | analyst+ |
| API Key Management | `/api-keys` | readonly+/admin |
| Policy Management | `/policies` | readonly+/admin |
| Policy Simulator | `/simulator` | readonly+ |
| Authentication | `/auth` | public |
| Alert Management | `/alerts` | analyst+ |
| Audit Logs | `/audit-logs` | analyst+ |
| Security Reports | `/reports` | analyst+ |
| System Health | `/health` | readonly+ |

---

## Algorithm Lab

The interactive algorithm simulator at `/algorithm-lab` provides side-by-side visualization of:

- **Fixed Window** – Simple bucket-based counting with boundary bursts
- **Sliding Window Log** – Exact rolling window with timestamp tracking
- **Token Bucket** – Continuous refill with burst capacity

Features:
- Deterministic event-by-event simulation
- Live charts showing remaining quota over time
- Configurable traffic patterns (steady, burst, spike, irregular)
- Play/pause, step, and speed controls
- JSON/CSV export of results

---

## Monitoring & Alerting

### Prometheus Metrics

Low-cardinality metrics exposed at `/metrics`:

- HTTP requests (total, duration, body bytes)
- Rate limiting (quota remaining, blocked clients)
- Threat detection (events by type/severity)
- Risk scoring (client risk scores, threshold crossings)
- Adaptive limiting (multiplier values, adjustments)
- Shadow mode decisions
- Circuit breaker state
- Database connections and query latency
- Alert firing and notification delivery

### Grafana Dashboards

Pre-configured dashboards available at `http://localhost:3000` (admin/admin):

- AegisGate Overview
- Rate Limiting Dashboard
- Threat Detection Dashboard
- Client Risk Dashboard
- System Health Dashboard

### Alerting

Rule-based alerting with:
- Severity threshold matching (low/medium/high/critical)
- Cooldown-based deduplication
- SSRF-safe webhook delivery
- SMTP email delivery
- Acknowledgment and resolution workflow

---

## Testing

### Test Suite

```bash
# Run all tests
pytest tests/

# Run with coverage
pytest tests/ --cov=backend --cov-report=html

# Run specific test categories
pytest tests/unit/
pytest tests/integration/
pytest tests/security/
pytest tests/performance/
```

### Test Categories

| Category | Path | Count |
|----------|------|-------|
| Unit | `tests/unit/` | 133 |
| Integration | `tests/integration/` | 12 |
| Security | `tests/security/` | 23 |
| Performance | `tests/performance/` | 8 |
| **Total** | | **156** |

### Security Scanning

```bash
# Run full security scan
./scripts/security_scan.sh http://localhost:8000

# Run Step 14 test suite
./scripts/run_step14_tests.sh http://localhost:8000

# Run Bandit SAST
bandit -c .bandit -r backend/

# Run pip-audit
pip-audit

# Run OWASP ZAP baseline
python tests/security/zap_scan.py --target http://localhost:8000
```

---

## Security

### Security Policy

AegisGate follows security best practices:

- **Password Hashing:** Argon2id with configurable parameters
- **JWT Tokens:** HS256 signing with configurable expiry
- **API Keys:** Hash-only storage (SHA-256/HMAC), prefix-based lookup
- **TLS:** Required for production (via Nginx)
- **Secret Management:** Environment variables, no hardcoded secrets
- **CORS:** Configurable origins, wildcard disallowed in production
- **Proxy Validation:** Trusted proxy IP validation, forged header rejection
- **SSRF Protection:** Webhook URL validation against private IP ranges

### Reporting Security Issues

Please report security vulnerabilities via GitHub Security Advisories or email security@aegisgate.local.

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Guidelines

- Follow PEP 8 and use `ruff` for linting
- Use type hints and run `mypy` for type checking
- Write tests for all new functionality
- Update documentation for user-facing changes
- All code must pass CI/CD pipeline

---

## License

AegisGate is released under the [MIT License](LICENSE).

---

## Acknowledgments

Conceptual inspiration drawn from standard API rate-limiting patterns. All code is written cleanly from scratch under the MIT License.

---

## Roadmap

- [x] Steps 1–15: Core platform, Docker, CI/CD
- [ ] Step 16: Independent end-to-end audit
- [ ] Step 17: Premium README, SVG branding, screenshots
- [ ] Step 18: GitHub repository publishing
- [ ] Step 19: Career materials

---

**Built with ❤️ using Python, FastAPI, Redis, PostgreSQL, and React/TypeScript.**
