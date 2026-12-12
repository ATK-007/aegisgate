# AegisGate Threat Model & Security Architecture

## 1. Security Posture & Standards Alignment

AegisGate is designed around **OWASP API Security Top 10 (2023)** and defense-in-depth principles. Fingerprinting is explicitly treated as a **supplementary telemetry signal**, never as proof of identity or sole justification for permanent bans.

---

## 2. Threat Model Matrix

| Threat Category | Attack Vector / Failure Scenario | Impact | Mitigations in AegisGate | Residual Risk & Constraints |
| --- | --- | --- | --- | --- |
| **Concurrency & Race Conditions** | Simultaneous bursts across multiple workers bypass non-atomic `GET` + `SET` counters | Quota bypass, burst over-admission | Atomic Redis Lua scripts for all 3 algorithms; `asyncio.Lock` per shard/store in bounded memory fallback | Local fallback across N replicas permits up to N× quota during Redis outage |
| **Header Spoofing** | Attacker sends spoofed `X-Forwarded-For`, `X-Real-IP`, or `Forwarded` headers to evade IP limits or frame another user | Rate-limit bypass, false blocking of victims | Forwarding headers ignored unless direct peer IP matches `AEGIS_TRUSTED_PROXIES`; right-most untrusted hop extraction; Nginx overwrites ingress headers | Misconfigured `AEGIS_TRUSTED_PROXIES` (e.g. `0.0.0.0/0`) re-exposes spoofing; documented in deployment checks |
| **Unauthorized Access & Broken Object/Tenant Auth** | User from Tenant A queries Tenant B policies, keys, or security events; privilege escalation to admin endpoints | Cross-tenant data leak, unauthorized policy tampering | Mandatory `organization_id` predicate on all DB queries; JWT + RBAC (`admin`, `analyst`, `readonly`) dependency guards; Argon2id + short-lived JWTs | Compromised admin JWT remains valid until short expiry unless token revocation/blocklist is enforced |
| **Quota Bypass** | IPv6 `/128` address rotation, weighted endpoint abuse, switching between API key and anonymous IP | Resource exhaustion, brute force | IPv6 normalized to `/64` prefix; weighted request costs for expensive endpoints; stacked policies enforce most-restrictive rule; authenticated identity overrides weak fingerprint | Distributed botnet across thousands of distinct `/64` prefixes requires adaptive anomaly/spike rules |
| **Resource Exhaustion (DoS)** | Millions of unique spoofed client IDs exhausting fallback RAM; oversized JSON bodies; slow requests | OOM crash, worker starvation | Bounded `MemoryStore` with LRU eviction + TTL expiration; `AEGIS_MAX_REQUEST_BODY_BYTES` middleware; request timeout middleware; no unbounded Prometheus labels | Extreme sustained L4 floods should also be mitigated upstream (Nginx / WAF / cloud LB) |
| **Sensitive Data Exposure** | Raw API keys, JWTs, passwords, or PII written to JSON logs, alerts, or DB | Credential theft, compliance violation | API keys returned once at creation and stored only as Argon2id/SHA-256 hashes + short prefix; HMAC-SHA256 pseudonymous fingerprints; log redaction filter | Debug logs enabled in production could still leak metadata if misconfigured; `AEGIS_DEBUG` defaults `false` |
| **Infrastructure Failures** | Redis crash/partition, PostgreSQL slowdown, SSRF via alert webhooks | Service outage, fail-open security bypass, internal network probing | Redis circuit breaker with auto-recovery; configurable `local_fallback` vs `fail_closed` on sensitive routes; async non-blocking DB event writes; SSRF IP blocklist on webhooks | `fail_closed` prioritizes security over availability on auth endpoints during total Redis outage |

---

## 3. OWASP API Security Top 10 (2023) Mapping (Target Controls)

1. **API1 – Broken Object Level Authorization (BOLA):** Scoped repository queries enforce `organization_id` + ownership checks.
2. **API2 – Broken Authentication:** Argon2id password hashing, JWT expiry & signature validation, brute-force detection, auth failure tracking.
3. **API3 – Broken Object Property Level Authorization:** Explicit Pydantic v2 input/output schemas prevent mass assignment and field over-exposure.
4. **API4 – Unrestricted Resource Consumption:** Core mission—Fixed/Sliding/Token Bucket limiting, weighted costs, body size caps, request timeouts.
5. **API5 – Broken Function Level Authorization:** Role-based access control (`admin`, `analyst`, `readonly`) enforced via FastAPI dependencies.
6. **API6 – Unrestricted Access to Sensitive Business Flows:** Adaptive rate limiting, endpoint sensitivity tiers, automated temporary blocking.
7. **API7 – Server Side Request Forgery (SSRF):** Alert webhook destination validator blocks private, loopback, metadata (`169.254.169.254`), and non-HTTP(S) schemes.
8. **API8 – Security Misconfiguration:** Secure defaults, non-root Docker containers, HTTP security headers, disabled wildcard CORS in production.
9. **API9 – Improper Inventory Management:** Versioned routes (`/api/v1`), OpenAPI documentation, policy versioning & audit trail.
10. **API10 – Unsafe Consumption of APIs:** Strict timeouts and schema validation for outbound webhook/notification calls.

---

## 4. Fingerprinting Privacy & Trust Policy

| Level | Signals Used | Use Case |
| --- | --- | --- |
| `RELAXED` | Trusted client IP (IPv6 normalized to `/64`) | High-compatibility public APIs behind NAT |
| `NORMAL` | Trusted IP (`/64` for IPv6) + normalized `User-Agent` | Default balanced protection |
| `STRICT` | Trusted IP + normalized `User-Agent` + `Accept-Language` + `Accept-Encoding` + `Accept` | High-risk endpoints (login, registration, exports) |

All raw attribute strings are keyed with a server-side secret (`AEGIS_FINGERPRINT_HMAC_SECRET`) using **HMAC-SHA256** and truncated/hex-encoded into a pseudonymous identifier before storage or logging.
