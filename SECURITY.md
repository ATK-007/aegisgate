# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.0   | ✅        |

---

## Reporting a Vulnerability

We take the security of AegisGate seriously. If you discover a security vulnerability, please report it to us responsibly.

### How to Report

Please email security@aegisgate.local with the following details:

1. **Summary:** A brief description of the vulnerability
2. **Description:** Detailed steps to reproduce the issue
3. **Impact:** What an attacker could achieve
4. **Affected Components:** Which components are affected
5. **Suggested Fix:** Any recommendations for remediation

### What to Expect

1. **Acknowledgment:** We will acknowledge your report within 48 hours
2. **Investigation:** We will investigate and confirm the vulnerability
3. **Remediation:** We will develop and test a fix
4. **Disclosure:** We will coordinate public disclosure with you

### Scope

The following are in scope:
- `backend/` - All backend source code
- `frontend/` - All frontend source code
- `nginx/` - Nginx configuration
- `scripts/` - All scripts

The following are out of scope:
- Social engineering attacks
- Physical security
- Third-party service security (Redis, PostgreSQL, etc.)

### Recognition

Security researchers who responsibly disclose vulnerabilities will be:
- Listed in our Hall of Fame (upon request)
- Mentioned in release notes
- Offered a public thank-you

---

## Security Best Practices

### For Developers

- Never commit secrets to version control
- Use environment variables for all secrets
- Validate all user input
- Use parameterized queries (SQLAlchemy ORM)
- Implement proper authentication and authorization
- Log security events for auditing

### For Operators

- Change all default secrets in `.env`
- Use strong JWT secret keys (32+ characters)
- Enable TLS in production (via Nginx)
- Restrict CORS origins
- Monitor security events via the SOC dashboard
- Keep dependencies updated (`pip-audit`)
- Run security scans regularly (`bandit`, `pip-audit`, ZAP)

---

## Security Architecture

AegisGate implements defense-in-depth across multiple layers:

1. **Network Layer:** Nginx reverse proxy, TLS termination, rate limiting
2. **Application Layer:** FastAPI middleware, security headers, CORS
3. **Authentication Layer:** JWT, Argon2id, API keys, RBAC
4. **Rate Limiting Layer:** Distributed atomic enforcement with circuit breaker
5. **Threat Detection Layer:** Rule-based detection, risk scoring, adaptive protection
6. **Data Layer:** Encrypted connections, hashed storage, audit logging

---

## Disclosure Policy

We follow responsible disclosure practices:

1. Vulnerabilities are acknowledged within 48 hours
2. Fixes are developed and tested within 7-14 days
3. Public disclosure is coordinated with the reporter
4. CVE identifiers are requested for significant vulnerabilities
5. Security advisories are published on GitHub
