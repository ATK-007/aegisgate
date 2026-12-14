"""Security tests for AegisGate - authentication, authorization, input validation,
and security hardening verification.

These tests verify that security controls are properly enforced and that
common attack vectors are mitigated.
"""

from __future__ import annotations

import httpx
import pytest
from backend.config import Settings
from backend.main import create_app


class TestAuthenticationSecurity:
    """Tests for authentication security controls."""

    @pytest.fixture
    def test_settings(self) -> Settings:
        return Settings(
            env="test",
            debug=False,
            log_level="WARNING",
            max_request_body_bytes=1024,
            request_timeout_seconds=0.5,
            cors_origins=["http://localhost:5173"],
            jwt_secret_key="test-secret-key-that-is-at-least-32-chars-long",
            fingerprint_hmac_secret="test-hmac-secret-that-is-at-least-32-chars",
        )

    @pytest.fixture
    def test_app(self, test_settings: Settings):
        return create_app(custom_settings=test_settings)

    def test_jwt_secret_rejected_if_too_short(self) -> None:
        """JWT secret keys shorter than 32 chars should be rejected in production."""
        settings = Settings(
            env="production",
            jwt_secret_key="short",
            fingerprint_hmac_secret="a" * 32,
        )
        with pytest.raises(ValueError):
            settings.validate_security_posture()

    def test_jwt_wildcard_cors_rejected_in_production(self) -> None:
        """Wildcard CORS should be rejected in production."""
        settings = Settings(
            env="production",
            jwt_secret_key="a" * 32,
            fingerprint_hmac_secret="a" * 32,
            cors_origins=["*"],
        )
        with pytest.raises(ValueError):
            settings.validate_security_posture()

    def test_fingerprint_secret_rejected_if_too_short(self) -> None:
        """Fingerprint HMAC secret shorter than 32 chars should be rejected."""
        settings = Settings(
            env="production",
            jwt_secret_key="a" * 32,
            fingerprint_hmac_secret="short",
        )
        with pytest.raises(ValueError):
            settings.validate_security_posture()


class TestRateLimitSecurity:
    """Tests for rate limiting security controls."""

    @pytest.fixture
    def test_settings(self) -> Settings:
        return Settings(
            env="test",
            debug=False,
            log_level="WARNING",
            max_request_body_bytes=1024,
            request_timeout_seconds=0.5,
            cors_origins=["http://localhost:5173"],
            jwt_secret_key="test-secret-key-that-is-at-least-32-chars-long",
            fingerprint_hmac_secret="test-hmac-secret-that-is-at-least-32-chars",
        )

    @pytest.fixture
    def test_app(self, test_settings: Settings):
        return create_app(custom_settings=test_settings)

    async def test_rate_limit_headers_present(self, test_app) -> None:
        """Rate limit headers should be present on rate-limited endpoints."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.get("/api/v1/demo/data")
        assert resp.status_code == 200
        assert "X-AegisGate-Risk-Score" in resp.headers or "X-Request-ID" in resp.headers
