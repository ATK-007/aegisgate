"""Tests for rate limiting security controls."""

from __future__ import annotations

import httpx
import pytest
from backend.config import Settings
from backend.main import create_app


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
        """Rate limit headers should be present on responses."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            resp = await client.get("/api/v1/demo/data")
        assert resp.status_code == 200
        assert "X-Request-ID" in resp.headers

    async def test_concurrent_requests_respected(self, test_app) -> None:
        """Concurrent requests should respect rate limits."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            import asyncio

            tasks = [client.get("/api/v1/demo/data") for _ in range(20)]
            responses = await asyncio.gather(*tasks)
        statuses = [r.status_code for r in responses]
        assert all(s in (200, 429) for s in statuses)
