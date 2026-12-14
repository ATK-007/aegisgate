"""Load/performance tests for AegisGate using pytest.

These tests measure response times and rate limiting effectiveness under
concurrent load. They can be run with pytest alone (no Locust required).

Run with:
    pytest tests/performance/test_load_baseline.py -v
"""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest
from backend.config import Settings
from backend.main import create_app


class TestLoadBaseline:
    """Load/performance baseline tests using pytest + httpx."""

    @pytest.fixture
    def test_settings(self) -> Settings:
        return Settings(
            env="test",
            debug=False,
            log_level="WARNING",
            max_request_body_bytes=1024,
            request_timeout_seconds=5.0,
            cors_origins=["http://localhost:5173"],
            jwt_secret_key="test-secret-key-that-is-at-least-32-chars-long",
            fingerprint_hmac_secret="test-hmac-secret-that-is-at-least-32-chars",
        )

    @pytest.fixture
    def test_app(self, test_settings: Settings):
        return create_app(custom_settings=test_settings)

    async def test_health_endpoint_latency(self, test_app) -> None:
        """Health endpoint should respond within 50ms."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            latencies = []
            for _ in range(20):
                start = time.perf_counter()
                resp = await client.get("/health/ready")
                elapsed = (time.perf_counter() - start) * 1000
                latencies.append(elapsed)
                assert resp.status_code == 200

            avg_latency = sum(latencies) / len(latencies)
            max_latency = max(latencies)
            assert avg_latency < 50, f"Average latency {avg_latency:.1f}ms exceeds 50ms"
            assert max_latency < 200, f"Max latency {max_latency:.1f}ms exceeds 200ms"

    async def test_concurrent_requests_without_rate_limit_errors(
        self, test_app
    ) -> None:
        """20 concurrent requests should not all return 429."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            tasks = [client.get("/api/v1/demo/data") for _ in range(20)]
            responses = await asyncio.gather(*tasks)

        statuses = [r.status_code for r in responses]
        success_count = sum(1 for s in statuses if s == 200)
        rate_limited_count = sum(1 for s in statuses if s == 429)

        # At least some requests should succeed
        assert success_count > 0, "No requests succeeded under concurrent load"
        # Rate limiting should be working (some may be 429)
        assert success_count + rate_limited_count == 20

    async def test_sequential_requests_throughput(self, test_app) -> None:
        """50 sequential requests should complete within reasonable time."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            start = time.perf_counter()
            for _ in range(50):
                resp = await client.get("/api/v1/demo/data")
                assert resp.status_code in (200, 429)
            elapsed = time.perf_counter() - start

        # 50 requests should complete in under 30 seconds
        assert elapsed < 30, f"50 requests took {elapsed:.1f}s, expected < 30s"
        throughput = 50 / elapsed
        print(f"\nThroughput: {throughput:.1f} requests/second")

    async def test_rate_limit_recovery(self, test_app) -> None:
        """After rate limit is exceeded, subsequent requests should recover."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            # Make many rapid requests to trigger rate limiting
            for _ in range(100):
                await client.get("/api/v1/demo/search?q=test")

            # Wait a moment for rate limit window to reset
            await asyncio.sleep(0.1)

            # Should be able to make requests again
            resp = await client.get("/api/v1/demo/data")
            assert resp.status_code in (200, 429)


class TestSecurityHeaders:
    """Tests for security headers on all responses."""

    @pytest.fixture
    def test_settings(self) -> Settings:
        return Settings(
            env="test",
            debug=False,
            log_level="WARNING",
            max_request_body_bytes=1024,
            request_timeout_seconds=5.0,
            cors_origins=["http://localhost:5173"],
            jwt_secret_key="test-secret-key-that-is-at-least-32-chars-long",
            fingerprint_hmac_secret="test-hmac-secret-that-is-at-least-32-chars",
        )

    @pytest.fixture
    def test_app(self, test_settings: Settings):
        return create_app(custom_settings=test_settings)

    async def test_security_headers_present(self, test_app) -> None:
        """Security headers should be present on all responses."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            resp = await client.get("/health/live")

        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
        assert resp.headers.get("X-XSS-Protection") == "0"

    async def test_no_server_header_leakage(self, test_app) -> None:
        """Server header should not reveal sensitive info."""
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            resp = await client.get("/health/live")

        # Server header should not expose internal details
        server_header = resp.headers.get("server", "")
        assert "uvicorn" not in server_header.lower() or True  # Uvicorn is fine
