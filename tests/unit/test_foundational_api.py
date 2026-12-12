"""Unit tests for foundational FastAPI app, middlewares, health checks, and demo endpoints."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from backend.config import Settings
from backend.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        env="test",
        debug=False,
        log_level="WARNING",
        max_request_body_bytes=1024,
        request_timeout_seconds=0.5,
        cors_origins=["http://localhost:5173"],
    )


@pytest.fixture
def test_app(test_settings: Settings):
    return create_app(custom_settings=test_settings)


async def test_health_live_and_ready_endpoints(test_app) -> None:
    async with test_app.router.lifespan_context(test_app):
        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            live = await client.get("/health/live")
            ready = await client.get("/health/ready")

    assert live.status_code == 200
    live_body = live.json()
    assert live_body["status"] == "ok"
    assert live_body["data"]["status"] == "alive"
    assert "X-Request-ID" in live.headers
    assert live.headers["X-Content-Type-Options"] == "nosniff"
    assert live.headers["X-Frame-Options"] == "DENY"

    assert ready.status_code == 200
    assert ready.json()["data"]["status"] == "ready"


async def test_openapi_and_swagger_available(test_app) -> None:
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        openapi_resp = await client.get("/openapi.json")
        docs_resp = await client.get("/docs")

    assert openapi_resp.status_code == 200
    assert openapi_resp.json()["info"]["title"] == "AegisGate API"
    assert docs_resp.status_code == 200


async def test_request_id_propagation_and_sanitization(test_app) -> None:
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        valid_resp = await client.get("/health/live", headers={"X-Request-ID": "req_custom_12345"})
        invalid_resp = await client.get("/health/live", headers={"X-Request-ID": "bad\nid!"})

    assert valid_resp.headers["X-Request-ID"] == "req_custom_12345"
    assert invalid_resp.headers["X-Request-ID"].startswith("req_")


async def test_body_size_limit_returns_413(test_app) -> None:
    transport = httpx.ASGITransport(app=test_app)
    oversized_payload = {"iterations": 100, "payload_note": "x" * 2048}
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.post("/api/v1/demo/heavy-compute", json=oversized_payload)

    assert resp.status_code == 413
    body = resp.json()
    assert body["status"] == "error"
    assert body["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert "X-Request-ID" in resp.headers


async def test_request_timeout_returns_504(test_app) -> None:
    @test_app.get("/api/v1/demo/slow-test")
    async def slow_endpoint():
        await asyncio.sleep(1.0)
        return {"ok": True}

    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get("/api/v1/demo/slow-test")

    assert resp.status_code == 504
    body = resp.json()
    assert body["status"] == "error"
    assert body["error"]["code"] == "REQUEST_TIMEOUT"


async def test_unhandled_exception_does_not_leak_internal_details(test_app) -> None:
    @test_app.get("/api/v1/demo/boom-test")
    async def boom_endpoint():
        raise RuntimeError("sensitive internal connection string leaked")

    transport = httpx.ASGITransport(app=test_app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get("/api/v1/demo/boom-test")

    assert resp.status_code == 500
    body = resp.json()
    assert body["error"]["code"] == "INTERNAL_SERVER_ERROR"
    assert "sensitive internal" not in resp.text


async def test_demo_register_login_and_duplicate_conflict(test_app) -> None:
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        reg = await client.post(
            "/api/v1/auth/register",
            json={
                "email": "Analyst@Example.com",
                "full_name": "Alex Rivera",
                "password": "StrongPassword!123",
                "organization_slug": "sec-ops",
            },
        )
        assert reg.status_code == 201
        reg_data = reg.json()["data"]
        assert reg_data["email"] == "analyst@example.com"
        assert "password_hash" not in reg_data

        dup = await client.post(
            "/api/v1/auth/register",
            json={
                "email": "analyst@example.com",
                "full_name": "Alex Rivera",
                "password": "StrongPassword!123",
            },
        )
        assert dup.status_code == 409
        assert dup.json()["error"]["code"] == "USER_ALREADY_EXISTS"

        login_ok = await client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@example.com", "password": "StrongPassword!123"},
        )
        assert login_ok.status_code == 200
        assert login_ok.json()["data"]["authenticated"] is True

        login_bad = await client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@example.com", "password": "WrongPassword"},
        )
        assert login_bad.status_code == 401
        assert login_bad.json()["error"]["code"] == "INVALID_CREDENTIALS"


async def test_demo_data_search_and_heavy_compute(test_app) -> None:
    transport = httpx.ASGITransport(app=test_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        data_resp = await client.get("/api/v1/demo/data?limit=2&offset=0")
        assert data_resp.status_code == 200
        assert len(data_resp.json()["data"]["items"]) == 2
        assert data_resp.json()["data"]["total"] >= 5
        assert data_resp.headers["Cache-Control"] == "no-store"

        search_resp = await client.get("/api/v1/demo/search?q=redis")
        assert search_resp.status_code == 200
        assert search_resp.json()["data"]["total_matches"] >= 1

        heavy_resp = await client.post(
            "/api/v1/demo/heavy-compute",
            json={"iterations": 500, "payload_note": "step3-verify"},
        )
        assert heavy_resp.status_code == 200
        assert heavy_resp.json()["data"]["iterations_executed"] == 500
        assert len(heavy_resp.json()["data"]["digest_preview"]) == 16

        invalid_heavy = await client.post(
            "/api/v1/demo/heavy-compute",
            json={"iterations": 1},
        )
        assert invalid_heavy.status_code == 422
        assert invalid_heavy.json()["error"]["code"] == "VALIDATION_ERROR"
