"""Unit tests for foundational FastAPI app, middlewares, health checks, and demo endpoints."""

from __future__ import annotations

import asyncio
from typing import Optional

import httpx
import pytest
from backend.config import Settings
from backend.database.models import Base, Organization, Role
from backend.database.session import DatabaseManager
from backend.main import create_app
from backend.middleware.exceptions import AppError
from sqlalchemy import create_engine as create_sync_engine


@pytest.fixture
def test_settings(tmp_path) -> Settings:
    db_file = tmp_path / "test_aegisgate.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    return Settings(
        env="test",
        debug=False,
        log_level="WARNING",
        max_request_body_bytes=1024,
        request_timeout_seconds=0.5,
        cors_origins=["http://localhost:5173"],
        database_url=db_url,
    )


@pytest.fixture
async def test_app(test_settings: Settings):
    app = create_app(custom_settings=test_settings)
    db_manager: Optional[DatabaseManager] = getattr(app.state, "db_manager", None)
    if db_manager is not None:
        # Create all tables and seed minimal data using a sync engine.
        sync_url = str(test_settings.database_url).replace("+aiosqlite", "")
        sync_engine = create_sync_engine(sync_url)
        Base.metadata.create_all(sync_engine)
        from sqlalchemy import select
        from sqlalchemy.orm import Session
        with Session(sync_engine) as session:
            for name, desc, perms in [
                ("admin", "Full organization administration", ["*"]),
                ("analyst", "Security operations analyst", ["read:*", "clients:block"]),
                ("readonly", "Read-only SOC visibility", ["read:*"]),
            ]:
                existing = (
                    session.execute(select(Role).where(Role.name == name)).scalar_one_or_none()
                )
                if existing is None:
                    session.add(Role(name=name, description=desc, permissions=perms))
            org = (
                session.execute(
                    select(Organization).where(Organization.slug == "default-org")
                ).scalar_one_or_none()
            )
            if org is None:
                session.add(
                    Organization(
                        name="AegisGate Default Organization",
                        slug="default-org",
                        status="active",
                        settings={},
                    )
                )
            session.commit()
        sync_engine.dispose()
    return app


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


async def test_auth_service_register_login_duplicate(test_app) -> None:
    """Test AuthService register/login/duplicate flow directly (service level)."""
    db_manager: Optional[DatabaseManager] = getattr(test_app.state, "db_manager", None)
    assert db_manager is not None, "DatabaseManager must be configured"

    from backend.repositories.db_repositories import (
        APIKeyRepository,
        ClientProfileRepository,
        OrganizationRepository,
        UserRepository,
    )
    from backend.schemas.auth import LoginRequest, RegisterRequest
    from backend.security.auth_service import AuthService

    async with db_manager.session_scope() as session:
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)
        client_profile_repo = ClientProfileRepository(session)
        api_key_repo = APIKeyRepository(session)
        service = AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
            client_profile_repo=client_profile_repo,
            api_key_repo=api_key_repo,
        )

        # Register a new user.
        reg_payload = RegisterRequest(
            email="Analyst@Example.com",
            full_name="Alex Rivera",
            password="StrongPassword!123",
            organization_slug="sec-ops",
        )
        user, access_token, refresh_token = await service.register_user(reg_payload)
        assert user.email == "analyst@example.com"
        assert user.full_name == "Alex Rivera"
        assert access_token
        assert refresh_token

        # Duplicate registration should fail.
        try:
            await service.register_user(reg_payload)
            raise AssertionError("Expected USER_ALREADY_EXISTS error")
        except AppError as exc:
            assert exc.code == "USER_ALREADY_EXISTS"
            assert exc.status_code == 409

        # Login with correct credentials.
        login_payload = LoginRequest(
            email="analyst@example.com",
            password="StrongPassword!123",
        )
        user2, access_token2, refresh_token2 = await service.authenticate_user(login_payload)
        assert user2.id == user.id
        assert access_token2
        assert refresh_token2

        # Login with wrong password should fail.
        try:
            await service.authenticate_user(
                LoginRequest(email="analyst@example.com", password="WrongPassword")
            )
            raise AssertionError("Expected INVALID_CREDENTIALS error")
        except AppError as exc:
            assert exc.code == "INVALID_CREDENTIALS"
            assert exc.status_code == 401

        # Get current user.
        user3 = await service.get_current_user(user.id)
        assert user3.id == user.id
        assert user3.is_active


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
