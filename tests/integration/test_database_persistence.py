"""Integration tests for Alembic migrations, async SQLAlchemy repositories, and retention."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from backend.config import Settings
from backend.database.event_writer import (
    AsyncEventDispatcher,
    QueuedSecurityEvent,
    QueuedTrafficMetric,
)
from backend.database.models import Base, SecurityEvent, TrafficMetric
from backend.database.retention import RetentionPolicyConfig, cleanup_expired_records
from backend.database.seed import seed_development_data
from backend.database.session import DatabaseManager
from backend.main import create_app
from backend.repositories.db_repositories import (
    APIKeyRepository,
    ClientProfileRepository,
    OrganizationRepository,
    PolicyRepository,
    SecurityEventRepository,
    UserRepository,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError


def test_alembic_upgrade_and_downgrade_from_clean_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "alembic_clean.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    monkeypatch.setenv("AEGIS_DATABASE_URL", db_url)

    alembic_cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    command.upgrade(alembic_cfg, "head")

    import sqlite3

    with sqlite3.connect(db_file) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    expected_tables = {
        "organizations",
        "roles",
        "users",
        "api_keys",
        "rate_limit_policies",
        "policy_versions",
        "client_profiles",
        "risk_score_history",
        "blocked_clients",
        "security_events",
        "traffic_metrics",
        "alert_configs",
        "audit_logs",
    }
    assert expected_tables.issubset(tables)

    command.downgrade(alembic_cfg, "base")
    with sqlite3.connect(db_file) as conn:
        remaining = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    assert expected_tables.isdisjoint(remaining)

    command.upgrade(alembic_cfg, "head")


@pytest.fixture
async def db_manager():
    manager = DatabaseManager("sqlite+aiosqlite:///:memory:")
    async with manager.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    try:
        yield manager
    finally:
        await manager.dispose()


async def test_tenant_isolation_constraints_and_pagination(db_manager: DatabaseManager) -> None:
    async with db_manager.session_scope() as session:
        org_repo = OrganizationRepository(session)
        org_a = await org_repo.create("Tenant Alpha", "tenant-alpha")
        org_b = await org_repo.create("Tenant Beta", "tenant-beta")

        pol_repo = PolicyRepository(session)
        p_a1 = await pol_repo.create(
            organization_id=org_a.id,
            slug="alpha-global",
            name="Alpha Global",
            scope_type="global",
            scope_target="*",
            algorithm="sliding_window",
            quota=100,
            window_seconds=60,
            priority=10,
        )
        await pol_repo.create(
            organization_id=org_a.id,
            slug="alpha-auth",
            name="Alpha Auth",
            scope_type="endpoint_group",
            scope_target="/api/v1/auth",
            algorithm="fixed_window",
            quota=20,
            window_seconds=60,
            priority=5,
        )
        p_b1 = await pol_repo.create(
            organization_id=org_b.id,
            slug="beta-global",
            name="Beta Global",
            scope_type="global",
            scope_target="*",
            algorithm="token_bucket",
            quota=50,
            window_seconds=60,
        )

        # Cross-tenant read must return None
        assert await pol_repo.get_for_tenant(org_a.id, p_b1.id) is None
        assert await pol_repo.get_for_tenant(org_b.id, p_a1.id) is None

        # Pagination and sorting
        page = await pol_repo.list_for_tenant(
            org_a.id, limit=1, offset=0, sort_by="priority", sort_dir="asc"
        )
        assert page.total == 2
        assert len(page.items) == 1
        assert page.items[0].slug == "alpha-auth"

        with pytest.raises(ValueError, match="Unsupported sort field"):
            await pol_repo.list_for_tenant(org_a.id, sort_by="nonexistent_col")

        # API key tenant isolation
        key_repo = APIKeyRepository(session)
        k_b = await key_repo.create(
            organization_id=org_b.id,
            name="Beta Key",
            key_prefix="ag_beta_",
            key_hash="hash_beta_unique_001",
        )
        assert await key_repo.revoke_for_tenant(org_a.id, k_b.id) is None
        revoked = await key_repo.revoke_for_tenant(org_b.id, k_b.id)
        assert revoked is not None and revoked.revoked_at is not None

        # Cross-tenant client profile mutation guard
        client_repo = ClientProfileRepository(session)
        prof_b = await client_repo.get_or_create(org_b.id, "fp_beta_1")
        with pytest.raises(PermissionError):
            await client_repo.record_risk_change(org_a.id, prof_b, 80.0, "spoof")

    # Duplicate slug constraint check
    with pytest.raises(IntegrityError):
        async with db_manager.session_scope() as session:
            await OrganizationRepository(session).create("Dup", "tenant-alpha")


async def test_async_event_dispatcher_filtering_and_retention(db_manager: DatabaseManager) -> None:
    async with db_manager.session_scope() as session:
        org = await OrganizationRepository(session).create("Telemetry Org", "telemetry-org")
        org_id = org.id

    dispatcher = AsyncEventDispatcher(db_manager=db_manager, maxsize=50, flush_interval_seconds=0.1)
    now = datetime.now(timezone.utc)
    old_ts = now - timedelta(days=120)

    # Queue events non-blockingly
    assert dispatcher.enqueue_event(
        QueuedSecurityEvent(
            organization_id=org_id,
            request_id="req_old_1",
            endpoint="/api/v1/auth/login",
            method="POST",
            event_type="brute_force",
            severity="high",
            risk_score=85.0,
            mitigation_action="temp_block",
            occurred_at=old_ts,
        )
    )
    assert dispatcher.enqueue_event(
        QueuedSecurityEvent(
            organization_id=org_id,
            request_id="req_new_1",
            endpoint="/api/v1/demo/search",
            method="GET",
            event_type="quota_violation",
            severity="medium",
            risk_score=45.0,
            mitigation_action="throttle",
            occurred_at=now,
        )
    )
    assert dispatcher.enqueue_metric(
        QueuedTrafficMetric(
            organization_id=org_id,
            bucket_start=old_ts,
            endpoint="/api/v1/demo/data",
            total_requests=100,
            allowed_requests=90,
            blocked_requests=10,
            avg_latency_ms=3.1,
            p95_latency_ms=7.5,
        )
    )

    flushed = await dispatcher.flush()
    assert flushed == 3

    async with db_manager.session_scope() as session:
        event_repo = SecurityEventRepository(session)
        high_only = await event_repo.list_for_tenant(org_id, severity="high")
        assert high_only.total == 1
        assert high_only.items[0].request_id == "req_old_1"

        # Retention cleanup deletes 120-day-old records while keeping recent ones
        deleted = await cleanup_expired_records(
            session,
            RetentionPolicyConfig(security_events_days=90, traffic_metrics_days=30),
            now=now,
        )
        assert deleted["security_events_deleted"] == 1
        assert deleted["traffic_metrics_deleted"] == 1

        remaining_events = (await session.execute(select(SecurityEvent))).scalars().all()
        remaining_metrics = (await session.execute(select(TrafficMetric))).scalars().all()
        assert len(remaining_events) == 1
        assert remaining_events[0].request_id == "req_new_1"
        assert len(remaining_metrics) == 0


async def test_development_seed_idempotency_and_production_guard(
    db_manager: DatabaseManager,
) -> None:
    async with db_manager.session_scope() as session:
        with pytest.raises(RuntimeError, match="production"):
            await seed_development_data(session, env="production")

        first = await seed_development_data(session, env="development")
        assert first["roles"] == 3
        assert first["organizations"] == 1
        assert first["users"] == 1
        assert first["policies"] == 1

        second = await seed_development_data(session, env="development")
        assert sum(second.values()) == 0

        user = await UserRepository(session).get_by_email("soc-admin@aegisgate.local")
        assert user is not None


async def test_app_readiness_reports_database_health(db_manager: DatabaseManager) -> None:
    app = create_app(
        custom_settings=Settings(env="test"),
        custom_db_manager=db_manager,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ready = await client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["data"]["checks"]["database"] == "healthy"
    assert len(Base.registry.mappers) == 13
