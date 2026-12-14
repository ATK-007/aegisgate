"""Integration tests for authentication persistence with SQLAlchemy + SQLite."""

from __future__ import annotations

import pytest
from backend.database.models import User
from backend.database.session import DatabaseManager
from backend.repositories.db_repositories import OrganizationRepository, UserRepository
from backend.schemas.auth import LoginRequest, RegisterRequest
from backend.security.auth_service import AuthService
from backend.security.rbac import ROLE_ANALYST
from sqlalchemy import select


@pytest.mark.asyncio
async def test_register_and_authenticate_user_persistence(
    db_manager: DatabaseManager,
) -> None:
    """Registering a user should persist to the database and allow subsequent login."""
    async with db_manager.session_scope() as session:
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)

        await org_repo.create(name="Test Org", slug="test-org")
        role = await user_repo.get_role_by_name(ROLE_ANALYST)
        assert role is not None

        service = AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
        )

        payload = RegisterRequest(
            email="integration@example.com",
            full_name="Integration Tester",
            password="StrongPassword!123",
            organization_slug="test-org",
        )
        user, access_token, refresh_token = await service.register_user(payload)
        assert user.id is not None
        assert user.email == "integration@example.com"
        assert access_token
        assert refresh_token

        # The user should be queryable from the database.
        stmt = select(User).where(User.email == "integration@example.com")
        stored = (await session.execute(stmt)).scalar_one_or_none()
        assert stored is not None
        assert stored.full_name == "Integration Tester"
        assert stored.password_hash != "StrongPassword!123"


@pytest.mark.asyncio
async def test_duplicate_email_registration_rejected(
    db_manager: DatabaseManager,
) -> None:
    """Registering the same email twice should raise USER_ALREADY_EXISTS."""
    async with db_manager.session_scope() as session:
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)
        service = AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
        )

        payload = RegisterRequest(
            email="dup@example.com",
            full_name="First",
            password="StrongPassword!123",
        )
        await service.register_user(payload)

        from backend.middleware.exceptions import AppError

        with pytest.raises(AppError) as exc:
            await service.register_user(payload)
        assert exc.value.code == "USER_ALREADY_EXISTS"


@pytest.mark.asyncio
async def test_login_invalid_credentials(
    db_manager: DatabaseManager,
) -> None:
    """Login with wrong password should raise INVALID_CREDENTIALS."""
    async with db_manager.session_scope() as session:
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)
        service = AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
        )

        payload = RegisterRequest(
            email="creds@example.com",
            full_name="Creds User",
            password="StrongPassword!123",
        )
        await service.register_user(payload)

        from backend.middleware.exceptions import AppError

        with pytest.raises(AppError) as exc:
            await service.authenticate_user(
                LoginRequest(email="creds@example.com", password="WrongPassword")
            )
        assert exc.value.code == "INVALID_CREDENTIALS"


@pytest.mark.asyncio
async def test_get_current_user_by_id(
    db_manager: DatabaseManager,
) -> None:
    """get_current_user should resolve a user by UUID."""
    async with db_manager.session_scope() as session:
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)
        service = AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
        )

        payload = RegisterRequest(
            email="resolve@example.com",
            full_name="Resolve User",
            password="StrongPassword!123",
        )
        user, _, _ = await service.register_user(payload)

        resolved = await service.get_current_user(user.id)
        assert resolved.id == user.id
        assert resolved.email == "resolve@example.com"


@pytest.mark.asyncio
async def test_failed_login_attempts_tracking(
    db_manager: DatabaseManager,
) -> None:
    """Failed login attempts should increment and lock the account after 5."""
    async with db_manager.session_scope() as session:
        user_repo = UserRepository(session)
        org_repo = OrganizationRepository(session)
        service = AuthService(
            session=session,
            user_repo=user_repo,
            org_repo=org_repo,
        )

        payload = RegisterRequest(
            email="lockout@example.com",
            full_name="Lockout User",
            password="StrongPassword!123",
        )
        await service.register_user(payload)

        from backend.middleware.exceptions import AppError

        # 5 failed attempts.
        for _ in range(5):
            with pytest.raises(AppError) as exc:
                await service.authenticate_user(
                    LoginRequest(email="lockout@example.com", password="wrong")
                )
            assert exc.value.code == "INVALID_CREDENTIALS"

        # 6th attempt should lock the account.
        with pytest.raises(AppError) as exc:
            await service.authenticate_user(
                LoginRequest(email="lockout@example.com", password="wrong")
            )
        assert exc.value.code == "ACCOUNT_LOCKED"


@pytest.fixture
async def db_manager(tmp_path) -> DatabaseManager:
    """Create a SQLite DatabaseManager with the full schema for integration tests."""
    db_file = tmp_path / "test_integration_auth.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    manager = DatabaseManager(database_url=db_url)
    # Create all tables using a sync engine.
    from backend.database.models import Base
    from sqlalchemy import create_engine as create_sync_engine

    sync_url = db_url.replace("+aiosqlite", "")
    sync_engine = create_sync_engine(sync_url)
    Base.metadata.create_all(sync_engine)
    sync_engine.dispose()

    # Seed roles.
    async with manager.session_scope() as session:
        from backend.database.models import Role

        for name, desc, perms in [
            ("admin", "Admin", ["*"]),
            ("analyst", "Analyst", ["read:*"]),
            ("readonly", "Readonly", ["read:*"]),
        ]:
            existing = (
                await session.execute(select(Role).where(Role.name == name))
            ).scalar_one_or_none()
            if existing is None:
                session.add(Role(name=name, description=desc, permissions=perms))
        await session.flush()

    yield manager
    await manager.dispose()
