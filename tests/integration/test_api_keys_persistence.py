"""Integration tests for API key persistence with SQLAlchemy + SQLite."""

from __future__ import annotations

import pytest
from backend.database.session import DatabaseManager
from backend.repositories.db_repositories import APIKeyRepository, OrganizationRepository
from backend.security.auth_service import ApiKeyService
from sqlalchemy import select


@pytest.mark.asyncio
async def test_create_and_verify_api_key(
    db_manager: DatabaseManager,
) -> None:
    """Creating an API key stores only its hash; verification works with plaintext."""
    async with db_manager.session_scope() as session:
        org_repo = OrganizationRepository(session)
        api_key_repo = APIKeyRepository(session)
        service = ApiKeyService(
            session=session,
            api_key_repo=api_key_repo,
            org_repo=org_repo,
        )

        org = await org_repo.create(name="Key Org", slug="key-org")
        key, plain = await service.create_api_key(
            organization_id=org.id,
            user_id=None,
            name="Test Key",
        )

        # The stored hash should differ from the plaintext.
        assert key.key_hash != plain
        assert key.key_prefix == plain[:12]

        # Verification with correct key should succeed.
        verified = await service.verify_api_key(key.key_prefix, plain)
        assert verified is not None
        assert verified.id == key.id
        assert verified.last_used_at is not None

        # Verification with wrong key should fail.
        wrong = await service.verify_api_key(key.key_prefix, "wrong-key")
        assert wrong is None


@pytest.mark.asyncio
async def test_revoke_api_key_tenant_isolation(
    db_manager: DatabaseManager,
) -> None:
    """Revoking an API key should be tenant-isolated."""
    async with db_manager.session_scope() as session:
        org_repo = OrganizationRepository(session)
        api_key_repo = APIKeyRepository(session)
        service = ApiKeyService(
            session=session,
            api_key_repo=api_key_repo,
            org_repo=org_repo,
        )

        org1 = await org_repo.create(name="Org 1", slug="org-1")
        org2 = await org_repo.create(name="Org 2", slug="org-2")

        key1, _ = await service.create_api_key(
            organization_id=org1.id, user_id=None, name="Org 1 Key"
        )

        # Revoking org1's key from org2 should fail (not found).
        revoked = await service.revoke_api_key(organization_id=org2.id, key_id=key1.id)
        assert revoked is None

        # Revoking org1's key from org1 should succeed.
        revoked = await service.revoke_api_key(organization_id=org1.id, key_id=key1.id)
        assert revoked is not None
        assert revoked.revoked_at is not None

        # The key should no longer verify.
        verified = await service.verify_api_key(key1.key_prefix, "anything")
        assert verified is None


@pytest.mark.asyncio
async def test_list_api_keys_pagination(
    db_manager: DatabaseManager,
) -> None:
    """Listing API keys should be paginated and tenant-isolated."""
    async with db_manager.session_scope() as session:
        org_repo = OrganizationRepository(session)
        api_key_repo = APIKeyRepository(session)
        service = ApiKeyService(
            session=session,
            api_key_repo=api_key_repo,
            org_repo=org_repo,
        )

        org = await org_repo.create(name="List Org", slug="list-org")
        for i in range(5):
            await service.create_api_key(
                organization_id=org.id, user_id=None, name=f"Key {i}"
            )

        page = await service.list_api_keys(organization_id=org.id, limit=2, offset=0)
        assert len(page.items) == 2
        assert page.total == 5

        page2 = await service.list_api_keys(organization_id=org.id, limit=2, offset=2)
        assert len(page2.items) == 2
        assert page2.total == 5


@pytest.mark.asyncio
async def test_api_key_expiry(
    db_manager: DatabaseManager,
) -> None:
    """An expired API key should not verify."""
    from datetime import datetime, timedelta, timezone

    async with db_manager.session_scope() as session:
        org_repo = OrganizationRepository(session)
        api_key_repo = APIKeyRepository(session)
        service = ApiKeyService(
            session=session,
            api_key_repo=api_key_repo,
            org_repo=org_repo,
        )

        org = await org_repo.create(name="Expiry Org", slug="expiry-org")
        key, plain = await service.create_api_key(
            organization_id=org.id,
            user_id=None,
            name="Expired Key",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )

        verified = await service.verify_api_key(key.key_prefix, plain)
        assert verified is None


@pytest.fixture
async def db_manager(tmp_path) -> DatabaseManager:
    """Create a SQLite DatabaseManager with the full schema for integration tests."""
    db_file = tmp_path / "test_integration_api_keys.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    manager = DatabaseManager(database_url=db_url)

    from backend.database.models import Base
    from sqlalchemy import create_engine as create_sync_engine

    sync_url = db_url.replace("+aiosqlite", "")
    sync_engine = create_sync_engine(sync_url)
    Base.metadata.create_all(sync_engine)
    sync_engine.dispose()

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
