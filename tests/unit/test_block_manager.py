"""Unit tests for the temporary block manager."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from backend.security.block_manager import BlockManager


class _FakeProfile:
    """Minimal stand-in for ClientProfile."""

    def __init__(self, profile_id=None, org_id=None) -> None:
        self.id = profile_id or uuid4()
        self.organization_id = org_id or uuid4()


class _FakeRepo:
    """In-memory stand-in for ClientProfileRepository."""

    def __init__(self) -> None:
        self.blocks: list[dict] = []
        self.lifted: list = []

    async def get_or_create(
        self,
        organization_id,
        identifier_hash,
        identifier_type="fingerprint",
        fingerprint_level="NORMAL",
    ):
        return _FakeProfile(org_id=organization_id)

    async def list_active_blocks(
        self, organization_id, now=None
    ):
        ref_now = now or datetime.now(timezone.utc)
        return [
            b for b in self.blocks
            if b.organization_id == organization_id
            and b.lifted_at is None
            and b.expires_at > ref_now
        ]

    async def block_client(
        self,
        organization_id,
        profile,
        reason,
        expires_at,
        blocked_by="system",
    ):
        block = SimpleNamespace(
            id=uuid4(),
            organization_id=organization_id,
            client_profile_id=profile.id,
            reason=reason,
            blocked_by=blocked_by,
            expires_at=expires_at,
            lifted_at=None,
            created_at=datetime.now(timezone.utc),
        )
        self.blocks.append(block)
        return block


@pytest.mark.asyncio
async def test_is_blocked_no_active_block() -> None:
    """Client with no blocks should not be blocked."""
    repo = _FakeRepo()
    manager = BlockManager(client_profile_repo=repo)
    profile = _FakeProfile()

    block = await manager.is_blocked(
        organization_id=profile.organization_id, profile=profile
    )
    assert block is None


@pytest.mark.asyncio
async def test_block_and_is_blocked() -> None:
    """Blocking a client should make is_blocked return the block."""
    repo = _FakeRepo()
    manager = BlockManager(client_profile_repo=repo)
    profile = _FakeProfile()
    org_id = profile.organization_id

    block = await manager.block_client(
        organization_id=org_id,
        profile=profile,
        reason="Test block",
        duration_seconds=3600,
    )

    assert block is not None
    assert block.reason == "Test block"
    assert block.lifted_at is None

    found = await manager.is_blocked(organization_id=org_id, profile=profile)
    assert found is not None
    assert found.id == block.id


@pytest.mark.asyncio
async def test_block_auto_expiry() -> None:
    """Expired blocks should not be considered active."""
    repo = _FakeRepo()
    manager = BlockManager(client_profile_repo=repo)
    profile = _FakeProfile()
    org_id = profile.organization_id
    now = datetime.now(timezone.utc)

    # Block that already expired
    await manager.block_client(
        organization_id=org_id,
        profile=profile,
        reason="Expired block",
        duration_seconds=-3600,  # already expired
    )

    found = await manager.is_blocked(organization_id=org_id, profile=profile, now=now)
    assert found is None


@pytest.mark.asyncio
async def test_lift_block() -> None:
    """Lifting a block should set lifted_at."""
    repo = _FakeRepo()
    manager = BlockManager(client_profile_repo=repo)
    profile = _FakeProfile()
    org_id = profile.organization_id
    now = datetime.now(timezone.utc)

    await manager.block_client(
        organization_id=org_id,
        profile=profile,
        reason="To be lifted",
        duration_seconds=3600,
    )

    lifted = await manager.lift_block(organization_id=org_id, profile=profile)
    assert lifted is not None
    assert lifted.lifted_at is not None

    # After lifting, is_blocked should return None
    found = await manager.is_blocked(organization_id=org_id, profile=profile, now=now)
    assert found is None


@pytest.mark.asyncio
async def test_lift_no_active_block() -> None:
    """Lifting when no block exists should return None."""
    repo = _FakeRepo()
    manager = BlockManager(client_profile_repo=repo)
    profile = _FakeProfile()

    result = await manager.lift_block(
        organization_id=profile.organization_id, profile=profile
    )
    assert result is None


@pytest.mark.asyncio
async def test_block_duration_calculation() -> None:
    """Block expires_at should be now + duration_seconds."""
    repo = _FakeRepo()
    manager = BlockManager(client_profile_repo=repo)
    profile = _FakeProfile()
    org_id = profile.organization_id
    before = datetime.now(timezone.utc)

    block = await manager.block_client(
        organization_id=org_id,
        profile=profile,
        reason="Timed block",
        duration_seconds=1800,  # 30 minutes
    )

    after = datetime.now(timezone.utc)
    expected_min = before + timedelta(seconds=1800)
    expected_max = after + timedelta(seconds=1800)
    assert expected_min <= block.expires_at <= expected_max
