"""Temporary client block lifecycle: create, check active, lift, auto-expiry.

Blocks are persisted to the ``blocked_clients`` table and checked on every
request via the threat detection middleware. Blocks auto-expire based on
their ``expires_at`` timestamp.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional, cast
from uuid import UUID

from backend.database.models import BlockedClient, ClientProfile
from backend.repositories.db_repositories import ClientProfileRepository


class BlockManager:
    """Manages temporary client blocks with automatic expiration."""

    def __init__(
        self,
        client_profile_repo: ClientProfileRepository,
    ) -> None:
        self._client_profile_repo = client_profile_repo

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------
    async def is_blocked(
        self,
        organization_id: UUID,
        profile: ClientProfile,
        now: Optional[datetime] = None,
    ) -> Optional[BlockedClient]:
        """Return the active block for a profile, or None if not blocked."""
        ref_now = now or datetime.now(timezone.utc)
        active_blocks = await self._client_profile_repo.list_active_blocks(
            organization_id=organization_id, now=ref_now
        )
        for block in active_blocks:
            if block.client_profile_id == profile.id:
                return cast(Optional[BlockedClient], block)
        return None

    # ------------------------------------------------------------------
    # Mutations
    # ------------------------------------------------------------------
    async def block_client(
        self,
        organization_id: UUID,
        profile: ClientProfile,
        reason: str,
        duration_seconds: int,
        blocked_by: str = "system",
    ) -> BlockedClient:
        """Place a temporary block on a client profile.

        The block expires after ``duration_seconds``. Any existing active
        block for the same profile is superseded (lifted) first.
        """
        now = datetime.now(timezone.utc)

        # Lift any existing active block for this profile.
        existing = await self.is_blocked(organization_id, profile, now)
        if existing is not None and existing.lifted_at is None:
            existing.lifted_at = now
            # Note: repository's session handles flush; we mutate in place.

        expires_at = now + timedelta(seconds=duration_seconds)
        block = await self._client_profile_repo.block_client(
            organization_id=organization_id,
            profile=profile,
            reason=reason,
            expires_at=expires_at,
            blocked_by=blocked_by,
        )
        return cast(BlockedClient, block)

    async def lift_block(
        self,
        organization_id: UUID,
        profile: ClientProfile,
    ) -> Optional[BlockedClient]:
        """Manually lift (unblock) a client's active block."""
        now = datetime.now(timezone.utc)
        active = await self.is_blocked(organization_id, profile, now)
        if active is None:
            return None
        active.lifted_at = now
        return active
