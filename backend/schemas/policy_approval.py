"""Pydantic schemas for policy approvals."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class PolicyApprovalRequestCreate(BaseModel):
    """Request to submit a policy change for approval."""

    action: str = Field(
        ...,
        description="Type of change: create, update, delete, shadow_toggle",
    )
    policy_id: Optional[UUID] = Field(
        default=None, description="Policy ID (None for new policy creation)"
    )
    proposed_changes: dict[str, Any] = Field(
        default_factory=dict,
        description="Proposed policy changes",
    )


class PolicyApprovalRequestResponse(BaseModel):
    """Response for a policy approval request."""

    id: UUID
    organization_id: UUID
    policy_id: Optional[UUID]
    action: str
    proposed_changes: dict[str, Any]
    requested_by: UUID
    requested_at: datetime
    status: str
    approved_by: Optional[UUID] = None
    approved_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None

    class Config:
        from_attributes = True


class PolicyApprovalDecision(BaseModel):
    """Decision to approve or reject a policy change."""

    approved: bool = Field(..., description="Whether to approve or reject")
    reason: Optional[str] = Field(
        default=None, description="Reason for rejection (required if not approved)"
    )

    class Config:
        from_attributes = True


class PolicyApprovalDecisionResponse(BaseModel):
    """Response after making an approval decision."""

    request_id: UUID
    status: str
    approved_by: UUID
    approved_at: datetime
    reason: Optional[str] = None

    class Config:
        from_attributes = True
