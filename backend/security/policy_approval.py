"""Policy approval workflow for enterprise rate-limit policy changes.

Provides a structured approval process where policy changes (creation,
modification, deletion) must be approved by an authorized role before
taking effect. Supports pending, approved, and rejected states.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from uuid import UUID


@dataclass
class PolicyApprovalRequest:
    """A pending policy change awaiting approval."""

    id: UUID
    organization_id: UUID
    policy_id: Optional[UUID]  # None for new policy creation
    action: str  # "create", "update", "delete", "shadow_toggle"
    proposed_changes: dict[str, Any]
    requested_by: UUID
    requested_at: datetime
    status: str  # "pending", "approved", "rejected"
    approved_by: Optional[UUID] = None
    approved_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None


@dataclass
class ApprovalDecision:
    """Result of an approval decision."""

    request_id: UUID
    status: str
    approved_by: UUID
    approved_at: datetime
    reason: Optional[str] = None


class PolicyApprovalManager:
    """Manages policy change approval workflow."""

    def __init__(self) -> None:
        # In-memory store for approval requests (would be DB-backed in production)
        self._requests: dict[UUID, PolicyApprovalRequest] = {}
        self._approvals_required_roles: set[str] = {"admin"}

    # ------------------------------------------------------------------
    # Request submission
    # ------------------------------------------------------------------
    def submit_change(
        self,
        organization_id: UUID,
        action: str,
        requested_by: UUID,
        policy_id: Optional[UUID] = None,
        proposed_changes: Optional[dict[str, Any]] = None,
    ) -> PolicyApprovalRequest:
        """Submit a policy change for approval.

        Returns the created approval request (pending state).
        """
        import uuid

        request = PolicyApprovalRequest(
            id=uuid.uuid4(),
            organization_id=organization_id,
            policy_id=policy_id,
            action=action,
            proposed_changes=proposed_changes or {},
            requested_by=requested_by,
            requested_at=datetime.now(timezone.utc),
            status="pending",
        )
        self._requests[request.id] = request
        return request

    # ------------------------------------------------------------------
    # Approval / rejection
    # ------------------------------------------------------------------
    def decide(
        self,
        request_id: UUID,
        approver_id: UUID,
        approver_role: str,
        approved: bool,
        reason: Optional[str] = None,
    ) -> ApprovalDecision:
        """Approve or reject a pending policy change.

        Only users with an authorized role (default: admin) can approve.
        """
        request = self._requests.get(request_id)
        if request is None:
            raise ValueError(f"Approval request {request_id} not found")

        if request.status != "pending":
            raise ValueError(f"Request {request_id} already {request.status}")

        if approver_role not in self._approvals_required_roles:
            raise PermissionError(
                f"Role '{approver_role}' is not authorized to approve policy changes"
            )

        now = datetime.now(timezone.utc)
        request.status = "approved" if approved else "rejected"
        request.approved_by = approver_id
        request.approved_at = now
        request.rejection_reason = None if approved else reason

        return ApprovalDecision(
            request_id=request.id,
            status=request.status,
            approved_by=approver_id,
            approved_at=now,
            reason=reason if not approved else None,
        )

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    def get_request(self, request_id: UUID) -> Optional[PolicyApprovalRequest]:
        """Get an approval request by ID."""
        return self._requests.get(request_id)

    def list_pending(
        self, organization_id: UUID
    ) -> list[PolicyApprovalRequest]:
        """List pending approval requests for an organization."""
        return [
            r
            for r in self._requests.values()
            if r.organization_id == organization_id and r.status == "pending"
        ]

    def list_all(
        self, organization_id: UUID
    ) -> list[PolicyApprovalRequest]:
        """List all approval requests for an organization."""
        return [
            r for r in self._requests.values() if r.organization_id == organization_id
        ]

    def set_required_role(self, role_name: str) -> None:
        """Set the role required to approve policy changes."""
        self._approvals_required_roles = {role_name}
