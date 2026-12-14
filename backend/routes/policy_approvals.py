"""Policy approval workflow routes.

Endpoints:
  POST   /api/v1/policies/{id}/submit-for-approval  - Submit change for approval
  POST   /api/v1/policies/{id}/approve              - Approve a pending change
  POST   /api/v1/policies/{id}/reject               - Reject a pending change
  GET    /api/v1/policies/approvals                 - List pending approvals
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Path, Query, Request, status

from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import require_admin, require_analyst
from backend.schemas.policy_approval import (
    PolicyApprovalDecision,
    PolicyApprovalRequestCreate,
)
from backend.security.policy_approval import PolicyApprovalManager

router = APIRouter(tags=["Policy Approvals"])

# Module-level approval manager (in production, this would be DB-backed)
_approval_manager = PolicyApprovalManager()


@router.post(
    "/policies/{policy_id}/submit-for-approval",
    summary="Submit a policy change for approval",
)
async def submit_for_approval(
    request: Request,
    policy_id: UUID = Path(..., description="Policy ID"),
    payload: PolicyApprovalRequestCreate = Body(...),
    current_user=Depends(require_analyst),
) -> dict[str, Any]:
    """Submit a policy change for admin approval.

    Requires analyst role or higher. The change enters 'pending' state
    until an admin approves or rejects it.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    request_obj = _approval_manager.submit_change(
        organization_id=org.id,
        action=payload.action,
        requested_by=current_user.id,
        policy_id=policy_id,
        proposed_changes=payload.proposed_changes,
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "id": str(request_obj.id),
            "organization_id": str(request_obj.organization_id),
            "policy_id": str(request_obj.policy_id) if request_obj.policy_id else None,
            "action": request_obj.action,
            "proposed_changes": request_obj.proposed_changes,
            "requested_by": str(request_obj.requested_by),
            "requested_at": request_obj.requested_at.isoformat(),
            "status": request_obj.status,
        },
    }


@router.post(
    "/policies/{policy_id}/approve",
    summary="Approve a pending policy change",
)
async def approve_policy_change(
    request: Request,
    policy_id: UUID = Path(..., description="Policy ID"),
    payload: PolicyApprovalDecision = Body(...),
    current_user=Depends(require_admin),
) -> dict[str, Any]:
    """Approve a pending policy change.

    Requires admin role. Once approved, the policy change takes effect.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    # Find the pending request for this policy
    pending = _approval_manager.list_pending(org.id)
    request_obj = None
    for r in pending:
        if r.policy_id == policy_id and r.status == "pending":
            request_obj = r
            break

    if request_obj is None:
        raise AppError(
            code="NO_PENDING_REQUEST",
            message=f"No pending approval request for policy {policy_id}.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    decision = _approval_manager.decide(
        request_id=request_obj.id,
        approver_id=current_user.id,
        approver_role=current_user.role.name if current_user.role else "readonly",
        approved=payload.approved,
        reason=payload.reason,
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "request_id": str(decision.request_id),
            "status": decision.status,
            "approved_by": str(decision.approved_by),
            "approved_at": decision.approved_at.isoformat(),
            "reason": decision.reason,
        },
    }


@router.post(
    "/policies/{policy_id}/reject",
    summary="Reject a pending policy change",
)
async def reject_policy_change(
    request: Request,
    policy_id: UUID = Path(..., description="Policy ID"),
    payload: PolicyApprovalDecision = Body(...),
    current_user=Depends(require_admin),
) -> dict[str, Any]:
    """Reject a pending policy change.

    Requires admin role. A reason must be provided for rejection.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if not payload.reason:
        raise AppError(
            code="REJECTION_REASON_REQUIRED",
            message="A reason is required when rejecting a policy change.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    pending = _approval_manager.list_pending(org.id)
    request_obj = None
    for r in pending:
        if r.policy_id == policy_id and r.status == "pending":
            request_obj = r
            break

    if request_obj is None:
        raise AppError(
            code="NO_PENDING_REQUEST",
            message=f"No pending approval request for policy {policy_id}.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    decision = _approval_manager.decide(
        request_id=request_obj.id,
        approver_id=current_user.id,
        approver_role=current_user.role.name if current_user.role else "readonly",
        approved=False,
        reason=payload.reason,
    )

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "request_id": str(decision.request_id),
            "status": decision.status,
            "approved_by": str(decision.approved_by),
            "approved_at": decision.approved_at.isoformat(),
            "reason": decision.reason,
        },
    }


@router.get(
    "/policies/approvals",
    summary="List pending policy approval requests",
)
async def list_pending_approvals(
    request: Request,
    current_user=Depends(require_analyst),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List pending policy approval requests for the organization.

    Requires analyst role or higher.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    pending = _approval_manager.list_pending(org.id)
    total = len(pending)
    items = pending[offset : offset + limit]

    return {
        "status": "ok",
        "request_id": getattr(request.state, "request_id", ""),
        "data": {
            "items": [
                {
                    "id": str(r.id),
                    "policy_id": str(r.policy_id) if r.policy_id else None,
                    "action": r.action,
                    "proposed_changes": r.proposed_changes,
                    "requested_by": str(r.requested_by),
                    "requested_at": r.requested_at.isoformat(),
                    "status": r.status,
                }
                for r in items
            ],
            "total": total,
            "limit": limit,
            "offset": offset,
        },
    }
