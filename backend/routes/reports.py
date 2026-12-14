"""Security report export routes.

Endpoints:
  GET    /api/v1/reports/export   - Export PDF or CSV security report
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import Response

from backend.middleware.exceptions import AppError
from backend.policies.auth_dependencies import require_analyst
from backend.reports.report_generator import ReportGenerator

router = APIRouter(tags=["Reports"])


@router.get(
    "/reports/export",
    summary="Export PDF or CSV security report",
)
async def export_report(
    request: Request,
    current_user=Depends(require_analyst),
    format: str = Query(default="pdf", description="Report format: pdf or csv"),
    limit: int = Query(default=100, ge=1, le=10000),
    offset: int = Query(default=0, ge=0),
) -> Response:
    """Export a security report as PDF or CSV.

    Requires analyst role or higher. Returns the report file as a downloadable
    attachment.
    """
    org = current_user.organization
    if org is None:
        raise AppError(
            code="NO_TENANT",
            message="User is not associated with an organization.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if format not in {"pdf", "csv"}:
        raise AppError(
            code="INVALID_FORMAT",
            message="Format must be 'pdf' or 'csv'.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    db_manager = getattr(request.app.state, "db_manager", None)
    if db_manager is None:
        raise AppError(
            code="DATABASE_NOT_CONFIGURED",
            message="Database manager is not configured.",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    generator = ReportGenerator(db_manager=db_manager)

    if format == "csv":
        csv_bytes = await generator.export_security_events_csv(
            organization_id=str(org.id),
            limit=limit,
            offset=offset,
        )
        return Response(
            content=csv_bytes,
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="aegisgate-security-report.csv"'
            },
        )
    else:
        pdf_bytes = await generator.export_security_report_pdf(
            organization_id=str(org.id),
            organization_name=org.name,
            limit=limit,
            offset=offset,
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="aegisgate-security-report.pdf"'
            },
        )
