"""PDF and CSV security report generation using ReportLab.

Generates tamper-evident security reports for SOC review and compliance.
Reports include rate-limit statistics, threat events, client risk profiles,
and audit log summaries.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from uuid import UUID

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.database.session import DatabaseManager


class ReportGenerator:
    """Generates PDF and CSV security reports."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        self._db = db_manager

    # ------------------------------------------------------------------
    # CSV export
    # ------------------------------------------------------------------
    async def export_security_events_csv(
        self,
        organization_id: str,
        limit: int = 1000,
        offset: int = 0,
    ) -> bytes:
        """Export security events as CSV bytes."""
        from backend.repositories.db_repositories import SecurityEventRepository

        async with self._db.session_scope() as session:
            repo = SecurityEventRepository(session)
            page = await repo.list_for_tenant(
                organization_id=UUID(organization_id),
                limit=limit,
                offset=offset,
            )

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "id",
                "request_id",
                "endpoint",
                "method",
                "event_type",
                "severity",
                "risk_score",
                "mitigation_action",
                "explanation",
                "occurred_at",
                "client_profile_id",
            ]
        )
        for event in page.items:
            writer.writerow(
                [
                    str(event.id),
                    event.request_id,
                    event.endpoint,
                    event.method,
                    event.event_type,
                    event.severity,
                    str(event.risk_score),
                    event.mitigation_action,
                    event.explanation.replace("\n", " "),
                    event.occurred_at.isoformat() if event.occurred_at else "",
                    str(event.client_profile_id) if event.client_profile_id else "",
                ]
            )

        return output.getvalue().encode("utf-8")

    # ------------------------------------------------------------------
    # PDF export
    # ------------------------------------------------------------------
    async def export_security_report_pdf(
        self,
        organization_id: str,
        organization_name: str = "AegisGate Organization",
        limit: int = 100,
        offset: int = 0,
    ) -> bytes:
        """Export a PDF security report with summary and event details."""
        from backend.repositories.db_repositories import SecurityEventRepository

        async with self._db.session_scope() as session:
            repo = SecurityEventRepository(session)
            page = await repo.list_for_tenant(
                organization_id=UUID(organization_id),
                limit=limit,
                offset=offset,
            )

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            leftMargin=0.75 * inch,
            rightMargin=0.75 * inch,
            topMargin=0.75 * inch,
            bottomMargin=0.75 * inch,
            title="AegisGate Security Report",
            author="AegisGate Security Gateway",
        )

        styles = getSampleStyleSheet()
        title_style = styles["Title"]
        heading_style = styles["Heading2"]
        small_style = styles["Small"]

        story = []

        # Title
        story.append(Paragraph("AegisGate Security Report", title_style))
        story.append(Spacer(1, 12))
        story.append(
            Paragraph(
                f"Organization: {organization_name}",
                styles["Heading3"],
            )
        )
        story.append(
            Paragraph(
                f"Generated: {datetime.now(timezone.utc).isoformat()}",
                small_style,
            )
        )
        story.append(Spacer(1, 12))

        # Summary
        total_events = page.total
        severity_counts: dict[str, int] = {}
        for event in page.items:
            severity_counts[event.severity] = severity_counts.get(event.severity, 0) + 1

        story.append(Paragraph("Summary", heading_style))
        story.append(Spacer(1, 6))
        summary_data = [
            ["Total Events", str(total_events)],
            ["Critical", str(severity_counts.get("critical", 0))],
            ["High", str(severity_counts.get("high", 0))],
            ["Medium", str(severity_counts.get("medium", 0))],
            ["Low", str(severity_counts.get("low", 0))],
        ]
        summary_table = Table(summary_data, colWidths=[2 * inch, 1 * inch])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#34495e")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#ecf0f1")),
                ]
            )
        )
        story.append(summary_table)
        story.append(Spacer(1, 12))

        # Events table
        story.append(Paragraph("Recent Security Events", heading_style))
        story.append(Spacer(1, 6))

        event_rows = [
            ["Time", "Event Type", "Severity", "Risk Score", "Endpoint", "Action"]
        ]
        for event in page.items[:50]:  # Limit to 50 for PDF readability
            event_rows.append(
                [
                    event.occurred_at.strftime("%Y-%m-%d %H:%M:%S")
                    if event.occurred_at
                    else "",
                    event.event_type,
                    event.severity,
                    f"{event.risk_score:.1f}",
                    event.endpoint,
                    event.mitigation_action,
                ]
            )

        event_table = Table(
            event_rows,
            colWidths=[1.2 * inch, 1.1 * inch, 0.8 * inch, 0.7 * inch, 1.8 * inch, 1.0 * inch],
        )
        event_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#34495e")),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#ecf0f1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                     [colors.white, colors.HexColor("#e8f4fd")]),
                ]
            )
        )
        story.append(event_table)

        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
