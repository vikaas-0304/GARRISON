from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.lib.pagesizes import A4
from datetime import datetime, timedelta
from app.database.models import Log, Alert
import os


ORG_NAME = "VKZ LOG ANALYSIS TOOL"


def generate_soc_report(db, days: int = 7):

    since_time = datetime.utcnow() - timedelta(days=days)

    # Use ORM queries instead of raw SQL
    total_logs = db.query(Log).filter(
        Log.created_at >= since_time
    ).count()

    total_alerts = db.query(Alert).filter(
        Alert.created_at >= since_time
    ).count()

    high_alerts = db.query(Alert).filter(
        Alert.severity == "HIGH",
        Alert.created_at >= since_time
    ).count()

    medium_alerts = db.query(Alert).filter(
        Alert.severity == "MEDIUM",
        Alert.created_at >= since_time
    ).count()

    low_alerts = db.query(Alert).filter(
        Alert.severity == "LOW",
        Alert.created_at >= since_time
    ).count()

    alerts = db.query(Alert).filter(
        Alert.created_at >= since_time
    ).order_by(
        Alert.created_at.desc()
    ).limit(15).all()

    file_path = f"reports/VKZ_SOC_Report_{int(datetime.utcnow().timestamp())}.pdf"

    if not os.path.exists("reports"):
        os.makedirs("reports")

    doc = SimpleDocTemplate(
        file_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    elements = []
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        name="CenterTitle",
        parent=styles["Heading1"],
        alignment=1
    )

    # Header
    elements.append(Paragraph(ORG_NAME, title_style))
    elements.append(Spacer(1, 0.2 * inch))
    elements.append(Paragraph(
        "Isolated Network Security Monitoring Report",
        styles["Heading2"]
    ))
    elements.append(Spacer(1, 0.2 * inch))

    elements.append(Paragraph(
        f"Monitoring Window: Last {days} Days",
        styles["Normal"]
    ))

    elements.append(Paragraph(
        f"Generated On: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}",
        styles["Normal"]
    ))

    elements.append(Spacer(1, 0.3 * inch))
    elements.append(HRFlowable(width="100%", thickness=1))
    elements.append(Spacer(1, 0.3 * inch))

    # Executive Summary
    elements.append(Paragraph("Executive Summary", styles["Heading2"]))
    elements.append(Spacer(1, 0.2 * inch))

    summary_data = [
        ["Total Logs Processed", str(total_logs)],
        ["Total Alerts Triggered", str(total_alerts)],
        ["High Severity Alerts", str(high_alerts)],
        ["Medium Severity Alerts", str(medium_alerts)],
        ["Low Severity Alerts", str(low_alerts)],
    ]

    summary_table = Table(summary_data, colWidths=[3 * inch, 2 * inch])
    summary_table.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('BACKGROUND', (0, 0), (-1, -1), colors.whitesmoke),
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 0.4 * inch))

    # Alerts Table
    elements.append(Paragraph("Recent Threat Detections", styles["Heading2"]))
    elements.append(Spacer(1, 0.2 * inch))

    table_data = [["Rule", "Severity", "MITRE Tactic", "Technique", "Timestamp"]]

    for alert in alerts:
        table_data.append([
            alert.rule_name,
            alert.severity,
            alert.mitre_tactic,
            alert.mitre_technique,
            str(alert.created_at)
        ])

    if len(table_data) == 1:
        table_data.append(["No detections recorded", "-", "-", "-", "-"])

    alert_table = Table(table_data, repeatRows=1)

    style_commands = [
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('BACKGROUND', (0, 0), (-1, 0), colors.lightgrey),
    ]

    # Severity color coding
    for i, row in enumerate(table_data[1:], start=1):
        severity = row[1]
        if severity == "HIGH":
            style_commands.append(('TEXTCOLOR', (1, i), (1, i), colors.red))
        elif severity == "MEDIUM":
            style_commands.append(('TEXTCOLOR', (1, i), (1, i), colors.orange))
        elif severity == "LOW":
            style_commands.append(('TEXTCOLOR', (1, i), (1, i), colors.green))

    alert_table.setStyle(TableStyle(style_commands))

    elements.append(alert_table)

    doc.build(elements)

    return file_path